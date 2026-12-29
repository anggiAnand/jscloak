"use strict";

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildNativeCSource } = require("./runtime/vm_core_tpl");
const { buildWasmCSource, createWasmImportMap } = require("./runtime/vm_wasm_tpl");

class ToolchainUnavailableError extends Error {
  constructor(message) {
    super(message);
    this.name = "ToolchainUnavailableError";
  }
}

function whichSync(bin) {
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const d of dirs) {
    for (const ext of exts) {
      const full = path.join(d, bin + ext);
      try {
        fs.accessSync(full, fs.constants.X_OK);
        if (fs.statSync(full).isFile()) return full;
      } catch {
        // Continue
      }
    }
  }
  return null;
}

function installHint(kind) {
  if (process.env.TERMUX_VERSION || process.platform === "android") {
    if (kind === "wasm") return "Install on Termux: pkg install clang lld";
    return "Install on Termux: pkg install clang nodejs";
  }
  if (kind === "wasm") {
    return "Install Clang + LLD: apt install clang lld (or pacman -S clang lld)";
  }
  if (kind === "headers") {
    return "Install Node-API headers: apt install libnode-dev / nodejs-dev";
  }
  return "Install a C compiler: apt install gcc (or pacman -S gcc / xcode-select --install)";
}

function pickCompiler(preferred) {
  if (preferred) {
    const p = whichSync(preferred);
    if (!p) {
      throw new ToolchainUnavailableError(
        `Requested C compiler not found: ${preferred}. ${installHint("compiler")}`
      );
    }
    return p;
  }
  for (const cand of ["gcc", "clang", "cc"]) {
    const p = whichSync(cand);
    if (p) return p;
  }
  throw new ToolchainUnavailableError(
    `No C compiler (gcc/clang/cc) found in PATH. ${installHint("compiler")}`
  );
}

function findNodeIncludeDir() {
  const execDir = path.dirname(process.execPath);
  const execPrefix = path.resolve(execDir, "..");
  const candidates = [
    path.join(execDir, "include", "node"),
    path.join(execDir, "include"),
    path.join(execPrefix, "include", "node"),
    path.join(execPrefix, "include"),
    "/usr/include/node",
    "/usr/local/include/node",
  ];
  if (process.env.PREFIX) {
    candidates.unshift(path.join(process.env.PREFIX, "include", "node"));
  }
  if (process.env.NODE_INCLUDE_DIR) {
    candidates.unshift(process.env.NODE_INCLUDE_DIR);
  }
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "node_api.h"))) {
      return dir;
    }
  }
  throw new ToolchainUnavailableError(
    `node_api.h not found. ${installHint("headers")}`
  );
}

function findNodeImportLibrary() {
  const execDir = path.dirname(process.execPath);
  const candidates = [
    process.env.NODE_LIB_FILE,
    process.env.NODE_LIB_DIR ? path.join(process.env.NODE_LIB_DIR, "node.lib") : null,
    path.join(execDir, "node.lib"),
    path.join(path.resolve(execDir, ".."), "node.lib"),
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  throw new ToolchainUnavailableError(
    "node.lib not found for Windows native addon linking. Set NODE_LIB_FILE or NODE_LIB_DIR to the Node.js import library."
  );
}

function runTool(bin, args) {
  try {
    execFileSync(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
  } catch (err) {
    const stderr = err && err.stderr ? err.stderr.toString("utf8") : String(err);
    throw new Error(`${path.basename(bin)} failed:\n${stderr}`);
  }
}

function buildNativeLinkArgs({
  platform = process.platform,
  sanitize = false,
  fallback = false,
  verFile,
  oFile,
  outFile,
  nodeLibFile,
} = {}) {
  if (platform === "darwin") {
    const args = ["-bundle", "-undefined", "dynamic_lookup"];
    if (sanitize) args.push("-fsanitize=address,undefined");
    else if (!fallback) args.push("-Wl,-dead_strip");
    args.push(oFile, "-o", outFile, "-lm");
    return args;
  }

  if (platform === "win32") {
    const args = ["-shared"];
    if (sanitize) args.push("-fsanitize=address,undefined");
    else if (!fallback) args.push("-Wl,--gc-sections", "-Wl,--exclude-all-symbols");
    args.push(oFile);
    if (nodeLibFile) args.push(nodeLibFile);
    args.push("-o", outFile, "-lm");
    return args;
  }

  if (fallback) {
    const args = ["-shared"];
    if (sanitize) args.push("-fsanitize=address,undefined");
    args.push(oFile, "-o", outFile, "-lm");
    return args;
  }

  return sanitize
    ? ["-shared", "-fsanitize=address,undefined", `-Wl,--version-script=${verFile}`, oFile, "-o", outFile, "-lm"]
    : ["-shared", "-Wl,--gc-sections", "-Wl,-s", `-Wl,--version-script=${verFile}`, oFile, "-o", outFile, "-lm"];
}

function compileNativeNodeAddon(vmImageBuf, opcodes, rng, options = {}) {
  const cc = pickCompiler(options.compiler);
  const linkCC =
    process.platform === "win32" && /clang(?:\.exe)?$/i.test(path.basename(cc))
      ? pickCompiler("gcc")
      : cc;
  const incDir = findNodeIncludeDir();
  const nodeLibFile = process.platform === "win32" ? findNodeImportLibrary() : null;
  const sanitize =
    options.sanitize !== undefined ? Boolean(options.sanitize) : process.env.JSCLOAK_ASAN === "1";
  const cSource = buildNativeCSource(vmImageBuf, opcodes, rng, {
    vmHardening: options.vmHardening,
    antiDebug: options.antiDebug,
    antiDebugPolicy: options.antiDebugPolicy,
    externalProof: options.externalProof,
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_node_"));
  try {
    const cFile = path.join(tmpDir, "vm_core.c");
    const oFile = path.join(tmpDir, "vm_core.o");
    const verFile = path.join(tmpDir, "exports.ver");
    const outFile = path.join(tmpDir, "vm_core.node");

    fs.writeFileSync(cFile, cSource, "utf8");
    fs.writeFileSync(
      verFile,
      "{\n  global: napi_register_module_v1; node_api_module_get_api_version_v1;\n  local: *;\n};\n",
      "utf8"
    );

    const positionIndependentFlags = process.platform === "win32" ? [] : ["-fPIC"];
    const windowsClangTargetFlags =
      process.platform === "win32" && /clang(?:\.exe)?$/i.test(path.basename(cc))
        ? ["--target=x86_64-w64-windows-gnu"]
        : [];
    const windowsExtensionFlags =
      process.platform === "win32" ? ["-DBUILDING_NODE_EXTENSION"] : [];
    const compileFlags = sanitize
      ? [
          ...windowsClangTargetFlags,
          ...windowsExtensionFlags,
          "-O1",
          "-g",
          "-fno-omit-frame-pointer",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          ...positionIndependentFlags,
          "-fvisibility=hidden",
          "-w",
          `-I${incDir}`,
          "-c",
          cFile,
          "-o",
          oFile,
        ]
      : [
          ...windowsClangTargetFlags,
          ...windowsExtensionFlags,
          "-O2",
          "-g0",
          ...positionIndependentFlags,
          "-fvisibility=hidden",
          "-fno-asynchronous-unwind-tables",
          "-ffunction-sections",
          "-fdata-sections",
          "-DNDEBUG",
          "-w",
          `-I${incDir}`,
          "-c",
          cFile,
          "-o",
          oFile,
        ];
    runTool(cc, compileFlags);

    try {
      runTool(
        linkCC,
        buildNativeLinkArgs({
          platform: process.platform,
          sanitize,
          verFile,
          oFile,
          outFile,
          nodeLibFile,
        })
      );
    } catch {
      // Keep a portable fallback for linkers without the platform's preferred
      // section/export controls. macOS still requires a Node-style bundle and
      // dynamic symbol lookup; -shared is not a valid substitute there.
      runTool(
        linkCC,
        buildNativeLinkArgs({
          platform: process.platform,
          sanitize,
          fallback: true,
          verFile,
          oFile,
          outFile,
          nodeLibFile,
        })
      );
    }

    const stripBin = sanitize ? null : whichSync("strip");
    if (stripBin) {
      try {
        runTool(stripBin, ["--strip-all", outFile]);
      } catch {
        // Ignore non-GNU strip options
      }
    }

    return {
      nodeBytes: fs.readFileSync(outFile),
      platform: process.platform,
      arch: process.arch,
      compilerUsed: linkCC === cc ? path.basename(cc) : `${path.basename(cc)} (link via ${path.basename(linkCC)})`,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function compileWasmModule(vmImageBuf, opcodes, rng, options = {}) {
  const clangBin = whichSync("clang");
  const wasmLd = whichSync("wasm-ld");
  if (!clangBin || !wasmLd) {
    throw new ToolchainUnavailableError(
      `clang / wasm-ld not found for WebAssembly compilation. ${installHint("wasm")}`
    );
  }

  const importMap = options.importMap || createWasmImportMap(rng);
  const cSource = buildWasmCSource(vmImageBuf, opcodes, rng, {
    vmHardening: options.vmHardening,
    externalProof: options.externalProof,
    importMap,
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_wasm_"));
  try {
    const cFile = path.join(tmpDir, "vm_wasm.c");
    const outFile = path.join(tmpDir, "vm.wasm");
    fs.writeFileSync(cFile, cSource, "utf8");

    try {
      runTool(clangBin, [
        "--target=wasm32",
        "-O2",
        "-nostdlib",
        "-Wl,--no-entry",
        "-Wl,--gc-sections",
        "-Wl,--strip-all",
        "-o",
        outFile,
        cFile,
      ]);
    } catch (err) {
      throw new ToolchainUnavailableError(
        `WebAssembly compilation unavailable (${err.message.split("\n")[0]}). ${installHint("wasm")}`
      );
    }

    return {
      wasmBytes: fs.readFileSync(outFile),
      importMap,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

module.exports = {
  ToolchainUnavailableError,
  compileNativeNodeAddon,
  compileWasmModule,
  whichSync,
  findNodeIncludeDir,
  findNodeImportLibrary,
  buildNativeLinkArgs,
};
