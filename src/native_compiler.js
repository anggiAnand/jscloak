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
  const execPrefix = path.resolve(path.dirname(process.execPath), "..");
  const candidates = [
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

function runTool(bin, args) {
  try {
    execFileSync(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
  } catch (err) {
    const stderr = err && err.stderr ? err.stderr.toString("utf8") : String(err);
    throw new Error(`${path.basename(bin)} failed:\n${stderr}`);
  }
}

function compileNativeNodeAddon(vmImageBuf, opcodes, rng, options = {}) {
  const cc = pickCompiler(options.compiler);
  const incDir = findNodeIncludeDir();
  const sanitize =
    options.sanitize !== undefined ? Boolean(options.sanitize) : process.env.JSCLOAK_ASAN === "1";
  const cSource = buildNativeCSource(vmImageBuf, opcodes, rng, {
    vmHardening: options.vmHardening,
    antiDebug: options.antiDebug,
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

    const compileFlags = sanitize
      ? [
          "-O1",
          "-g",
          "-fno-omit-frame-pointer",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-fPIC",
          "-fvisibility=hidden",
          "-w",
          `-I${incDir}`,
          "-c",
          cFile,
          "-o",
          oFile,
        ]
      : [
          "-O2",
          "-g0",
          "-fPIC",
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
      const linkFlags = sanitize
        ? ["-shared", "-fsanitize=address,undefined", `-Wl,--version-script=${verFile}`, oFile, "-o", outFile, "-lm"]
        : ["-shared", "-Wl,--gc-sections", "-Wl,-s", `-Wl,--version-script=${verFile}`, oFile, "-o", outFile, "-lm"];
      runTool(cc, linkFlags);
    } catch {
      // Fallback if linker lacks GNU --version-script (e.g. macOS ld)
      runTool(cc, ["-shared", oFile, "-o", outFile, "-lm"]);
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
      compilerUsed: path.basename(cc),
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
};
