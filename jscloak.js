#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const readline = require("node:readline/promises");

const { MissingDependencyError } = require("./src/ts_loader");
const { collectBundle } = require("./src/bundler");
const { lowerBundle, lowerStandalonePrecheck } = require("./src/lowerer");
const {
  createRng,
  NameFactory,
  renameModuleAST,
  encryptModuleConstants,
  flattenModuleControlFlow,
} = require("./src/ast_obf");
const { compileBundleToVM, createOpcodeTable } = require("./src/vm_compiler");
const {
  normalizeHardeningLevel,
  normalizeAntiDebugPolicy,
} = require("./src/runtime/vm_hardening");
const {
  ToolchainUnavailableError,
  compileNativeNodeAddon,
  compileWasmModule,
} = require("./src/native_compiler");
const {
  createBundleMeta,
  buildExternalProof,
  buildBundleStub,
} = require("./src/packager");

const VERSION = "1.0.0";

function protectProject(entryFile, outputFile, options = {}) {
  const {
    projectRoot = null,
    preserve = null,
    compiler = null,
    compileNative = true,
    compileWasm = true,
    profile = "native",
    useVm = true,
    selective = false,
    vmOnly = [],
    skipVm = [],
    targetContext = "cjs",
    vmHardening = "standard",
    antiDebug = false,
    antiDebugPolicy = null,
    keySecret = null,
    keyEnv = "JSCLOAK_KEY",
    precheckFile = null,
    precheckExpected = null,
    enableRename = true,
    enableConstEnc = true,
    enableFlatten = true,
    debugTelemetry = false,
    forceRecloak = false,
    seed = null,
    quiet = false,
  } = options;

  const hardeningLevel = normalizeHardeningLevel(vmHardening);
  const normalizedProfile = String(profile || "native").toLowerCase();
  if (normalizedProfile !== "native" && normalizedProfile !== "portable") {
    throw new Error(`Invalid build profile '${profile}'. Expected 'native' or 'portable'.`);
  }
  const nativeOnly = normalizedProfile === "native" && useVm;
  const effectiveProfile = useVm ? normalizedProfile : "ast";
  const resolvedAntiDebugPolicy = normalizeAntiDebugPolicy(antiDebugPolicy, Boolean(antiDebug));

  if (resolvedAntiDebugPolicy !== "off" && !useVm) {
    throw new Error("Anti-debug policy requires at least one function in the VM runtime; AST-only builds cannot enforce or observe it.");
  }
  if (resolvedAntiDebugPolicy === "enforce" && effectiveProfile !== "native") {
    throw new Error("Anti-debug policy 'enforce' requires the native profile; portable tiers cannot provide whole-artifact enforcement.");
  }
  if (resolvedAntiDebugPolicy === "observe" && effectiveProfile === "portable" && !compileNative) {
    throw new Error("Anti-debug policy 'observe' requires a native tier in portable builds; remove --no-compile or use policy 'off'.");
  }

  if (nativeOnly && !compileNative) {
    throw new Error("The native profile requires native compilation; use --profile portable to permit fallback tiers");
  }
  if (effectiveProfile === "portable") {
    console.error(
      "[!] Warning: portable profile embeds a JavaScript fallback that can be extracted and inspected from the local artifact."
    );
  }
  if (resolvedAntiDebugPolicy === "observe" && effectiveProfile === "portable") {
    console.error(
      "[!] Notice: anti-debug observation applies only while the native VM tier is selected; WASM and JavaScript fallback execution are not observed."
    );
  }

  const buildSeed =
    seed !== null && seed !== undefined
      ? BigInt(seed)
      : crypto.randomBytes(8).readBigUInt64LE();
  const rng = createRng(buildSeed);
  const factory = new NameFactory(rng);

  const bundle = collectBundle(entryFile, { rootDir: projectRoot, forceRecloak });
  if (!quiet) {
    console.log(
      `[*] Bundled ${bundle.modules.length} module(s): ${bundle.modules.map((m) => m.relPath).join(", ")}`
    );
  }

  const lowered = lowerBundle(bundle, { nativeOnly });
  if (!quiet) {
    console.log("[*] Lowered ES2023/TypeScript syntax to ES5 primitives");
  }

  // Extract inline /* @cloak-precheck */ or load --precheck <file>
  let precheckLowered = null;
  if (precheckFile) {
    const absPc = path.resolve(precheckFile);
    if (!fs.existsSync(absPc)) {
      throw new Error(`Precheck file not found: ${precheckFile}`);
    }
    precheckLowered = lowerStandalonePrecheck(fs.readFileSync(absPc, "utf8"), absPc);
  } else {
    for (const m of lowered.modules) {
      if (m.inlinePrecheckSource) {
        precheckLowered = m.inlinePrecheckSource;
        break;
      }
    }
  }
  if (precheckLowered && (precheckExpected === null || precheckExpected === undefined)) {
    throw new Error(
      "A @cloak-precheck / --precheck function requires --precheck-expected <value>"
    );
  }

  // Pass 1: Smart safe identifier renaming
  for (const mod of lowered.modules) {
    if (!mod.isJson && enableRename) {
      mod.renamedSource = renameModuleAST(
        mod.loweredSource,
        mod.filePath,
        rng,
        factory,
        preserve,
        mod
      );
    } else {
      mod.renamedSource = mod.loweredSource;
    }
  }

  // Pass 2: Bytecode VM compilation (with selective / per-function partitioning)
  let vmResult = null;
  let processedModules = lowered.modules;
  if (useVm) {
    vmResult = compileBundleToVM(lowered.modules, {
      rng,
      selective,
      vmOnly,
      skipVm,
      targetContext,
    });
    processedModules = vmResult.modules;
    if (!quiet) {
      console.log(
        `[*] Compiled ${vmResult.numFunctions} VM function(s), ${vmResult.numConstants} constant(s) ` +
          `(${vmResult.vmModules.length}/${processedModules.length} full module(s) virtualized)`
      );
      if (vmResult.skippedModules.length > 0) {
        console.log(
          `[!] Partial/AST module(s): ${vmResult.skippedModules.join(", ")}`
        );
      }
      for (const w of vmResult.selectiveWarnings || []) {
        console.error(`[!] Warning: ${w}`);
      }
    }
  } else {
    processedModules = lowered.modules.map((m) => ({ ...m, vmEntryFnId: null }));
    vmResult = {
      modules: processedModules,
      vmImage: Buffer.alloc(0),
      opcodes: createOpcodeTable(rng),
      numFunctions: 0,
      numConstants: 0,
      vmModules: [],
      skippedModules: processedModules.map((m) => m.relPath),
      selectiveWarnings: [],
    };
  }
  if (resolvedAntiDebugPolicy !== "off" && vmResult.numFunctions === 0) {
    throw new Error("Anti-debug policy requires at least one function in the VM runtime; no VM functions were generated.");
  }

  // The native profile requires every module to execute through the native VM.
  if (nativeOnly) {
    const missingVm = processedModules.filter((m) => m.vmEntryFnId === null);
    if (missingVm.length > 0) {
      throw new Error(
        `The native profile requires all modules to compile into the native VM; ` +
          `non-VM module(s): ${missingVm.map((m) => m.relPath).join(", ")}`
      );
    }
  }

  // Pass 3: AST constant encryption & control-flow flattening for non-VM modules/wrappers
  if (!nativeOnly) {
    for (const mod of processedModules) {
      if (mod.vmEntryFnId !== null || mod.isJson) continue;
      let code = mod.patchedSource || mod.renamedSource || mod.loweredSource;
      let skipFlat = new Set();
      if (enableConstEnc) {
        const res = encryptModuleConstants(code, mod.filePath, rng, factory);
        code = res.source;
        skipFlat = res.skipFnNames;
      }
      if (enableFlatten) {
        code = flattenModuleControlFlow(code, mod.filePath, rng, factory, skipFlat);
      }
      mod.obfuscatedSource = code;
    }
  }

  // Pre-build bundle metadata and a local runtime-consistency token
  const hasKeyCheck = keySecret !== null && keySecret !== undefined;
  const effectiveKeyEnv = hasKeyCheck ? (keyEnv || "JSCLOAK_KEY") : null;
  const expectedTarget = compileNative && vmResult.numFunctions > 0
    ? [process.platform, process.arch]
    : null;
  const bundleMeta = createBundleMeta({
    entryId: lowered.entryId,
    modules: processedModules,
    profile: effectiveProfile,
    nativeOnly,
    target: expectedTarget,
    keyEnv: effectiveKeyEnv,
    hasPrecheck: Boolean(precheckLowered),
    rng,
  });
  const proofBundle = buildExternalProof({
    metaDigest: bundleMeta.metaDigest,
    keySecret: hasKeyCheck ? keySecret : null,
    precheckExpected: precheckLowered ? precheckExpected : null,
  });

  // Pass 4: Compile native .node N-API VM
  let nativeResult = null;
  if (compileNative && vmResult.numFunctions > 0) {
    try {
      nativeResult = compileNativeNodeAddon(vmResult.vmImage, vmResult.opcodes, rng, {
        compiler,
        vmHardening: hardeningLevel,
        antiDebugPolicy: resolvedAntiDebugPolicy,
        externalProof: proofBundle.externalProof,
      });
      if (!quiet) {
        const kb = (nativeResult.nodeBytes.length / 1024).toFixed(1);
        console.log(
          `[*] Compiled hardened native .node VM (${kb} KB via ${nativeResult.compilerUsed}, ` +
            `${nativeResult.platform}/${nativeResult.arch}, hardening=${hardeningLevel}${resolvedAntiDebugPolicy !== "off" ? "+antidebug-" + resolvedAntiDebugPolicy : ""})`
        );
      }
    } catch (err) {
      if (err instanceof ToolchainUnavailableError) {
        if (nativeOnly || compiler !== null || resolvedAntiDebugPolicy === "observe") throw err;
        if (!quiet) {
          console.error(
            `[!] Warning: Native .node compilation unavailable (${err.message}). ` +
              "Skipping native .node tier."
          );
        }
      } else {
        throw err;
      }
    }
  }

  // Pass 5: Compile the portable .wasm VM middle tier when the selected profile includes it.
  let wasmResult = null;
  if (!nativeOnly && compileWasm && vmResult.numFunctions > 0) {
    try {
      wasmResult = compileWasmModule(vmResult.vmImage, vmResult.opcodes, rng, {
        vmHardening: hardeningLevel,
        externalProof: proofBundle.externalProof,
      });
      if (!quiet) {
        const kb = (wasmResult.wasmBytes.length / 1024).toFixed(1);
        console.log(
          `[*] Compiled portable .wasm VM middle tier (${kb} KB via clang wasm32, hardening=${hardeningLevel})`
        );
      }
    } catch (err) {
      if (err instanceof ToolchainUnavailableError) {
        if (!quiet) {
          console.error(
            `[!] Warning: WebAssembly compilation unavailable (${err.message}). ` +
              "Skipping .wasm tier."
          );
        }
      } else {
        throw err;
      }
    }
  }

  // Pass 6: Package single runnable .js bundle
  const stub = buildBundleStub({
    entryId: lowered.entryId,
    modules: processedModules,
    vmResult,
    nativeResult,
    wasmResult,
    rng,
    factory,
    profile: effectiveProfile,
    bundleMeta,
    proofBundle,
    precheckLowered,
    keyEnv: effectiveKeyEnv,
    enableRename,
    enableConstEnc,
    enableFlatten,
    debugTelemetry,
    antiDebugPolicy: resolvedAntiDebugPolicy,
  });

  const outPath = path.resolve(outputFile);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, stub, { encoding: "utf8", mode: 0o755 });

  if (!quiet) {
    const outKb = (Buffer.byteLength(stub, "utf8") / 1024).toFixed(1);
    console.log(`[+] Wrote protected bundle: ${outPath} (${outKb} KB)`);
  }
  return outPath;
}

function printHelp() {
  console.log(`JSCloak v${VERSION} — Native-first AST + Custom Bytecode VM (Node-API), with an explicit portable profile

Usage:
  node jscloak.js <entry.js|entry.ts> [options]

Options:
  -o, --output <file>         Output protected .js file path
  -r, --root <dir>            Project root for resolving local relative imports
  -p, --preserve <names>      Comma-separated symbol names to keep unrenamed
  --compiler <cc>             C compiler to use (gcc, clang, cc)
  --vm-hardening <lvl>        C/WASM VM dispatcher hardening: off, standard (default), intense
  --profile <name>            Build profile: native (default) or portable
  --anti-debug                Compatibility alias for --anti-debug-policy enforce (native profile only)
  --anti-debug-policy <mode>  Anti-debug policy: off (default), observe, or enforce
  --key <secret>              Require a runtime env value for local VM initialization (raw value not bundled)
  --key-env <var>             Env var name for --key at runtime (default: JSCLOAK_KEY)
  --precheck <file.js>        Pre-init JS check whose result is checked during local VM initialization
  --precheck-expected <val>   Expected return value for --precheck / @cloak-precheck
  --no-compile                Skip native .node compilation (portable profile only)
  --no-wasm                   Skip WebAssembly (.wasm) middle-tier compilation
  --no-vm                     Disable custom bytecode VM (AST obfuscation only)
  --selective                 Only virtualize functions marked @cloak-vm / --vm-only
  --vm-only <names>           Comma-separated top-level functions to force into VM
  --skip-vm <names>           Comma-separated top-level functions to keep in AST JS
  --target-context <ctx>      Partial VM binding context: cjs (default), esm, browser, stripped
  --no-rename                 Disable identifier renaming
  --no-const-enc              Disable AST constant encryption
  --no-flatten                Disable AST control-flow flattening
  --debug-telemetry           Enable gated JSCLOAK_DEBUG=1 hook diagnostics
  --force-recloak             Allow re-obfuscating an already-JSCloaked file
  --seed <int>                Deterministic PRNG seed
  -q, --quiet                 Suppress status output
  -v, --version               Print version and exit
  -h, --help                  Show this help and exit

Runtime Environment Toggles (Portable profile only):
  JSCLOAK_FORCE_WASM=1        Skip .node and run via .wasm middle tier
  JSCLOAK_FALLBACK=1          Skip .node & .wasm and run pure-JS fallback
  JSCLOAK_SUPPRESS_FALLBACK_WARNING=1  Suppress the runtime fallback notice
`);
}

function parseArgs(argv) {
  const opts = {
    entry: null,
    output: null,
    projectRoot: null,
    preserve: null,
    compiler: null,
    compileNative: true,
    compileWasm: true,
    profile: "native",
    useVm: true,
    selective: false,
    vmOnly: [],
    skipVm: [],
    targetContext: "cjs",
    vmHardening: "standard",
    antiDebug: false,
    antiDebugPolicy: null,
    antiDebugPolicySpecified: false,
    keySecret: null,
    keyEnv: "JSCLOAK_KEY",
    precheckFile: null,
    precheckExpected: null,
    enableRename: true,
    enableConstEnc: true,
    enableFlatten: true,
    debugTelemetry: false,
    forceRecloak: false,
    seed: null,
    quiet: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const nextVal = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      return argv[++i];
    };
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "-o" || a === "--output") opts.output = nextVal();
    else if (a === "-r" || a === "--root") opts.projectRoot = nextVal();
    else if (a === "-p" || a === "--preserve") {
      opts.preserve = new Set(nextVal().split(",").map((s) => s.trim()).filter(Boolean));
    } else if (a === "--compiler") opts.compiler = nextVal();
    else if (a === "--vm-hardening") opts.vmHardening = normalizeHardeningLevel(nextVal());
    else if (a === "--profile") opts.profile = nextVal();
    else if (a === "--anti-debug") opts.antiDebug = true;
    else if (a === "--anti-debug-policy") {
      opts.antiDebugPolicy = nextVal();
      opts.antiDebugPolicySpecified = true;
    }
    else if (a === "--key") opts.keySecret = nextVal();
    else if (a === "--key-env") opts.keyEnv = nextVal();
    else if (a === "--precheck") opts.precheckFile = nextVal();
    else if (a === "--precheck-expected") opts.precheckExpected = nextVal();
    else if (a === "--native-only") throw new Error("--native-only has been removed because native is now the default; use --profile portable to include fallback tiers");
    else if (a === "--no-compile") opts.compileNative = false;
    else if (a === "--no-wasm") opts.compileWasm = false;
    else if (a === "--no-vm") opts.useVm = false;
    else if (a === "--selective") opts.selective = true;
    else if (a === "--vm-only") {
      opts.vmOnly = nextVal().split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--skip-vm") {
      opts.skipVm = nextVal().split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--target-context") {
      opts.targetContext = nextVal();
    } else if (a === "--no-rename") opts.enableRename = false;
    else if (a === "--no-const-enc") opts.enableConstEnc = false;
    else if (a === "--no-flatten") opts.enableFlatten = false;
    else if (a === "--debug-telemetry") opts.debugTelemetry = true;
    else if (a === "--force-recloak") opts.forceRecloak = true;
    else if (a === "--seed") opts.seed = nextVal();
    else if (a === "-q" || a === "--quiet") opts.quiet = true;
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a}`);
    else if (!opts.entry) opts.entry = a;
    else throw new Error(`Unexpected positional argument: ${a}`);
  }
  if (opts.antiDebug && opts.antiDebugPolicySpecified) {
    throw new Error("Use either --anti-debug or --anti-debug-policy, not both.");
  }
  if (opts.antiDebugPolicySpecified) {
    opts.antiDebugPolicy = normalizeAntiDebugPolicy(opts.antiDebugPolicy);
  }
  return opts;
}

async function interactivePrompt() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const lineQueue = [];
  let lineWaiter = null;
  let closed = false;
  rl.on("line", (line) => {
    if (lineWaiter) {
      const resolve = lineWaiter;
      lineWaiter = null;
      resolve(line);
    } else {
      lineQueue.push(line);
    }
  });
  rl.on("close", () => {
    closed = true;
    if (lineWaiter) {
      const resolve = lineWaiter;
      lineWaiter = null;
      resolve("");
    }
  });

  const ask = async (prompt) => {
    process.stdout.write(prompt);
    if (lineQueue.length > 0) return lineQueue.shift();
    if (closed) return "";
    return new Promise((resolve) => {
      lineWaiter = resolve;
    });
  };

  try {
    console.log(`=== JSCloak v${VERSION} Interactive Mode ===`);
    let entry = "";
    while (!entry || !fs.existsSync(entry) || !fs.statSync(entry).isFile()) {
      if (entry) console.log(`  File not found: ${entry}`);
      entry = (await ask("Entry JS/TS file (e.g. app.js): ")).trim();
      if (!entry && closed) throw new Error("No entry file provided");
    }
    const p = path.parse(entry);
    const defOut = path.join(p.dir || ".", `${p.name}_protected.js`);
    const output = (await ask(`Output file [${defOut}]: `)).trim() || defOut;
    const rootRaw = (await ask("Project root folder [auto]: ")).trim();
    const presRaw = (await ask("Extra names to preserve, comma-separated [none]: ")).trim();
    const profileRaw = (await ask("Build profile [native/portable] [native]: ")).trim().toLowerCase();
    const profile = profileRaw || "native";
    if (profile !== "native" && profile !== "portable") {
      throw new Error("Build profile must be 'native' or 'portable'");
    }
    const antiDebugPolicy = normalizeAntiDebugPolicy(
      (await ask("Anti-debug policy [off/observe/enforce] [off]: ")).trim().toLowerCase() || "off"
    );
    if (antiDebugPolicy === "enforce" && profile !== "native") {
      throw new Error("Anti-debug policy 'enforce' requires the native profile");
    }
    let compileNative = true;
    let compileWasm = true;
    if (profile === "portable") {
      const natAns = (await ask("Compile native .node VM tier? [Y/n]: ")).trim().toLowerCase();
      compileNative = natAns !== "n" && natAns !== "no";
      const wasmAns = (await ask("Include portable .wasm middle tier? [Y/n]: ")).trim().toLowerCase();
      compileWasm = wasmAns !== "n" && wasmAns !== "no";
    }

    return {
      entry,
      output,
      projectRoot: rootRaw || null,
      preserve: presRaw ? new Set(presRaw.split(",").map((s) => s.trim()).filter(Boolean)) : null,
      compileNative,
      compileWasm,
      profile,
      antiDebugPolicy,
    };
  } finally {
    rl.close();
  }
}

async function main() {
  try {
    let opts;
    if (process.argv.length <= 2) {
      opts = await interactivePrompt();
    } else {
      opts = parseArgs(process.argv.slice(2));
      if (opts.help) {
        printHelp();
        return 0;
      }
      if (opts.version) {
        console.log(`jscloak ${VERSION}`);
        return 0;
      }
      if (!opts.entry) {
        printHelp();
        return 2;
      }
    }

    const parsed = path.parse(opts.entry);
    const out = opts.output || path.join(parsed.dir || ".", `${parsed.name}_protected.js`);
    protectProject(opts.entry, out, opts);
    return 0;
  } catch (err) {
    if (
      err instanceof ToolchainUnavailableError ||
      err instanceof MissingDependencyError ||
      err instanceof Error
    ) {
      console.error(`[!] Error: ${err.message}`);
      return 1;
    }
    throw err;
  }
}

if (require.main === module) {
  main().then((code) => {
    process.exitCode = code;
  });
}

module.exports = { protectProject, VERSION };
