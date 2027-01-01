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
  renameBlockScopedFunctionsOnly,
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
  assertCompleteVmPackageInputs,
} = require("./src/packager");
const { serializeLockedPayload, serializePortableLockedPayload } = require("./src/crypto/locked_payload");
const { sealPayload } = require("./src/crypto/crypto");
const { finalizeJavaScriptArtifact } = require("./src/runtime/finalizer");
const {
  normalizeLoaderObfuscation,
  obfuscateLoaderArtifact,
} = require("./src/runtime/loader_obfuscator");
const { loadNativeProvider } = require("./src/crypto/native_provider");
const { buildCryptoProvider, OUTPUT: CRYPTO_PROVIDER_OUTPUT } = require("./scripts/build-crypto-provider");
const { ensureCryptoWasmProvider, OUTPUT: CRYPTO_WASM_PROVIDER_OUTPUT } = require("./scripts/build-crypto-wasm-provider");
const { createWasmProvider } = require("./src/crypto/wasm_provider");
const { signArtifact, verifyArtifact } = require("./src/artifact_signature");

const VERSION = "1.0.0";

function decodeKeyMaterial(value, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(label + " must be unpadded base64url.");
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length !== 32 || decoded.toString("base64url") !== value) {
    decoded.fill(0);
    throw new Error(label + " must encode exactly 32 bytes.");
  }
  return decoded;
}

function readRecipientPublicKeys(input, filename) {
  if (input !== null && input !== undefined) {
    if (!Array.isArray(input)) throw new Error("recipientPublicKeys must be an array of byte buffers.");
    return input.map((key, index) => {
      if (!Buffer.isBuffer(key) && !(key instanceof Uint8Array)) {
        throw new Error("Recipient public key " + index + " must be a byte buffer.");
      }
      const value = Buffer.from(key);
      if (value.length !== 32) {
        value.fill(0);
        throw new Error("Recipient public key " + index + " must be exactly 32 bytes.");
      }
      return value;
    });
  }
  if (!filename) throw new Error("--recipients requires a JSON file of public keys.");
  const absolute = path.resolve(filename);
  const stat = fs.statSync(absolute);
  if (!stat.isFile() || stat.size < 2 || stat.size > 64 * 1024) {
    throw new Error("Recipient public-key file must be a regular file no larger than 64 KiB.");
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(absolute, "utf8"));
  } catch {
    throw new Error("Recipient public-key file must contain a JSON array.");
  }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 16) {
    throw new Error("Recipient public-key file must contain between 1 and 16 base64url keys.");
  }
  return parsed.map((item, index) => decodeKeyMaterial(item, "Recipient public key " + index));
}

function ensureCryptoProvider() {
  if (!fs.existsSync(CRYPTO_PROVIDER_OUTPUT)) buildCryptoProvider();
  return loadNativeProvider();
}

function getVmEligibilityDiagnostics(modules, vmResult) {
  const diagnostics = [];
  if (!vmResult || !Array.isArray(modules)) {
    return ["<bundle> :: <module entry> — VM compiler did not return a complete bundle result"];
  }
  if (!Number.isInteger(vmResult.numFunctions) || vmResult.numFunctions < 0) {
    diagnostics.push("<bundle> :: <module entry> — VM compiler returned an invalid function count");
  }
  if (!Buffer.isBuffer(vmResult.vmImage) || vmResult.vmImage.length === 0) {
    diagnostics.push("<bundle> :: <module entry> — serialized VM image is empty");
  }

  const compiledModuleIds = new Set(Array.isArray(vmResult.vmModules) ? vmResult.vmModules : []);
  for (const mod of modules) {
    const file = mod.relPath || mod.filePath || ("module#" + String(mod.id));
    const entryFn = mod.vmEntryFnId;
    if (!Number.isInteger(entryFn) || entryFn < 0 || entryFn >= vmResult.numFunctions) {
      const result = mod.vmEligibility || {};
      const functionName = result.functionName || "<module entry>";
      const location = result.line
        ? ":" + result.line + (result.column ? ":" + result.column : "")
        : "";
      const reason = result.reason || "module did not produce a complete VM entry";
      diagnostics.push(file + location + " :: " + functionName + " — " + reason);
    }
    if (Number.isInteger(entryFn) && entryFn >= 0 && entryFn < vmResult.numFunctions &&
        !compiledModuleIds.has(mod.id)) {
      diagnostics.push(file + " :: <module entry> — module is not recorded as a fully virtualized VM module");
    }
    if (mod.patchedSource || mod.obfuscatedSource || mod.astSources) {
      diagnostics.push(file + " :: <module entry> — residual executable JavaScript was produced outside the VM");
    }
  }
  return [...new Set(diagnostics)];
}

function normalizePreset(value) {
  const preset = String(value === undefined || value === null ? "standard" : value).toLowerCase();
  if (preset !== "standard" && preset !== "maximum") {
    throw new Error(`Invalid preset '${value}'. Expected 'standard' or 'maximum'.`);
  }
  return preset;
}

/**
 * Resolve user-facing policy once. The returned configuration contains no VM
 * instruction assumptions; image/runtime compatibility comes from the
 * compiler's vmCapabilities descriptor after compilation.
 */
function resolveBuildPolicy(options = {}) {
  const preset = normalizePreset(options.preset);
  const profileSpecified = typeof options.profileSpecified === "boolean"
    ? options.profileSpecified
    : Object.prototype.hasOwnProperty.call(options, "profile") &&
      options.profile !== undefined && options.profile !== null;
  const hardeningSpecified = typeof options.vmHardeningSpecified === "boolean"
    ? options.vmHardeningSpecified
    : Object.prototype.hasOwnProperty.call(options, "vmHardening") &&
      options.vmHardening !== undefined && options.vmHardening !== null;
  const requestedProfile = String(
    options.profile === undefined || options.profile === null ? "native" : options.profile
  ).toLowerCase();
  if (requestedProfile !== "native" && requestedProfile !== "portable") {
    throw new Error(`Invalid build profile '${options.profile}'. Expected 'native' or 'portable'.`);
  }
  const useVm = options.useVm !== false;
  const compileNative = options.compileNative !== false;
  const compileWasm = options.compileWasm !== false;
  const minify = options.minify !== false;
  const requestedHardening = normalizeHardeningLevel(
    options.vmHardening === undefined || options.vmHardening === null
      ? "standard"
      : options.vmHardening
  );

  if (preset === "maximum") {
    if (profileSpecified && requestedProfile !== "native") {
      throw new Error("The Maximum preset is native-only and cannot be combined with --profile portable.");
    }
    if (!useVm) {
      throw new Error("The Maximum preset requires VM compilation; --no-vm is contradictory. Use AST-only mode without --preset maximum.");
    }
    if (!compileNative) {
      throw new Error("The Maximum preset requires native compilation; --no-compile is contradictory.");
    }
    if (hardeningSpecified && requestedHardening !== "intense") {
      throw new Error("The Maximum preset requires --vm-hardening intense; remove the conflicting hardening override.");
    }
    return Object.freeze({
      preset,
      profile: "native",
      useVm: true,
      compileNative: true,
      compileWasm: false,
      vmHardening: "intense",
      minify,
    });
  }

  return Object.freeze({
    preset,
    profile: requestedProfile,
    useVm,
    compileNative,
    compileWasm,
    vmHardening: requestedHardening,
    minify,
  });
}

function supportsCurrentStackImage(value) {
  return value.architecture === "stack" &&
    value.imageFormat === "jsc-vm" &&
    value.operandEncoding === "schema-defined-little-endian" &&
    ((value.imageFormatVersion === 1 && value.instructionSchema === "jsc-opcode-schema-v1") ||
      (value.imageFormatVersion === 2 && value.instructionSchema === "jsc-opcode-schema-v2"));
}

// Adapter compatibility is tuple-specific. A backend name alone does not
// prove that its parser/interpreter understands a particular architecture,
// image format, version, schema, or operand encoding. New image families must
// be opted into by the backends that actually implement them.
const VM_BACKEND_ADAPTERS = Object.freeze({
  native: Object.freeze({ supports: supportsCurrentStackImage }),
  wasm: Object.freeze({ supports: supportsCurrentStackImage }),
  javascript: Object.freeze({ supports: supportsCurrentStackImage }),
});

function validateVmCapabilities(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("VM compiler returned an invalid image capability descriptor.");
  }
  const textField = (key) => {
    const field = value[key];
    if (typeof field !== "string" || field.length < 1 || field.length > 128) {
      throw new Error(`VM compiler returned an invalid '${key}' capability field.`);
    }
    return field;
  };
  if (!Number.isSafeInteger(value.imageFormatVersion) ||
      value.imageFormatVersion < 1 || value.imageFormatVersion > 0xffff) {
    throw new Error("VM compiler returned an invalid image-format version capability.");
  }
  if (!Array.isArray(value.supportedBackends) || value.supportedBackends.length < 1 ||
      value.supportedBackends.length > 16 ||
      value.supportedBackends.some((backend) => typeof backend !== "string" ||
        backend.length < 1 || backend.length > 64) ||
      new Set(value.supportedBackends).size !== value.supportedBackends.length) {
    throw new Error("VM compiler returned an invalid supported-backend capability list.");
  }
  const descriptor = {
    architecture: textField("architecture"),
    imageFormat: textField("imageFormat"),
    imageFormatVersion: value.imageFormatVersion,
    instructionSchema: textField("instructionSchema"),
    operandEncoding: textField("operandEncoding"),
    supportedBackends: Object.freeze([...value.supportedBackends]),
  };
  const missingAdapters = descriptor.supportedBackends.filter((backend) => !VM_BACKEND_ADAPTERS[backend]);
  if (missingAdapters.length > 0) {
    throw new Error(
      "VM image declares backend(s) without a build adapter: " + missingAdapters.join(", ") + "."
    );
  }
  const incompatibleAdapters = descriptor.supportedBackends.filter((backend) =>
    !VM_BACKEND_ADAPTERS[backend].supports(descriptor)
  );
  if (incompatibleAdapters.length > 0) {
    throw new Error(
      "VM image capability combination is not supported by backend adapter(s): " +
      incompatibleAdapters.join(", ") + "."
    );
  }
  return Object.freeze(descriptor);
}

function assertVmBackendCapability(vmCapabilities, backend, context) {
  const supported = vmCapabilities && Array.isArray(vmCapabilities.supportedBackends)
    ? vmCapabilities.supportedBackends
    : [];
  if (!supported.includes(backend)) {
    const architecture = vmCapabilities && vmCapabilities.architecture
      ? String(vmCapabilities.architecture)
      : "unknown";
    throw new Error(
      `The compiled VM image architecture '${architecture}' does not declare support for the ${backend} backend required by ${context}.`
    );
  }
}

function protectProject(entryFile, outputFile, options = {}) {
  const policy = resolveBuildPolicy(options);
  const {
    projectRoot = null,
    preserve = null,
    compiler = null,
    compileNative = policy.compileNative,
    compileWasm = policy.compileWasm,
    profile = policy.profile,
    useVm = policy.useVm,
    minify = policy.minify,
    loaderObfuscation = "standard",
    selective = false,
    vmOnly = [],
    skipVm = [],
    targetContext = "cjs",
    vmHardening = policy.vmHardening,
    antiDebug = false,
    antiDebugPolicy = null,
    legacyKeySecret = null,
    legacyKeyProof = false,
    legacyKeyBuildEnv = "JSCLOAK_BUILD_LEGACY_KEY",
    legacyKeyEnv = "JSCLOAK_LEGACY_KEY",
    lockedMode = null,
    keyEnv = "JSCLOAK_KEY",
    recoveryKey = null,
    password = null,
    recipientPublicKeys = null,
    recipientsFile = null,
    onRecoveryKey = null,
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

  const loaderObfuscationLevel = normalizeLoaderObfuscation(loaderObfuscation);

  const hardeningLevel = policy.vmHardening;
  const normalizedProfile = policy.profile;
  const preset = policy.preset;
  if (normalizedProfile !== "native" && normalizedProfile !== "portable") {
    throw new Error(`Invalid build profile '${profile}'. Expected 'native' or 'portable'.`);
  }
  const nativeOnly = normalizedProfile === "native" && useVm;
  const effectiveProfile = useVm ? normalizedProfile : "ast";
  if (useVm && String(targetContext || "cjs").toLowerCase() !== "cjs") {
    throw new Error("--target-context is no longer supported for VM builds because partial VM compilation has been removed.");
  }
  const normalizedLockedMode = lockedMode === null || lockedMode === undefined
    ? null
    : String(lockedMode).toLowerCase();
  if (normalizedLockedMode !== null &&
      !["key", "password", "recipients"].includes(normalizedLockedMode)) {
    throw new Error("Invalid locked mode. Expected key, password, or recipients.");
  }
  const lockedBuild = normalizedLockedMode !== null;
  if (lockedBuild && (!useVm || (effectiveProfile === "native" && !compileNative))) {
    throw new Error("Locked artifacts require VM compilation; the native profile also requires the native runtime.");
  }
  if (lockedBuild && legacyKeyProof) {
    throw new Error("The legacy key-proof mechanism cannot be combined with locked encryption.");
  }
  if (lockedBuild && (keyEnv === null || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyEnv))) {
    throw new Error("The symmetric-key environment variable name is invalid.");
  }
  if (lockedBuild && (precheckFile || precheckExpected !== null && precheckExpected !== undefined)) {
    throw new Error("Locked builds do not accept prechecks or launcher-side JavaScript.");
  }
  if (useVm && (selective || skipVm.length > 0 || vmOnly.length > 0)) {
    const partialOptions = [
      selective ? "--selective" : null,
      vmOnly.length > 0 ? "--vm-only" : null,
      skipVm.length > 0 ? "--skip-vm" : null,
    ].filter(Boolean);
    if (lockedBuild) {
      throw new Error(
        "Locked builds do not accept prechecks, selective VM compilation, --vm-only, or --skip-vm; " +
        "these options can leave executable code outside the encrypted VM image (" +
        partialOptions.join(", ") + "). Use a complete VM build."
      );
    }
    throw new Error(
      "VM builds always require complete whole-module VM compilation and do not accept " +
      "--selective, --vm-only, or --skip-vm; these options can leave executable code outside the VM image (" +
      partialOptions.join(", ") + "). Use --no-vm for the separate AST-only mode."
    );
  }
  if (!useVm && (selective || skipVm.length > 0 || vmOnly.length > 0)) {
    throw new Error("--selective, --vm-only, and --skip-vm apply only to partial VM compilation; use --no-vm alone for AST-only builds.");
  }
  if (!useVm && (legacyKeyProof || precheckFile || precheckExpected !== null && precheckExpected !== undefined)) {
    throw new Error("--legacy-key-proof and prechecks require VM mode; they cannot be used with --no-vm.");
  }
  let effectiveLegacyKeySecret = legacyKeySecret;
  if (legacyKeyProof && (effectiveLegacyKeySecret === null || effectiveLegacyKeySecret === undefined)) {
    effectiveLegacyKeySecret = process.env[legacyKeyBuildEnv];
    if (effectiveLegacyKeySecret === undefined) {
      throw new Error("Set " + legacyKeyBuildEnv + " for the legacy non-encryption proof.");
    }
  }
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
  if (lockedBuild && precheckLowered) {
    throw new Error("Locked builds do not accept inline or external prechecks or launcher-side JavaScript.");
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
    } else if (!mod.isJson && !enableRename) {
      // Block-scoped function declarations need distinct bindings for VM slot
      // allocation even when ordinary identifier renaming is disabled.
      mod.renamedSource = renameBlockScopedFunctionsOnly(
        mod.loweredSource,
        mod.filePath,
        rng,
        factory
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
      strictWholeModule: true,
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
  let supportedVmBackends = new Set();
  if (useVm) {
    const eligibilityDiagnostics = getVmEligibilityDiagnostics(processedModules, vmResult);
    if (eligibilityDiagnostics.length > 0) {
      throw new Error(
        (lockedBuild ? "Locked build" : "VM build") +
        " VM eligibility failed before native compilation or artifact emission:\n" +
        eligibilityDiagnostics.map((item) => " - " + item).join("\n")
      );
    }
    if (lockedBuild) {
      assertCompleteVmPackageInputs(processedModules, vmResult, lowered.entryId);
    }
    vmResult.vmCapabilities = validateVmCapabilities(vmResult.vmCapabilities);
    supportedVmBackends = new Set(vmResult.vmCapabilities.supportedBackends);
    if (nativeOnly) assertVmBackendCapability(vmResult.vmCapabilities, "native", `the ${preset} native profile`);
    else assertVmBackendCapability(vmResult.vmCapabilities, "javascript", "the portable profile fallback");
    if (!nativeOnly && compileNative && !supportedVmBackends.has("native") && !quiet) {
      console.error("[!] Notice: this VM image does not declare native-backend compatibility; omitting the native tier.");
    }
    if (!nativeOnly && compileWasm && !supportedVmBackends.has("wasm") && !quiet) {
      console.error("[!] Notice: this VM image does not declare WebAssembly-backend compatibility; omitting the WASM tier.");
    }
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
  const hasKeyCheck = effectiveLegacyKeySecret !== null && effectiveLegacyKeySecret !== undefined;
  const effectiveKeyEnv = hasKeyCheck ? (legacyKeyEnv || "JSCLOAK_LEGACY_KEY") : null;
  const expectedTarget = compileNative && vmResult.numFunctions > 0 && supportedVmBackends.has("native")
    ? [process.platform, process.arch]
    : null;
  const bundleMeta = createBundleMeta({
    entryId: lowered.entryId,
    modules: processedModules,
    profile: effectiveProfile,
    preset: useVm ? preset : "ast-only",
    nativeOnly,
    target: expectedTarget,
    keyEnv: effectiveKeyEnv,
    hasPrecheck: Boolean(precheckLowered),
    vmCapabilities: useVm ? vmResult.vmCapabilities : null,
    rng,
  });
  const proofBundle = buildExternalProof({
    metaDigest: bundleMeta.metaDigest,
    keySecret: hasKeyCheck ? effectiveLegacyKeySecret : null,
    precheckExpected: precheckLowered ? precheckExpected : null,
  });

  // Pass 4: Compile native .node N-API VM
  let nativeResult = null;
  if (compileNative && vmResult.numFunctions > 0 && supportedVmBackends.has("native")) {
    try {
      nativeResult = compileNativeNodeAddon(vmResult.vmImage, vmResult.opcodes, rng, {
        compiler,
        vmHardening: hardeningLevel,
        antiDebugPolicy: resolvedAntiDebugPolicy,
        externalProof: lockedBuild ? null : proofBundle.externalProof,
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
  if (!nativeOnly && compileWasm && vmResult.numFunctions > 0 && supportedVmBackends.has("wasm")) {
    try {
      wasmResult = compileWasmModule(vmResult.vmImage, vmResult.opcodes, rng, {
        vmHardening: hardeningLevel,
        externalProof: lockedBuild ? null : proofBundle.externalProof,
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

  // Pass 6: choose exactly one packaging path. Locked builds always use the
  // minimal loader; portable mode packages only authenticated runtime tiers.
  let stub;
  let generatedRecoveryKey = null;
  if (lockedBuild) {
    const nonVm = processedModules.filter((m) => m.vmEntryFnId === null || m.vmEntryFnId === undefined);
    if (nonVm.length > 0 || !vmResult || !Buffer.isBuffer(vmResult.vmImage) || vmResult.vmImage.length === 0) {
      throw new Error(
        "Locked builds require every bundled module to be fully represented in the VM; " +
        "uncompiled module(s): " + nonVm.map((m) => m.relPath).join(", ")
      );
    }

    const portableLocked = effectiveProfile === "portable";
    let provider;
    let providerBytes;
    let credentialProviderBytes = null;
    if (portableLocked) {
      // Portable artifacts keep the crypto helper freestanding. A matching
      // optional native addon supplies Windows/macOS OS credential-store APIs;
      // Linux uses Secret Service through secret-tool. Failure to build this
      // optional adapter never blocks portable artifact creation.
      if (process.platform === "win32" || process.platform === "darwin") {
        try {
          if (!fs.existsSync(CRYPTO_PROVIDER_OUTPUT)) buildCryptoProvider();
          credentialProviderBytes = fs.readFileSync(CRYPTO_PROVIDER_OUTPUT);
        } catch (error) {
          if (!quiet) {
            console.error("[!] Notice: native OS credential-store adapter unavailable for this build; --remember may be unavailable on this platform.");
          }
        }
      }
      // The crypto helper is independent of the optional WASM VM tier. It is
      // retained for password/recipient unlock even when --no-wasm is used.
      ensureCryptoWasmProvider();
      providerBytes = fs.readFileSync(CRYPTO_WASM_PROVIDER_OUTPUT);
      provider = createWasmProvider(providerBytes);
    } else {
      if (!nativeResult || !nativeResult.nodeBytes) {
        throw new Error("Native locked builds require a compiled native VM addon.");
      }
      provider = ensureCryptoProvider();
      providerBytes = fs.readFileSync(CRYPTO_PROVIDER_OUTPUT);
    }

    let payload = null;
    let credentials = null;
    let sealedEnvelope = null;
    let lockedPackageComplete = false;
    try {
      if (portableLocked) {
        payload = serializePortableLockedPayload({
          entryId: lowered.entryId,
          modules: processedModules,
          nativeTarget: nativeResult
            ? { platform: nativeResult.platform, arch: nativeResult.arch }
            : null,
          nativeBytes: nativeResult ? nativeResult.nodeBytes : null,
          wasmBytes: wasmResult ? wasmResult.wasmBytes : null,
          vmImage: vmResult.vmImage,
          vmCapabilities: vmResult.vmCapabilities,
        });
      } else {
        payload = serializeLockedPayload({
          entryId: lowered.entryId,
          modules: processedModules,
          target: { platform: nativeResult.platform, arch: nativeResult.arch },
          nativeBytes: nativeResult.nodeBytes,
          vmCapabilities: vmResult.vmCapabilities,
        });
      }

      if (normalizedLockedMode === "key") {
        let keyBytes;
        if (recoveryKey !== null && recoveryKey !== undefined) {
          if (!Buffer.isBuffer(recoveryKey) && !(recoveryKey instanceof Uint8Array)) {
            throw new Error("recoveryKey must be a 32-byte Buffer or Uint8Array.");
          }
          keyBytes = Buffer.from(recoveryKey);
          if (keyBytes.length !== 32) {
            keyBytes.fill(0);
            throw new Error("recoveryKey must be exactly 32 bytes.");
          }
        } else {
          keyBytes = crypto.randomBytes(32);
          generatedRecoveryKey = Buffer.from(keyBytes);
        }
        credentials = { mode: "key", key: keyBytes };
      } else if (normalizedLockedMode === "password") {
        const passwordValue = password !== null && password !== undefined
          ? password
          : process.env.JSCLOAK_BUILD_PASSWORD;
        if (passwordValue === undefined) {
          throw new Error(
            "Set JSCLOAK_BUILD_PASSWORD or provide the password option when building with --password. " +
            "Literal command-line passwords are not accepted."
          );
        }
        const ownedPassword = Buffer.isBuffer(passwordValue) || passwordValue instanceof Uint8Array
          ? Buffer.from(passwordValue)
          : passwordValue;
        credentials = { mode: "password", password: ownedPassword };
      } else {
        const publicKeys = readRecipientPublicKeys(recipientPublicKeys, recipientsFile);
        credentials = { mode: "recipients", publicKeys };
      }

      sealedEnvelope = sealPayload(payload, credentials, provider);
      const lockedParams = { sealedEnvelope, keyEnv };
      if (portableLocked) {
        Object.assign(lockedParams, {
          runtimeProfile: "portable",
          cryptoWasmProviderBytes: providerBytes,
          credentialProviderBytes,
          vmOpcodes: vmResult.opcodes,
          vmImage: vmResult.vmImage,
          wasmImportMap: wasmResult ? wasmResult.importMap : null,
          hasWasmVm: Boolean(wasmResult && wasmResult.wasmBytes),
        });
      } else {
        Object.assign(lockedParams, {
          cryptoProviderBytes: providerBytes,
          target: { platform: nativeResult.platform, arch: nativeResult.arch },
        });
      }
      stub = buildBundleStub({ locked: lockedParams });
      lockedPackageComplete = true;
    } finally {
      if (sealedEnvelope) provider.wipe(sealedEnvelope);
      if (credentials) {
        if (Buffer.isBuffer(credentials.key)) provider.wipe(credentials.key);
        if (Buffer.isBuffer(credentials.password)) provider.wipe(credentials.password);
        if (Array.isArray(credentials.publicKeys)) {
          for (const publicKey of credentials.publicKeys) {
            if (Buffer.isBuffer(publicKey)) provider.wipe(publicKey);
          }
        }
      }
      if (payload) provider.wipe(payload);
      provider.wipe(providerBytes);
      if (Buffer.isBuffer(credentialProviderBytes)) provider.wipe(credentialProviderBytes);
      if (nativeResult && Buffer.isBuffer(nativeResult.nodeBytes)) provider.wipe(nativeResult.nodeBytes);
      if (wasmResult && Buffer.isBuffer(wasmResult.wasmBytes)) provider.wipe(wasmResult.wasmBytes);
      if (vmResult && Buffer.isBuffer(vmResult.vmImage)) provider.wipe(vmResult.vmImage);
      if (!lockedPackageComplete && generatedRecoveryKey) {
        generatedRecoveryKey.fill(0);
        generatedRecoveryKey = null;
      }
    }
  } else {
    stub = buildBundleStub({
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
  }

  // Obfuscate the complete generated JavaScript launcher once, regardless of
  // standard/locked or native/portable packaging. Binary payloads are untouched.
  stub = obfuscateLoaderArtifact(stub, {
    level: loaderObfuscationLevel,
    rng,
    factory,
    filename: outputFile,
  });

  // Finalize the launcher after loader obfuscation. --no-minify controls only
  // formatting and finalizer mangling; the selected loader transforms still run.
  stub = finalizeJavaScriptArtifact(stub, { minify });

  const outPath = path.resolve(outputFile);
  try {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, stub, { encoding: "utf8", mode: 0o755 });

    if (generatedRecoveryKey) {
      const sink = typeof onRecoveryKey === "function"
        ? onRecoveryKey
        : (key) => {
            try {
              process.stderr.write(
                "[jscloak] Recovery key (base64url; keep it separate from the artifact): " +
                key.toString("base64url") + "\n" +
                "[jscloak] Set " + keyEnv + " to this value when running the protected artifact.\n"
              );
            } finally {
              key.fill(0);
            }
          };
      sink(Buffer.from(generatedRecoveryKey));
    }

    if (!quiet) {
      const outKb = (Buffer.byteLength(stub, "utf8") / 1024).toFixed(1);
      console.log("[+] Wrote protected bundle: " + outPath + " (" + outKb + " KB)");
    }
    return outPath;
  } finally {
    if (generatedRecoveryKey) generatedRecoveryKey.fill(0);
  }
}

function printHelp() {
  console.log(`JSCloak v${VERSION} — Standard/Maximum protection presets with native and portable VM profiles

Usage:
  node jscloak.js <entry.js|entry.ts> [options]
  node jscloak.js sign <artifact.js> --key <private-key.pem> [--signature <file>]
  node jscloak.js verify <artifact.js> --key <trusted-public-key.pem> [--key <trusted-public-key.pem> ...] [--signature <file>]

Options:
  -o, --output <file>         Output protected .js file path
  -r, --root <dir>            Project root for resolving local relative imports
  -p, --preserve <names>      Comma-separated symbol names to keep unrenamed
  --compiler <cc>             C compiler to use (gcc, clang, cc)
  --preset <name>             Protection preset: standard (default) or maximum (native-only, intense)
  --profile <name>            Standard runtime profile: native (default) or portable
  --vm-hardening <lvl>        Native/WASM VM hardening: off, standard (default), intense; Maximum requires intense
  --anti-debug                Compatibility alias for --anti-debug-policy enforce (native profile only)
  --anti-debug-policy <mode>  Anti-debug policy: off (default), observe, or enforce
  --key                       Encrypt the VM payload; generate a 32-byte recovery key
  --key-env <var>             Runtime env var for --key (default: JSCLOAK_KEY)
  --password                  Encrypt with Argon2id; build input via JSCLOAK_BUILD_PASSWORD
  --recipients <file.json>    Encrypt for 1–16 X25519 public keys (base64url JSON array)
  --legacy-key-proof          Legacy non-encryption proof for standard artifacts only
  --legacy-key-env <var>      Runtime env var for legacy proof (default: JSCLOAK_LEGACY_KEY)
  --legacy-key-build-env <var> Build env var for legacy proof (default: JSCLOAK_BUILD_LEGACY_KEY)
  --precheck <file.js>        Pre-init JS check whose result is checked during local VM initialization
  --precheck-expected <val>   Expected return value for --precheck / @cloak-precheck
  --no-compile                Skip native .node compilation (portable profile only)
  --no-wasm                   Skip WebAssembly (.wasm) middle-tier compilation
  --no-vm                     Use the separate AST-only mode (outside Standard/Maximum VM guarantees)
  --no-minify                 Keep expanded formatting; loader transforms still run
  --loader-obfuscation <level> Loader transforms: off, standard (default), or aggressive
  --selective / --vm-only / --skip-vm
                              Removed: VM builds now require whole-program virtualization
  --no-rename                 Disable pre-compilation AST identifier renaming and eligible snippet renaming
  --no-const-enc              Disable AST-source constant transforms; not VM constant-pool encryption
  --no-flatten                Disable AST-source control-flow flattening; not VM instruction-stream fusion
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

function parseSignatureCommand(argv, command) {
  const options = { artifactPath: null, keyPaths: [], signaturePath: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error("Missing value for " + arg);
      return argv[++i];
    };
    if (arg === "--key") options.keyPaths.push(next());
    else if (arg === "--signature") options.signaturePath = next();
    else if (arg.startsWith("-")) throw new Error("Unknown " + command + " option: " + arg);
    else if (!options.artifactPath) options.artifactPath = arg;
    else throw new Error("Unexpected " + command + " argument: " + arg);
  }
  if (!options.artifactPath) throw new Error(command + " requires an artifact path.");
  if (command === "sign" && options.keyPaths.length !== 1) {
    throw new Error("sign requires exactly one --key <private-key.pem>.");
  }
  if (command === "verify" && options.keyPaths.length < 1) {
    throw new Error("verify requires at least one trusted --key <public-key.pem>.");
  }
  if (command === "sign" && options.keyPaths.length > 1) {
    throw new Error("sign accepts exactly one private key.");
  }
  return options;
}

function runSignatureCommand(command, argv) {
  if (argv.includes("--help") || argv.includes("-h")) {
    if (command === "sign") {
      console.log("Usage: jscloak sign <artifact.js> --key <private-key.pem> [--signature <file>]");
      console.log("Optional encrypted-key passphrase: JSCLOAK_SIGNING_KEY_PASSPHRASE");
    } else {
      console.log("Usage: jscloak verify <artifact.js> --key <trusted-public-key.pem> [--key <trusted-public-key.pem> ...] [--signature <file>]");
    }
    return 0;
  }
  const options = parseSignatureCommand(argv, command);
  if (command === "sign") {
    const output = signArtifact({
      artifactPath: options.artifactPath,
      privateKeyPath: options.keyPaths[0],
      signaturePath: options.signaturePath,
    });
    console.log("[+] Wrote detached artifact signature: " + output);
    return 0;
  }
  const result = verifyArtifact({
    artifactPath: options.artifactPath,
    publicKeyPaths: options.keyPaths,
    signaturePath: options.signaturePath,
  });
  console.log("[+] Artifact signature verified (" + result.keyId + ").");
  return 0;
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
    preset: "standard",
    profile: "native",
    profileSpecified: false,
    useVm: true,
    selective: false,
    vmOnly: [],
    skipVm: [],
    targetContext: "cjs",
    vmHardening: "standard",
    vmHardeningSpecified: false,
    antiDebug: false,
    antiDebugPolicy: null,
    antiDebugPolicySpecified: false,
    legacyKeySecret: null,
    legacyKeyProof: false,
    legacyKeyBuildEnv: "JSCLOAK_BUILD_LEGACY_KEY",
    legacyKeyEnv: "JSCLOAK_LEGACY_KEY",
    lockedMode: null,
    keyEnv: "JSCLOAK_KEY",
    recoveryKey: null,
    password: null,
    recipientPublicKeys: null,
    recipientsFile: null,
    precheckFile: null,
    precheckExpected: null,
    enableRename: true,
    enableConstEnc: true,
    enableFlatten: true,
    minify: true,
    loaderObfuscation: "standard",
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
    else if (a === "--preset") opts.preset = normalizePreset(nextVal());
    else if (a === "--vm-hardening") {
      opts.vmHardening = normalizeHardeningLevel(nextVal());
      opts.vmHardeningSpecified = true;
    }
    else if (a === "--profile") {
      opts.profile = nextVal();
      opts.profileSpecified = true;
    }
    else if (a === "--anti-debug") opts.antiDebug = true;
    else if (a === "--anti-debug-policy") {
      opts.antiDebugPolicy = nextVal();
      opts.antiDebugPolicySpecified = true;
    }
    else if (a === "--key" || a === "--password" || a === "--recipients") {
      const mode = a === "--key" ? "key" : a === "--password" ? "password" : "recipients";
      if (opts.lockedMode !== null) throw new Error("Choose only one of --key, --password, or --recipients.");
      opts.lockedMode = mode;
      if (mode === "recipients") opts.recipientsFile = nextVal();
    }
    else if (a === "--key-env") opts.keyEnv = nextVal();
    else if (a === "--legacy-key-proof") opts.legacyKeyProof = true;
    else if (a === "--legacy-key-env") opts.legacyKeyEnv = nextVal();
    else if (a === "--legacy-key-build-env") opts.legacyKeyBuildEnv = nextVal();
    else if (a === "--precheck") opts.precheckFile = nextVal();
    else if (a === "--precheck-expected") opts.precheckExpected = nextVal();
    else if (a === "--native-only") throw new Error("--native-only has been removed because native is now the default; use --profile portable to include fallback tiers");
    else if (a === "--no-compile") opts.compileNative = false;
    else if (a === "--no-wasm") opts.compileWasm = false;
    else if (a === "--no-vm") opts.useVm = false;
    else if (a === "--no-minify") opts.minify = false;
    else if (a === "--loader-obfuscation") opts.loaderObfuscation = nextVal();
    else if (a === "--selective") opts.selective = true;
    else if (a === "--vm-only") {
      opts.vmOnly = nextVal().split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--skip-vm") {
      opts.skipVm = nextVal().split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--target-context") {
      nextVal();
      throw new Error("--target-context is no longer supported because partial VM compilation has been removed.");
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
  resolveBuildPolicy(opts);
  if (opts.antiDebug && opts.antiDebugPolicySpecified) {
    throw new Error("Use either --anti-debug or --anti-debug-policy, not both.");
  }
  if (opts.keyEnv !== "JSCLOAK_KEY" && opts.lockedMode !== "key") {
    throw new Error("--key-env is only valid with --key.");
  }
  if (opts.legacyKeyProof && opts.lockedMode !== null) {
    throw new Error("--legacy-key-proof cannot be combined with locked encryption.");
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
    const presetRaw = (await ask("Protection preset [standard/maximum] [standard]: ")).trim().toLowerCase();
    const preset = normalizePreset(presetRaw || "standard");
    let profile = "native";
    let compileNative = true;
    let compileWasm = true;
    let vmHardening = "standard";
    if (preset === "standard") {
      const profileRaw = (await ask("Build profile [native/portable] [native]: ")).trim().toLowerCase();
      profile = profileRaw || "native";
      if (profile !== "native" && profile !== "portable") {
        throw new Error("Build profile must be 'native' or 'portable'");
      }
    } else {
      vmHardening = "intense";
    }
    const antiDebugPolicy = normalizeAntiDebugPolicy(
      (await ask("Anti-debug policy [off/observe/enforce] [off]: ")).trim().toLowerCase() || "off"
    );
    if (antiDebugPolicy === "enforce" && profile !== "native") {
      throw new Error("Anti-debug policy 'enforce' requires the native profile");
    }
    if (preset === "standard" && profile === "portable") {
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
      preset,
      vmHardening,
      antiDebugPolicy,
    };
  } finally {
    rl.close();
  }
}

async function main() {
  try {
    const command = process.argv[2];
    if (command === "sign" || command === "verify") {
      return runSignatureCommand(command, process.argv.slice(3));
    }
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

module.exports = { protectProject, resolveBuildPolicy, validateVmCapabilities, VERSION };
