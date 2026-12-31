"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { buildJsVmSource } = require("./vm_fallback");
const { getVmFusedOpcodeNames } = require("../vm_image");
const { buildWasmBridgeSource } = require("./vm_wasm_tpl");

const ROOT = path.resolve(__dirname, "..", "..");

function buildPortableMinimalCryptoLoader({
  sealedEnvelope,
  cryptoWasmProviderBytes,
  credentialProviderBytes = null,
  keyEnv = "JSCLOAK_KEY",
  vmOpcodes,
  vmImage = null,
  wasmImportMap = null,
  hasWasmVm = false,
}) {
  if (!Buffer.isBuffer(sealedEnvelope) || sealedEnvelope.length < 1) {
    throw new TypeError("Portable minimal loader requires a serialized cryptographic envelope.");
  }
  if (!Buffer.isBuffer(cryptoWasmProviderBytes) || cryptoWasmProviderBytes.length < 1) {
    throw new TypeError("Portable minimal loader requires the WASM cryptographic helper.");
  }
  if (credentialProviderBytes !== null &&
      (!Buffer.isBuffer(credentialProviderBytes) || credentialProviderBytes.length < 1)) {
    throw new TypeError("Optional credential-store provider must be a non-empty native addon buffer.");
  }
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyEnv)) {
    throw new TypeError("The symmetric-key environment variable name is invalid.");
  }
  if (!vmOpcodes || typeof vmOpcodes !== "object") {
    throw new TypeError("Portable minimal loader requires the VM opcode table.");
  }

  const envelopeSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "envelope.js"), "utf8");
  const cryptoSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "crypto.js"), "utf8");
  const lockedPayloadSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "locked_payload.js"), "utf8");
  const wasmProviderSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "wasm_provider.js"), "utf8");
  const promptSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_prompt.js"), "utf8");
  const storeSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_store.js"), "utf8");
  const flowSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_flow.js"), "utf8");
  const sealedB64 = sealedEnvelope.toString("base64");
  const providerB64 = cryptoWasmProviderBytes.toString("base64");
  const credentialProviderB64 = credentialProviderBytes ? credentialProviderBytes.toString("base64") : "";
  const fusedOpcodeNames = Buffer.isBuffer(vmImage)
    ? getVmFusedOpcodeNames(vmImage, vmOpcodes)
    : undefined;
  const jsVmSource = buildJsVmSource(
    vmOpcodes,
    "_buildJsVm",
    fusedOpcodeNames === undefined ? {} : { fusedOpcodeNames }
  );
  const wasmVmSource = hasWasmVm ? buildWasmBridgeSource("_buildWasmVm", wasmImportMap) : "";

  const source = [
    "#!/usr/bin/env node",
    "/* Protected by JSCloak */",
    "/* Portable Node.js runtime profile. */",
    '"use strict";',
    'if (typeof process === "undefined" || !process.versions || !process.versions.node) throw new Error("This portable protected artifact requires Node.js.");',
    'var _cr = require("node:crypto");',
    'var _fs = require("node:fs");',
    'var _os = require("node:os");',
    'var _path = require("node:path");',
    'var _tty = require("node:tty");',
    'var _childProcess = require("node:child_process");',
    "var _cryptoEnvelope = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    '  var require = function(id) { if (id === "node:crypto") return _cr; throw new Error("E0"); };',
    "__JSC_ENVELOPE_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _cryptoApi = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    "  var require = function(id) {",
    '    if (id === "node:crypto") return _cr;',
    '    if (id === "./envelope") return _cryptoEnvelope;',
    '    throw new Error("E0");',
    "  };",
    "__JSC_CRYPTO_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _lockedPayload = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    '  var require = function(id) { if (id === "./envelope") return _cryptoEnvelope; throw new Error("E0"); };',
    "__JSC_LOCKED_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _credentialPrompt = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    '  var require = function(id) { if (id === "node:fs") return _fs; if (id === "node:tty") return _tty; throw new Error("E0"); };',
    "__JSC_PROMPT_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _credentialStore = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    '  var require = function(id) { if (id === "node:crypto") return _cr; if (id === "node:child_process") return _childProcess; throw new Error("E0"); };',
    "__JSC_STORE_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _credentialFlow = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    "__JSC_FLOW_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _wasmCryptoProvider = (function() {",
    "  var module = { exports: {} }; var exports = module.exports;",
    "__JSC_WASM_PROVIDER_SOURCE__",
    "  return module.exports;",
    "})();",
    "var _cleanupQueue = [];",
    "var _cleanupHookInstalled = false;",
    "function _queueCleanup(directory, filename) {",
    "  _cleanupQueue.push([directory, filename]);",
    "  if (!_cleanupHookInstalled) {",
    "    _cleanupHookInstalled = true;",
    '    process.once("exit", function() {',
    "      for (var i = 0; i < _cleanupQueue.length; i++) {",
    "        var item = _cleanupQueue[i];",
    "        try { if (item[1] && _fs.existsSync(item[1])) _fs.unlinkSync(item[1]); } catch (_) {}",
    "        try { if (item[0] && _fs.existsSync(item[0])) _fs.rmdirSync(item[0]); } catch (_) {}",
    "      }",
    "    });",
    "  }",
    "}",
    "function _loadNativeAddon(bytes, label) {",
    '  var directory = _fs.mkdtempSync(_path.join(_os.tmpdir(), ".jsc_" + label + "_"));',
    '  var filename = _path.join(directory, label + ".node");',
    "  var addon = { exports: {} };",
    "  try {",
    '    _fs.writeFileSync(filename, bytes, { mode: 0o600, flag: "wx" });',
    "    process.dlopen(addon, filename);",
    '    if (process.platform === "win32") _queueCleanup(directory, filename);',
    "    else { try { _fs.unlinkSync(filename); } catch (_) {} try { _fs.rmdirSync(directory); } catch (_) {} }",
    "    return addon.exports;",
    "  } catch (_) {",
    '    if (process.platform === "win32") _queueCleanup(directory, filename);',
    "    else { try { if (_fs.existsSync(filename)) _fs.unlinkSync(filename); } catch (_) {} try { if (_fs.existsSync(directory)) _fs.rmdirSync(directory); } catch (_) {} }",
    '    throw new Error("E0");',
    "  }",
    "}",
    "__JSC_JS_VM_SOURCE__",
    "__JSC_WASM_VM_SOURCE__",
    "async function _run() {",
    '  if (typeof WebAssembly !== "object" || typeof WebAssembly.Module !== "function") throw new Error("Portable locked artifacts require Node.js WebAssembly support.");',
    '  var cryptoBytes = Buffer.from(__JSC_CRYPTO_WASM_B64__, "base64");',
    "  var provider;",
    "  try { provider = _wasmCryptoProvider.createWasmProvider(cryptoBytes); }",
    '  catch (_) { throw new Error("Portable cryptographic helper is unavailable."); }',
    "  finally { cryptoBytes.fill(0); }",
    "  var credentialProvider = null;",
    '  if (typeof __JSC_CREDENTIAL_PROVIDER_B64__ === "string" && __JSC_CREDENTIAL_PROVIDER_B64__.length > 0) {',
    '    var credentialBytes = Buffer.from(__JSC_CREDENTIAL_PROVIDER_B64__, "base64");',
    '    try { credentialProvider = _loadNativeAddon(credentialBytes, "credential_store"); } catch (_) { credentialProvider = null; }',
    '    finally { credentialBytes.fill(0); }',
    "  }",
    '  var sealed = Buffer.from(__JSC_SEALED_B64__, "base64");',
    "  var opened;",
    "  try {",
    "    var flags = _credentialFlow.parseRuntimeFlags(process.argv);",
    "    opened = await _credentialFlow.resolveCredential({ sealed: sealed, provider: credentialProvider || provider, cryptoApi: _cryptoApi, envelope: _cryptoEnvelope, prompt: _credentialPrompt, store: _credentialStore, keyEnv: __JSC_KEY_ENV__, flags: flags });",
    "    if (opened.forgotten) return undefined;",
    "  } finally { sealed.fill(0); }",
    "  var plain = opened.plaintext;",
    "  var bundle;",
    "  try { bundle = _lockedPayload.parseLockedPayload(plain); }",
    '  catch (_) { plain.fill(0); throw new Error("Invalid protected artifact."); }',
    "  plain.fill(0);",
    '  if (bundle.version !== 2) { bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0); bundle.vmImage.fill(0); throw new Error("Invalid protected artifact."); }',
    '  var globals = { require: require, process: process, Buffer: Buffer, console: console, __jsc_vm: null };',
    "  var vmExec = null;",
    "  var selectedTier = null;",
    '  var forceJs = process.env.JSCLOAK_FALLBACK === "1";',
    '  var forceWasm = process.env.JSCLOAK_FORCE_WASM === "1";',
    "  function tryNative() {",
    "    if (!bundle.nativeBytes.length || !bundle.nativeTarget || bundle.nativeTarget.platform !== process.platform || bundle.nativeTarget.arch !== process.arch) return null;",
    '    try { var init = _loadNativeAddon(bundle.nativeBytes, "locked_runtime"); if (typeof init !== "function") return null; var proof = Buffer.alloc(32); try { var execFn = init(globals, proof); return typeof execFn === "function" ? execFn : null; } finally { proof.fill(0); } }',
    "    catch (_) { return null; }",
    "    finally { bundle.nativeBytes.fill(0); }",
    "  }",
    "  function tryWasm() {",
    "    if (!bundle.wasmBytes.length || typeof _buildWasmVm !== \"function\") return null;",
    '    try { var proof = Buffer.alloc(32); try { var execFn = _buildWasmVm(bundle.wasmBytes, globals, proof); return typeof execFn === "function" ? execFn : null; } finally { proof.fill(0); } }',
    "    catch (_) { return null; }",
    "    finally { bundle.wasmBytes.fill(0); }",
    "  }",
    "  function tryJs() {",
    '    if (!bundle.vmImage.length || typeof _buildJsVm !== "function") return null;',
    "    try { return _buildJsVm(bundle.vmImage, globals); } catch (_) { return null; }",
    "    finally { bundle.vmImage.fill(0); }",
    "  }",
    "  if (forceJs) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; }",
    "  else if (forceWasm) { vmExec = tryWasm(); if (vmExec) selectedTier = \"wasm\"; if (!vmExec) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; } }",
    "  else { vmExec = tryNative(); if (vmExec) selectedTier = \"native\"; if (!vmExec) { vmExec = tryWasm(); if (vmExec) selectedTier = \"wasm\"; } if (!vmExec) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; } }",
    "  if (!vmExec) { bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0); bundle.vmImage.fill(0); throw new Error(\"No packaged, compatible VM runtime is available.\"); }",
    '  if (selectedTier === "js" && process.env.JSCLOAK_SUPPRESS_FALLBACK_WARNING !== "1") { try { process.stderr.write("[jscloak] Warning: executing the JavaScript fallback tier from this portable artifact.\\n"); } catch (_) {} }',
    "  bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0); bundle.vmImage.fill(0);",
    "  var moduleMap = Object.create(null);",
    "  for (var i = 0; i < bundle.modules.length; i++) moduleMap[String(bundle.modules[i].id)] = bundle.modules[i];",
    "  var cache = Object.create(null);",
    "  function requireModule(id) {",
    "    var key = String(id);",
    "    if (Object.prototype.hasOwnProperty.call(cache, key)) return cache[key].exports;",
    "    var record = moduleMap[key];",
    '    if (!record) throw new Error("E0");',
    "    var currentModule = record.id === bundle.entryId ? module : { exports: {}, id: key, filename: __filename, loaded: false };",
    "    cache[key] = currentModule;",
    "    vmExec(record.vmEntryFnId, currentModule.exports, [currentModule.exports, requireModule, currentModule, __filename, __dirname]);",
    "    currentModule.loaded = true;",
    "    return currentModule.exports;",
    "  }",
    "  return requireModule(bundle.entryId);",
    "}",
    "var _execution = _run();",
    "if (require.main === module) _execution.catch(function(error) {",
    '  if (error && error.code === "ERR_JSCLOAK_PROMPT_CANCELLED") { process.stderr.write("[jscloak] Credential prompt cancelled." + String.fromCharCode(10)); process.exitCode = error.signal === "SIGINT" ? 130 : (error.signal === "SIGTERM" ? 143 : 1); return; }',
    '  process.stderr.write((error && error.message ? error.message : "Invalid protected artifact.") + String.fromCharCode(10));',
    "  process.exitCode = 1;",
    "});",
    "else module.exports = _execution;",
  ].join("\n");

  return source
    .replace("__JSC_ENVELOPE_SOURCE__", () => envelopeSource)
    .replace("__JSC_CRYPTO_SOURCE__", () => cryptoSource)
    .replace("__JSC_LOCKED_SOURCE__", () => lockedPayloadSource)
    .replace("__JSC_PROMPT_SOURCE__", () => promptSource)
    .replace("__JSC_STORE_SOURCE__", () => storeSource)
    .replace("__JSC_FLOW_SOURCE__", () => flowSource)
    .replace("__JSC_WASM_PROVIDER_SOURCE__", () => wasmProviderSource)
    .replaceAll("__JSC_CREDENTIAL_PROVIDER_B64__", () => JSON.stringify(credentialProviderB64))
    .replace("__JSC_JS_VM_SOURCE__", () => jsVmSource)
    .replace("__JSC_WASM_VM_SOURCE__", () => wasmVmSource)
    .replaceAll("__JSC_KEY_ENV__", JSON.stringify(keyEnv))
    .replace("__JSC_CRYPTO_WASM_B64__", () => JSON.stringify(providerB64))
    .replace("__JSC_SEALED_B64__", () => JSON.stringify(sealedB64));
}

module.exports = { buildPortableMinimalCryptoLoader };
