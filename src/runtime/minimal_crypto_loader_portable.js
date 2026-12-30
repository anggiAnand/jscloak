"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { buildJsVmSource } = require("./vm_fallback");
const { buildWasmBridgeSource } = require("./vm_wasm_tpl");

const ROOT = path.resolve(__dirname, "..", "..");

function buildPortableMinimalCryptoLoader({
  sealedEnvelope,
  cryptoWasmProviderBytes,
  keyEnv = "JSCLOAK_KEY",
  vmOpcodes,
  wasmImportMap = null,
  hasWasmVm = false,
}) {
  if (!Buffer.isBuffer(sealedEnvelope) || sealedEnvelope.length < 1) {
    throw new TypeError("Portable minimal loader requires a serialized cryptographic envelope.");
  }
  if (!Buffer.isBuffer(cryptoWasmProviderBytes) || cryptoWasmProviderBytes.length < 1) {
    throw new TypeError("Portable minimal loader requires the WASM cryptographic helper.");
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
  const sealedB64 = sealedEnvelope.toString("base64");
  const providerB64 = cryptoWasmProviderBytes.toString("base64");
  const jsVmSource = buildJsVmSource(vmOpcodes, "_buildJsVm");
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
    "function _credentialInputError(message) { var error = new Error(message); error.code = 'ERR_JSCLOAK_CREDENTIAL_INPUT'; return error; }",
    "function _decodeBase64Url(value, expectedLength, label) {",
    "  if (typeof value !== \"string\" || value.length !== Math.ceil(expectedLength * 8 / 6) || !/^[A-Za-z0-9_-]+$/.test(value)) {",
    '    throw _credentialInputError(label + " must be unpadded base64url of the expected length.");',
    "  }",
    '  var decoded = Buffer.from(value, "base64url");',
    '  if (decoded.length !== expectedLength || decoded.toString("base64url") !== value) {',
    '    decoded.fill(0); throw _credentialInputError(label + " has an invalid byte length or encoding.");',
    "  }",
    "  return decoded;",
    "}",
    "function _getCredentials(keyMode) {",
    "  if (keyMode === _cryptoEnvelope.KEY_MODE_SYMMETRIC) {",
    "    var keyValue = process.env[__JSC_KEY_ENV__];",
    '    if (keyValue === undefined) throw _credentialInputError("Set " + __JSC_KEY_ENV__ + " to the 32-byte base64url recovery key.");',
    '    return { mode: "key", key: _decodeBase64Url(keyValue, 32, __JSC_KEY_ENV__) };',
    "  }",
    "  if (keyMode === _cryptoEnvelope.KEY_MODE_PASSWORD) {",
    "    var passwordValue = process.env.JSCLOAK_PASSWORD;",
    '    if (passwordValue === undefined) throw _credentialInputError("Set JSCLOAK_PASSWORD to the passphrase for this artifact.");',
    '    var passwordLength = Buffer.byteLength(passwordValue, "utf8");',
    '    if (passwordLength < 1 || passwordLength > 1024) throw _credentialInputError("JSCLOAK_PASSWORD must encode to 1–1024 UTF-8 bytes.");',
    '    return { mode: "password", password: Buffer.from(passwordValue, "utf8") };',
    "  }",
    "  if (keyMode === _cryptoEnvelope.KEY_MODE_RECIPIENTS) {",
    "    var privateKeyValue = process.env.JSCLOAK_PRIVATE_KEYS;",
    '    if (privateKeyValue === undefined) throw _credentialInputError("Set JSCLOAK_PRIVATE_KEYS to a JSON array of base64url X25519 private keys.");',
    '    if (Buffer.byteLength(privateKeyValue, "utf8") > 4096) throw _credentialInputError("JSCLOAK_PRIVATE_KEYS exceeds the 4096-byte limit.");',
    "    var encodedKeys;",
    '    try { encodedKeys = JSON.parse(privateKeyValue); } catch (_) { throw _credentialInputError("JSCLOAK_PRIVATE_KEYS must be a JSON array."); }',
    '    if (!Array.isArray(encodedKeys) || encodedKeys.length < 1 || encodedKeys.length > 16) throw _credentialInputError("JSCLOAK_PRIVATE_KEYS must contain between 1 and 16 keys.");',
    "    var privateKeys = [];",
    "    try { for (var i = 0; i < encodedKeys.length; i++) privateKeys.push(_decodeBase64Url(encodedKeys[i], 32, \"recipient private key\")); }",
    "    catch (error) { for (var j = 0; j < privateKeys.length; j++) privateKeys[j].fill(0); throw error; }",
    '    return { mode: "recipients", privateKeys: privateKeys };',
    "  }",
    '  throw new Error("Unsupported protected-artifact credential mode.");',
    "}",
    "function _wipeCredentials(credentials) {",
    "  if (!credentials) return;",
    "  if (Buffer.isBuffer(credentials.key)) credentials.key.fill(0);",
    "  if (Buffer.isBuffer(credentials.password)) credentials.password.fill(0);",
    "  if (Array.isArray(credentials.privateKeys)) for (var i = 0; i < credentials.privateKeys.length; i++) if (Buffer.isBuffer(credentials.privateKeys[i])) credentials.privateKeys[i].fill(0);",
    "}",
    "function _openArtifact(sealed, provider) {",
    "  var parsed = _cryptoEnvelope.parseEnvelope(sealed);",
    "  var credentials = _getCredentials(parsed.keyMode);",
    "  try { return _cryptoApi.openPayload(sealed, credentials, provider); }",
    "  finally { _wipeCredentials(credentials); }",
    "}",
    "__JSC_JS_VM_SOURCE__",
    "__JSC_WASM_VM_SOURCE__",
    "function _run() {",
    '  if (typeof WebAssembly !== "object" || typeof WebAssembly.Module !== "function") throw new Error("Portable locked artifacts require Node.js WebAssembly support.");',
    '  var cryptoBytes = Buffer.from(__JSC_CRYPTO_WASM_B64__, "base64");',
    "  var provider;",
    "  try { provider = _wasmCryptoProvider.createWasmProvider(cryptoBytes); }",
    '  catch (_) { throw new Error("Portable cryptographic helper is unavailable."); }',
    "  finally { cryptoBytes.fill(0); }",
    '  var sealed = Buffer.from(__JSC_SEALED_B64__, "base64");',
    "  var opened;",
    "  try { opened = _openArtifact(sealed, provider); }",
    "  catch (error) {",
    '    if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") throw new Error("Unable to unlock: the credential is invalid or the protected payload is damaged.");',
    '    if (error && error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT") throw error;',
    '    throw new Error("Invalid protected artifact.");',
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
    "    try { return _buildJsVm(bundle.vmImage, globals); } catch (_) { bundle.vmImage.fill(0); return null; }",
    "  }",
    "  if (forceJs) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; }",
    "  else if (forceWasm) { vmExec = tryWasm(); if (vmExec) selectedTier = \"wasm\"; if (!vmExec) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; } }",
    "  else { vmExec = tryNative(); if (vmExec) selectedTier = \"native\"; if (!vmExec) { vmExec = tryWasm(); if (vmExec) selectedTier = \"wasm\"; } if (!vmExec) { vmExec = tryJs(); if (vmExec) selectedTier = \"js\"; } }",
    "  if (!vmExec) { bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0); bundle.vmImage.fill(0); throw new Error(\"No packaged, compatible VM runtime is available.\"); }",
    '  if (selectedTier === "js" && process.env.JSCLOAK_SUPPRESS_FALLBACK_WARNING !== "1") { try { process.stderr.write("[jscloak] Warning: executing the JavaScript fallback tier from this portable artifact.\\n"); } catch (_) {} }',
    "  bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0);",
    "  if (selectedTier !== \"js\") bundle.vmImage.fill(0);",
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
    "module.exports = _run();",
  ].join("\n");

  return source
    .replace("__JSC_ENVELOPE_SOURCE__", () => envelopeSource)
    .replace("__JSC_CRYPTO_SOURCE__", () => cryptoSource)
    .replace("__JSC_LOCKED_SOURCE__", () => lockedPayloadSource)
    .replace("__JSC_WASM_PROVIDER_SOURCE__", () => wasmProviderSource)
    .replace("__JSC_JS_VM_SOURCE__", () => jsVmSource)
    .replace("__JSC_WASM_VM_SOURCE__", () => wasmVmSource)
    .replaceAll("__JSC_KEY_ENV__", JSON.stringify(keyEnv))
    .replace("__JSC_CRYPTO_WASM_B64__", () => JSON.stringify(providerB64))
    .replace("__JSC_SEALED_B64__", () => JSON.stringify(sealedB64));
}

module.exports = { buildPortableMinimalCryptoLoader };
