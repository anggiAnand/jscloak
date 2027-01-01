"use strict";

const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..", "..");

function buildMinimalCryptoLoader({
  sealedEnvelope,
  cryptoProviderBytes,
  keyEnv = "JSCLOAK_KEY",
  target = null,
}) {
  if (!Buffer.isBuffer(sealedEnvelope) || sealedEnvelope.length < 1) {
    throw new TypeError("Minimal loader requires a serialized cryptographic envelope.");
  }
  if (!Buffer.isBuffer(cryptoProviderBytes) || cryptoProviderBytes.length < 1) {
    throw new TypeError("Minimal loader requires the native cryptographic provider binary.");
  }
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyEnv)) {
    throw new TypeError("The symmetric-key environment variable name is invalid.");
  }
  if (!target || typeof target.platform !== "string" || typeof target.arch !== "string") {
    throw new TypeError("Minimal loader target platform and architecture are required.");
  }

  // Embed the same reference implementation used by Phase 3/4 tests. The
  // small CommonJS wrappers only resolve its two local modules and Node crypto.
  const envelopeSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "envelope.js"), "utf8");
  const cryptoSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "crypto.js"), "utf8");
  const lockedPayloadSource = fs.readFileSync(path.join(ROOT, "src", "crypto", "locked_payload.js"), "utf8");
  const promptSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_prompt.js"), "utf8");
  const storeSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_store.js"), "utf8");
  const flowSource = fs.readFileSync(path.join(ROOT, "src", "runtime", "credential_flow.js"), "utf8");
  const sealedB64 = sealedEnvelope.toString("base64");
  const providerB64 = cryptoProviderBytes.toString("base64");

  return `#!/usr/bin/env node
/* Protected by JSCloak */
"use strict";

var _cr = require("node:crypto");
var _fs = require("node:fs");
var _os = require("node:os");
var _path = require("node:path");
var _tty = require("node:tty");
var _childProcess = require("node:child_process");

var _cryptoEnvelope = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  var require = function(id) {
    if (id === "node:crypto") return _cr;
    throw new Error("E0");
  };
  ${envelopeSource}
  return module.exports;
})();

var _cryptoApi = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  var require = function(id) {
    if (id === "node:crypto") return _cr;
    if (id === "./envelope") return _cryptoEnvelope;
    throw new Error("E0");
  };
  ${cryptoSource}
  return module.exports;
})();

var _lockedPayload = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  var require = function(id) {
    if (id === "./envelope") return _cryptoEnvelope;
    throw new Error("E0");
  };
  ${lockedPayloadSource}
  return module.exports;
})();

var _credentialPrompt = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  var require = function(id) {
    if (id === "node:fs") return _fs;
    if (id === "node:tty") return _tty;
    throw new Error("E0");
  };
  ${promptSource}
  return module.exports;
})();

var _credentialStore = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  var require = function(id) {
    if (id === "node:crypto") return _cr;
    if (id === "node:child_process") return _childProcess;
    throw new Error("E0");
  };
  ${storeSource}
  return module.exports;
})();

var _credentialFlow = (function() {
  var module = { exports: {} };
  var exports = module.exports;
  ${flowSource}
  return module.exports;
})();

var _cleanupQueue = [];
var _cleanupHookInstalled = false;

function _queueCleanup(directory, filename) {
  _cleanupQueue.push([directory, filename]);
  if (!_cleanupHookInstalled) {
    _cleanupHookInstalled = true;
    process.once("exit", function() {
      for (var i = 0; i < _cleanupQueue.length; i++) {
        var item = _cleanupQueue[i];
        try { if (item[1] && _fs.existsSync(item[1])) _fs.unlinkSync(item[1]); } catch (_) {}
        try { if (item[0] && _fs.existsSync(item[0])) _fs.rmdirSync(item[0]); } catch (_) {}
      }
    });
  }
}

function _loadNativeAddon(bytes, label) {
  var directory = _fs.mkdtempSync(_path.join(_os.tmpdir(), ".jsc_" + label + "_"));
  var filename = _path.join(directory, label + ".node");
  var loaded = false;
  var addon = { exports: {} };
  try {
    _fs.writeFileSync(filename, bytes, { mode: 0o600, flag: "wx" });
    process.dlopen(addon, filename);
    loaded = true;
    if (process.platform === "win32") {
      _queueCleanup(directory, filename);
    } else {
      try { _fs.unlinkSync(filename); } catch (_) {}
      try { _fs.rmdirSync(directory); } catch (_) {}
    }
    return addon.exports;
  } catch (_) {
    if (process.platform === "win32") {
      // dlopen can fail after Windows has mapped enough of the image to hold
      // the file open. Always defer a second cleanup attempt until process exit.
      _queueCleanup(directory, filename);
    } else {
      try { if (_fs.existsSync(filename)) _fs.unlinkSync(filename); } catch (_) {}
      try { if (_fs.existsSync(directory)) _fs.rmdirSync(directory); } catch (_) {}
    }
    throw new Error("E0");
  }
}

async function _run() {
  if (process.platform !== ${JSON.stringify(target.platform)} ||
      process.arch !== ${JSON.stringify(target.arch)}) {
    throw new Error("This protected artifact targets a different platform or architecture.");
  }

  var _providerBytes = Buffer.from(${JSON.stringify(providerB64)}, "base64");
  var _provider;
  try { _provider = _loadNativeAddon(_providerBytes, "crypto_provider"); }
  finally { _providerBytes.fill(0); }

  var _sealed = Buffer.from(${JSON.stringify(sealedB64)}, "base64");
  var _opened;
  try {
    var _flags = _credentialFlow.parseRuntimeFlags(process.argv);
    _opened = await _credentialFlow.resolveCredential({
      sealed: _sealed,
      provider: _provider,
      cryptoApi: _cryptoApi,
      envelope: _cryptoEnvelope,
      prompt: _credentialPrompt,
      store: _credentialStore,
      keyEnv: ${JSON.stringify(keyEnv)},
      flags: _flags
    });
    if (_opened.forgotten) return undefined;
  } catch (error) {
    if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") throw error;
    if (error && error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT") throw error;
    if (error && error.code === "ERR_JSCLOAK_PROMPT_CANCELLED") throw error;
    throw new Error("Invalid protected artifact.");
  } finally {
    _sealed.fill(0);
  }

  var _plain = _opened.plaintext;
  var _bundle;
  try {
    _bundle = _lockedPayload.parseLockedPayload(_plain);
  } catch (_) {
    _plain.fill(0);
    throw new Error("Invalid protected artifact.");
  }
  if (_bundle.version !== 1) {
    _plain.fill(0);
    _bundle.nativeBytes.fill(0);
    _bundle.wasmBytes.fill(0);
    _bundle.vmImage.fill(0);
    throw new Error("Invalid protected artifact.");
  }
  if (_bundle.target.platform !== process.platform || _bundle.target.arch !== process.arch) {
    _plain.fill(0);
    _bundle.nativeBytes.fill(0);
    throw new Error("This protected artifact targets a different platform or architecture.");
  }

  // The VM runtime addon is not loaded, mapped, or initialized until after
  // the complete envelope and payload AEAD tag have been verified.
  var _runtimeInit;
  try {
    _runtimeInit = _loadNativeAddon(_bundle.nativeBytes, "locked_runtime");
  } finally {
    _bundle.nativeBytes.fill(0);
    _plain.fill(0);
  }
  if (typeof _runtimeInit !== "function") throw new Error("E0");

  var _zeroProof = Buffer.alloc(32);
  var _vmExec;
  try {
    _vmExec = _runtimeInit({
      require: require,
      process: process,
      Buffer: Buffer,
      console: console,
      __jsc_vm: null
    }, _zeroProof);
  } finally {
    _zeroProof.fill(0);
  }
  if (typeof _vmExec !== "function") throw new Error("E0");

  var _meta = _opened && _bundle;
  var _modMap = Object.create(null);
  for (var i = 0; i < _meta.modules.length; i++) {
    _modMap[String(_meta.modules[i].id)] = _meta.modules[i];
  }
  var _cache = Object.create(null);
  function _requireModule(id) {
    var cacheKey = String(id);
    if (Object.prototype.hasOwnProperty.call(_cache, cacheKey)) return _cache[cacheKey].exports;
    var record = _modMap[cacheKey];
    if (!record) throw new Error("E0");
    // Keep the application entry module separate from the outer loader module.
    // The outer module exports _execution (a Promise); reusing it here makes
    // CommonJS entry exports accidentally resolve the Promise to itself.
    var currentModule = { exports: {}, id: cacheKey, filename: __filename, loaded: false };
    _cache[cacheKey] = currentModule;
    _vmExec(record.vmEntryFnId, currentModule.exports, [
      currentModule.exports,
      _requireModule,
      currentModule,
      __filename,
      __dirname
    ]);
    currentModule.loaded = true;
    return currentModule.exports;
  }

  return _requireModule(_meta.entryId);
}

var _execution = _run();
if (require.main === module) {
  _execution.catch(function(error) {
    if (error && error.code === "ERR_JSCLOAK_PROMPT_CANCELLED") {
      process.stderr.write("[jscloak] Credential prompt cancelled." + String.fromCharCode(10));
      process.exitCode = error.signal === "SIGINT" ? 130 : (error.signal === "SIGTERM" ? 143 : 1);
      return;
    }
    process.stderr.write((error && error.message ? error.message : "Invalid protected artifact.") + String.fromCharCode(10));
    process.exitCode = 1;
  });
} else {
  module.exports = _execution;
}
`;
}

module.exports = { buildMinimalCryptoLoader };
