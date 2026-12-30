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
  const sealedB64 = sealedEnvelope.toString("base64");
  const providerB64 = cryptoProviderBytes.toString("base64");

  return `#!/usr/bin/env node
/* Protected by JSCloak */
"use strict";

var _cr = require("node:crypto");
var _fs = require("node:fs");
var _os = require("node:os");
var _path = require("node:path");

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

function _credentialInputError(message) {
  var error = new Error(message);
  error.code = "ERR_JSCLOAK_CREDENTIAL_INPUT";
  return error;
}

function _decodeBase64Url(value, expectedLength, label) {
  if (typeof value !== "string" ||
      value.length !== Math.ceil(expectedLength * 8 / 6) ||
      !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw _credentialInputError(label + " must be unpadded base64url of the expected length.");
  }
  var decoded = Buffer.from(value, "base64url");
  if (decoded.length !== expectedLength || decoded.toString("base64url") !== value) {
    decoded.fill(0);
    throw _credentialInputError(label + " has an invalid byte length or encoding.");
  }
  return decoded;
}

function _getCredentials(keyMode) {
  if (keyMode === _cryptoEnvelope.KEY_MODE_SYMMETRIC) {
    var keyValue = process.env[${JSON.stringify(keyEnv)}];
    if (keyValue === undefined) {
      throw _credentialInputError("Set ${keyEnv} to the 32-byte base64url recovery key.");
    }
    return { mode: "key", key: _decodeBase64Url(keyValue, 32, ${JSON.stringify(keyEnv)}) };
  }

  if (keyMode === _cryptoEnvelope.KEY_MODE_PASSWORD) {
    var passwordValue = process.env.JSCLOAK_PASSWORD;
    if (passwordValue === undefined) {
      throw _credentialInputError("Set JSCLOAK_PASSWORD to the passphrase for this artifact.");
    }
    var passwordLength = Buffer.byteLength(passwordValue, "utf8");
    if (passwordLength < 1 || passwordLength > 1024) {
      throw _credentialInputError("JSCLOAK_PASSWORD must encode to 1–1024 UTF-8 bytes.");
    }
    var password = Buffer.from(passwordValue, "utf8");
    return { mode: "password", password: password };
  }

  if (keyMode === _cryptoEnvelope.KEY_MODE_RECIPIENTS) {
    var privateKeyValue = process.env.JSCLOAK_PRIVATE_KEYS;
    if (privateKeyValue === undefined) {
      throw _credentialInputError("Set JSCLOAK_PRIVATE_KEYS to a JSON array of base64url X25519 private keys.");
    }
    if (Buffer.byteLength(privateKeyValue, "utf8") > 4096) {
      throw _credentialInputError("JSCLOAK_PRIVATE_KEYS exceeds the 4096-byte limit.");
    }
    var encodedKeys;
    try { encodedKeys = JSON.parse(privateKeyValue); } catch (_) {
      throw _credentialInputError("JSCLOAK_PRIVATE_KEYS must be a JSON array.");
    }
    if (!Array.isArray(encodedKeys) || encodedKeys.length < 1 || encodedKeys.length > 16) {
      throw _credentialInputError("JSCLOAK_PRIVATE_KEYS must contain between 1 and 16 keys.");
    }
    var privateKeys = [];
    try {
      for (var i = 0; i < encodedKeys.length; i++) {
        privateKeys.push(_decodeBase64Url(encodedKeys[i], 32, "recipient private key"));
      }
    } catch (error) {
      for (var j = 0; j < privateKeys.length; j++) privateKeys[j].fill(0);
      throw error;
    }
    return { mode: "recipients", privateKeys: privateKeys };
  }

  throw new Error("Unsupported protected-artifact credential mode.");
}

function _wipeCredentials(credentials) {
  if (!credentials) return;
  if (Buffer.isBuffer(credentials.key)) credentials.key.fill(0);
  if (Buffer.isBuffer(credentials.password)) credentials.password.fill(0);
  if (Array.isArray(credentials.privateKeys)) {
    for (var i = 0; i < credentials.privateKeys.length; i++) {
      if (Buffer.isBuffer(credentials.privateKeys[i])) credentials.privateKeys[i].fill(0);
    }
  }
}

function _openArtifact(sealed, provider) {
  var parsed = _cryptoEnvelope.parseEnvelope(sealed);
  var credentials = _getCredentials(parsed.keyMode);
  try {
    return _cryptoApi.openPayload(sealed, credentials, provider);
  } finally {
    _wipeCredentials(credentials);
  }
}

function _run() {
  if (process.platform !== ${JSON.stringify(target.platform)} ||
      process.arch !== ${JSON.stringify(target.arch)}) {
    throw new Error("This protected artifact targets a different platform or architecture.");
  }

  var _providerBytes = Buffer.from(${JSON.stringify(providerB64)}, "base64");
  var _provider = _loadNativeAddon(_providerBytes, "crypto_provider");
  _providerBytes.fill(0);

  var _sealed = Buffer.from(${JSON.stringify(sealedB64)}, "base64");
  var _opened;
  try {
    _opened = _openArtifact(_sealed, _provider);
  } catch (error) {
    if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") {
      throw new Error("Unable to unlock: the credential is invalid or the protected payload is damaged.");
    }
    if (error && error.code === "ERR_JSCLOAK_CREDENTIAL_INPUT") throw error;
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
    var currentModule = (record.id === _meta.entryId)
      ? module
      : { exports: {}, id: cacheKey, filename: __filename, loaded: false };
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

module.exports = _run();
`;
}

module.exports = { buildMinimalCryptoLoader };
