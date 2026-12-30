"use strict";

const path = require("node:path");

function loadNativeProvider(options = {}) {
  const addonPath = path.resolve(
    options.path || path.join(__dirname, "..", "..", "build", "crypto_provider.node")
  );
  let provider;
  try {
    provider = require(addonPath);
  } catch (error) {
    const wrapped = new Error(
      "The native cryptographic provider is not built. Run node scripts/build-crypto-provider.js first."
    );
    wrapped.cause = error;
    throw wrapped;
  }
  const required = [
    "aeadEncrypt",
    "aeadDecrypt",
    "argon2id",
    "hpkeSeal",
    "hpkeOpen",
    "x25519Public",
    "wipe",
  ];
  for (const method of required) {
    if (typeof provider[method] !== "function") {
      throw new Error("Native cryptographic provider is missing method: " + method);
    }
  }
  return provider;
}

module.exports = { loadNativeProvider };
