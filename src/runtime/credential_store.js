"use strict";

const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");

const SERVICE = "com.jscloak.protected-artifact.v1";
const BUNDLE_FINGERPRINT_DOMAIN = Buffer.from("JSCLOAK/BUNDLE-FINGERPRINT/V1\0", "ascii");
const BASE64URL_ALPHABET = Buffer.from(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
  "ascii"
);

function encodeBase64UrlBytes(input) {
  const output = Buffer.alloc(Math.ceil(input.length * 8 / 6));
  let offset = 0;
  for (let index = 0; index < input.length; index += 3) {
    const remaining = input.length - index;
    const value = (input[index] << 16) |
      ((remaining > 1 ? input[index + 1] : 0) << 8) |
      (remaining > 2 ? input[index + 2] : 0);
    output[offset++] = BASE64URL_ALPHABET[(value >>> 18) & 63];
    output[offset++] = BASE64URL_ALPHABET[(value >>> 12) & 63];
    if (remaining > 1) output[offset++] = BASE64URL_ALPHABET[(value >>> 6) & 63];
    if (remaining > 2) output[offset++] = BASE64URL_ALPHABET[value & 63];
  }
  return output;
}

function decodeBase64UrlBytes(encoded) {
  if (!Buffer.isBuffer(encoded) || encoded.length !== 43) return null;
  const output = Buffer.alloc(32);
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (const byte of encoded) {
    const value = BASE64URL_ALPHABET.indexOf(byte);
    if (value < 0) {
      output.fill(0);
      return null;
    }
    accumulator = (accumulator << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (offset >= output.length) {
        output.fill(0);
        return null;
      }
      output[offset++] = (accumulator >>> bits) & 0xff;
      accumulator &= (1 << bits) - 1;
    }
  }
  if (offset !== 32 || bits !== 2 || accumulator !== 0) {
    output.fill(0);
    return null;
  }
  return output;
}

function bundleFingerprint(bundleId) {
  if (!Buffer.isBuffer(bundleId) && !(bundleId instanceof Uint8Array)) {
    throw new TypeError("bundleId must be a byte buffer.");
  }
  const bytes = Buffer.from(bundleId);
  if (bytes.length !== 16) {
    bytes.fill(0);
    throw new TypeError("bundleId must be exactly 16 bytes.");
  }
  try {
    return createHash("sha256")
      .update(BUNDLE_FINGERPRINT_DOMAIN)
      .update(bytes)
      .digest("hex")
      .slice(0, 24);
  } finally {
    bytes.fill(0);
  }
}

function validFingerprint(value) {
  return typeof value === "string" && /^[a-f0-9]{24}$/.test(value);
}

function runSecretTool(args, input = undefined, spawn = spawnSync) {
  try {
    return spawn("secret-tool", args, {
      input,
      encoding: null,
      timeout: 10000,
      maxBuffer: 64 * 1024,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch {
    return null;
  }
}

function getLinuxSecretTool(fingerprint, spawn) {
  const result = runSecretTool(["lookup", "service", SERVICE, "bundle", fingerprint], undefined, spawn);
  if (!result || result.error || result.status !== 0 || !Buffer.isBuffer(result.stdout)) {
    return { available: Boolean(result && !result.error), key: null };
  }
  const output = result.stdout;
  try {
    // secret-tool writes the stored line followed by one transport newline.
    const length = output.length && output[output.length - 1] === 0x0a
      ? output.length - 1
      : output.length;
    const key = decodeBase64UrlBytes(output.subarray(0, length));
    if (!key) return { available: true, key: null };
    return { available: true, key };
  } finally {
    output.fill(0);
  }
}

function storeLinuxSecretTool(fingerprint, dek, spawn) {
  const encoded = encodeBase64UrlBytes(dek);
  try {
    const result = runSecretTool([
      "store",
      "--label=JSCloak protected artifact",
      "service", SERVICE,
      "bundle", fingerprint,
    ], encoded, spawn);
    return {
      available: Boolean(result && !result.error && result.status === 0),
      stored: Boolean(result && !result.error && result.status === 0),
    };
  } finally {
    encoded.fill(0);
  }
}

function deleteLinuxSecretTool(fingerprint, spawn) {
  const result = runSecretTool(["clear", "service", SERVICE, "bundle", fingerprint], undefined, spawn);
  return {
    available: Boolean(result && !result.error && result.status === 0),
    deleted: Boolean(result && !result.error && result.status === 0),
  };
}

function getStoredDek(fingerprint, provider = null, options = {}) {
  if (!validFingerprint(fingerprint)) throw new TypeError("Invalid bundle fingerprint.");
  const platform = options.platform || process.platform;
  if (platform === "linux") return getLinuxSecretTool(fingerprint, options.spawn || spawnSync);
  if (!provider || typeof provider.credentialStoreGet !== "function") {
    return { available: false, key: null };
  }
  try {
    const key = provider.credentialStoreGet(fingerprint);
    if (key === null || key === undefined) return { available: true, key: null };
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      if (Buffer.isBuffer(key)) key.fill(0);
      return { available: true, key: null };
    }
    return { available: true, key };
  } catch {
    return { available: false, key: null };
  }
}

function storeDek(fingerprint, dek, provider = null, options = {}) {
  if (!validFingerprint(fingerprint)) throw new TypeError("Invalid bundle fingerprint.");
  if (!Buffer.isBuffer(dek) || dek.length !== 32) throw new TypeError("DEK must be a 32-byte Buffer.");
  const platform = options.platform || process.platform;
  if (platform === "linux") return storeLinuxSecretTool(fingerprint, dek, options.spawn || spawnSync);
  if (!provider || typeof provider.credentialStoreSet !== "function") {
    return { available: false, stored: false };
  }
  try {
    return { available: true, stored: provider.credentialStoreSet(fingerprint, dek) === true };
  } catch {
    return { available: false, stored: false };
  }
}

function forgetDek(fingerprint, provider = null, options = {}) {
  if (!validFingerprint(fingerprint)) throw new TypeError("Invalid bundle fingerprint.");
  const platform = options.platform || process.platform;
  if (platform === "linux") return deleteLinuxSecretTool(fingerprint, options.spawn || spawnSync);
  if (!provider || typeof provider.credentialStoreDelete !== "function") {
    return { available: false, deleted: false };
  }
  try {
    return { available: true, deleted: provider.credentialStoreDelete(fingerprint) === true };
  } catch {
    return { available: false, deleted: false };
  }
}

module.exports = {
  SERVICE,
  bundleFingerprint,
  encodeBase64UrlBytes,
  decodeBase64UrlBytes,
  getStoredDek,
  storeDek,
  forgetDek,
  runSecretTool,
};
