"use strict";

const { createHash, randomBytes } = require("node:crypto");
const envelope = require("./envelope");

const {
  KEY_MODE_SYMMETRIC,
  KEY_MODE_PASSWORD,
  KEY_MODE_RECIPIENTS,
  NONCE_BYTES,
  SALT_BYTES,
  BUNDLE_ID_BYTES,
  RECIPIENT_FINGERPRINT_BYTES,
  RECIPIENT_ENTRY_BYTES,
  MAX_RECIPIENTS,
  MAX_PAYLOAD_BYTES,
  WRAPPED_DEK_BYTES,
  ARGON2_DEFAULTS,
  validateArgon2Params,
  encodeHeader,
  serializeEnvelope,
  parseEnvelope,
} = envelope;

const KEY_WRAP_DOMAIN = Buffer.from("JSCLOAK/KEYWRAP/V1\0", "ascii");
const HPKE_INFO_DOMAIN = Buffer.from("JSCLOAK/HPKE/DEK/V1\0", "ascii");
const UNLOCK_FAILED_MESSAGE =
  "Unable to unlock: the credential is invalid or the protected payload is damaged.";

function requireProvider(provider) {
  const required = [
    "aeadEncrypt",
    "aeadDecrypt",
    "argon2id",
    "hpkeSeal",
    "hpkeOpen",
    "x25519Public",
    "wipe",
  ];
  if (!provider || required.some((name) => typeof provider[name] !== "function")) {
    throw new TypeError("A complete cryptographic provider adapter is required.");
  }
}

function asBuffer(value, name, exactLength) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array))
    throw new TypeError(name + " must be a byte buffer.");
  const result = Buffer.from(value);
  if (exactLength !== undefined && result.length !== exactLength) {
    result.fill(0);
    throw new TypeError(name + " must be exactly " + exactLength + " bytes.");
  }
  return result;
}

function randomBytesChecked(length) {
  const result = randomBytes(length);
  if (!Buffer.isBuffer(result) && !(result instanceof Uint8Array))
    throw new Error("Random source did not return bytes.");
  const bytes = Buffer.isBuffer(result) ? result : Buffer.from(result);
  if (bytes.length !== length) throw new Error("Random source returned an invalid byte count.");
  return bytes;
}

function fingerprint(publicKey) {
  return createHash("sha256").update(publicKey).digest().subarray(0, RECIPIENT_FINGERPRINT_BYTES);
}

function writeU16(value) {
  const out = Buffer.alloc(2);
  out.writeUInt16LE(value);
  return out;
}

function makeWrapContext({ keyMode, bundleId }) {
  // Canonical 34-byte context: magic, format/suite/VM versions, mode,
  // compression, flags, and bundle identifier. Payload fields are excluded
  // to avoid a cycle; the final payload AEAD authenticates the full header.
  return Buffer.concat([
    envelope.MAGIC,
    writeU16(envelope.FORMAT_VERSION),
    writeU16(envelope.AEAD_SUITE_CHACHA20_POLY1305),
    writeU16(envelope.VM_FORMAT_VERSION),
    Buffer.from([keyMode, envelope.COMPRESSION_NONE]),
    Buffer.from([0, 0]),
    bundleId,
  ]);
}

function makeWrapAad(metadata) {
  return Buffer.concat([KEY_WRAP_DOMAIN, makeWrapContext(metadata)]);
}

function makeHpkeInfo(metadata) {
  return Buffer.concat([HPKE_INFO_DOMAIN, makeWrapContext(metadata)]);
}

function wipe(provider, ...buffers) {
  for (const buffer of buffers) {
    if (!Buffer.isBuffer(buffer)) continue;
    try {
      provider.wipe(buffer);
    } catch {
      // Best effort only; always clear the caller-visible Buffer as a fallback.
    }
    buffer.fill(0);
  }
}

function readPassword(value) {
  let bytes;
  if (typeof value === "string") {
    bytes = Buffer.from(value, "utf8");
  } else {
    bytes = asBuffer(value, "password");
  }
  if (bytes.length < 1 || bytes.length > 1024) {
    bytes.fill(0);
    throw new TypeError("Password must encode to between 1 and 1024 UTF-8 bytes.");
  }
  return bytes;
}

function normalizeKeyMode(credentials, sealing) {
  if (!credentials || typeof credentials !== "object")
    throw new TypeError("Credentials must be an object.");
  const mode = credentials.mode;
  const has = (name) => Object.prototype.hasOwnProperty.call(credentials, name);
  if (mode === "key") {
    if (!has("key") || has("password") || has("publicKeys") || has("privateKeys") || has("argon2"))
      throw new TypeError("Symmetric-key mode accepts only one 32-byte key.");
    return KEY_MODE_SYMMETRIC;
  }
  if (mode === "password") {
    if (!has("password") || has("key") || has("publicKeys") || has("privateKeys"))
      throw new TypeError("Password mode accepts only one password credential.");
    return KEY_MODE_PASSWORD;
  }
  if (mode === "recipients") {
    const required = sealing ? "publicKeys" : "privateKeys";
    const forbidden = sealing ? "privateKeys" : "publicKeys";
    if (!has(required) || has("key") || has("password") || has(forbidden) || has("argon2"))
      throw new TypeError("Recipient mode accepts only the appropriate recipient key list.");
    return KEY_MODE_RECIPIENTS;
  }
  throw new TypeError("Credential mode must be key, password, or recipients.");
}

function parseRecipientEnvelope(keyEnvelope) {
  const count = keyEnvelope[0];
  const entries = [];
  for (let index = 0; index < count; index += 1) {
    const offset = 4 + index * RECIPIENT_ENTRY_BYTES;
    entries.push({
      fingerprint: Buffer.from(keyEnvelope.subarray(offset, offset + 16)),
      enc: Buffer.from(keyEnvelope.subarray(offset + 16, offset + 48)),
      wrapped: Buffer.from(keyEnvelope.subarray(offset + 48, offset + 96)),
    });
  }
  return entries;
}

function buildRecipientEnvelope(entries) {
  if (entries.length < 1 || entries.length > MAX_RECIPIENTS)
    throw new TypeError("Recipient count must be between 1 and " + MAX_RECIPIENTS + ".");
  entries.sort((a, b) => Buffer.compare(a.fingerprint, b.fingerprint));
  for (let i = 1; i < entries.length; i += 1) {
    if (Buffer.compare(entries[i - 1].fingerprint, entries[i].fingerprint) === 0)
      throw new TypeError("Duplicate recipient public keys are not allowed.");
  }
  const output = Buffer.alloc(4 + entries.length * RECIPIENT_ENTRY_BYTES);
  output[0] = entries.length;
  for (let index = 0; index < entries.length; index += 1) {
    const offset = 4 + index * RECIPIENT_ENTRY_BYTES;
    entries[index].fingerprint.copy(output, offset);
    entries[index].enc.copy(output, offset + 16);
    entries[index].wrapped.copy(output, offset + 48);
  }
  return output;
}


function generateRecoveryKey() {
  return randomBytesChecked(32);
}

function sealPayloadWithGeneratedKey(plaintext, provider, options = {}) {
  const recoveryKey = generateRecoveryKey();
  try {
    const encrypted = sealPayload(
      plaintext,
      { mode: "key", key: recoveryKey },
      provider,
      options
    );
    // Ownership of this returned key transfers to the caller. It must be
    // exported/stored separately and wiped after it is no longer required.
    return { envelope: encrypted, recoveryKey };
  } catch (error) {
    wipe(provider, recoveryKey);
    throw error;
  }
}

function sealPayload(plaintext, credentials, provider, options = {}) {
  requireProvider(provider);
  const payload = asBuffer(plaintext, "plaintext");
  let dek = null;
  let passwordBytes = null;
  let kek = null;
  let symmetricKey = null;
  const ephemeralKeys = [];

  try {
    if (payload.length < 1 || payload.length > MAX_PAYLOAD_BYTES)
      throw new RangeError("Payload must be between 1 byte and the v1 maximum.");

    const keyMode = normalizeKeyMode(credentials, true);
    const bundleId = randomBytesChecked(BUNDLE_ID_BYTES);
    const payloadNonce = randomBytesChecked(NONCE_BYTES);
    dek = randomBytesChecked(32);
    const context = { keyMode, bundleId };
    const wrapAad = makeWrapAad(context);
    const hpkeInfo = makeHpkeInfo(context);
    let keyEnvelope;

    if (keyMode === KEY_MODE_SYMMETRIC) {
      symmetricKey = asBuffer(credentials.key, "symmetric key", 32);
      const wrapNonce = randomBytesChecked(NONCE_BYTES);
      const wrapped = provider.aeadEncrypt(symmetricKey, wrapNonce, wrapAad, dek);
      if (!Buffer.isBuffer(wrapped) || wrapped.length !== WRAPPED_DEK_BYTES)
        throw new Error("Provider returned an invalid symmetric DEK wrapper.");
      keyEnvelope = Buffer.concat([wrapNonce, wrapped]);
    } else if (keyMode === KEY_MODE_PASSWORD) {
      passwordBytes = readPassword(credentials.password);
      const salt = randomBytesChecked(SALT_BYTES);
      const params = validateArgon2Params(credentials.argon2 || options.argon2 || ARGON2_DEFAULTS);
      kek = provider.argon2id(
        passwordBytes, salt, params.memoryKiB, params.passes, params.lanes
      );
      if (!Buffer.isBuffer(kek) || kek.length !== 32)
        throw new Error("Provider returned an invalid Argon2id key.");
      const wrapNonce = randomBytesChecked(NONCE_BYTES);
      const wrapped = provider.aeadEncrypt(kek, wrapNonce, wrapAad, dek);
      if (!Buffer.isBuffer(wrapped) || wrapped.length !== WRAPPED_DEK_BYTES)
        throw new Error("Provider returned an invalid password DEK wrapper.");
      const paramsBytes = Buffer.alloc(12);
      paramsBytes.writeUInt32LE(params.memoryKiB, 0);
      paramsBytes.writeUInt32LE(params.passes, 4);
      paramsBytes.writeUInt32LE(params.lanes, 8);
      keyEnvelope = Buffer.concat([salt, paramsBytes, wrapNonce, wrapped]);
    } else {
      if (!Array.isArray(credentials.publicKeys) ||
          credentials.publicKeys.length < 1 ||
          credentials.publicKeys.length > MAX_RECIPIENTS)
        throw new TypeError("publicKeys must contain between 1 and " + MAX_RECIPIENTS + " X25519 keys.");
      const entries = [];
      for (const rawPublicKey of credentials.publicKeys) {
        const publicKey = asBuffer(rawPublicKey, "recipient public key", 32);
        const ephemeralPrivateKey = randomBytesChecked(32);
        ephemeralKeys.push(ephemeralPrivateKey);
        const sealed = provider.hpkeSeal(
          ephemeralPrivateKey, publicKey, hpkeInfo, wrapAad, dek
        );
        if (!sealed || !Buffer.isBuffer(sealed.enc) || sealed.enc.length !== 32 ||
            !Buffer.isBuffer(sealed.ciphertext) || sealed.ciphertext.length !== WRAPPED_DEK_BYTES)
          throw new Error("Provider returned an invalid HPKE DEK wrapper.");
        entries.push({
          fingerprint: fingerprint(publicKey),
          enc: sealed.enc,
          wrapped: sealed.ciphertext,
        });
      }
      keyEnvelope = buildRecipientEnvelope(entries);
    }

    const header = encodeHeader({
      keyMode,
      bundleId,
      payloadNonce,
      plaintextLength: payload.length,
      ciphertextLength: payload.length,
      keyEnvelope,
    });
    const encryptedPayload = provider.aeadEncrypt(dek, payloadNonce, header, payload);
    if (!Buffer.isBuffer(encryptedPayload) ||
        encryptedPayload.length !== payload.length + envelope.AEAD_TAG_BYTES) {
      throw new Error("Provider returned an invalid payload ciphertext.");
    }
    return serializeEnvelope(header, encryptedPayload);
  } finally {
    wipe(provider, payload, dek, passwordBytes, kek, symmetricKey, ...ephemeralKeys);
  }
}

function unlockFailure() {
  const error = new Error(UNLOCK_FAILED_MESSAGE);
  error.code = "ERR_JSCLOAK_UNLOCK_FAILED";
  return error;
}

function openPayload(input, credentials, provider, options = {}) {
  requireProvider(provider);
  const parsed = parseEnvelope(input); // Structural errors remain distinct from authentication errors.
  const requestedMode = normalizeKeyMode(credentials, false);
  if (requestedMode !== parsed.keyMode) throw unlockFailure();

  const context = { keyMode: parsed.keyMode, bundleId: parsed.bundleId };
  const wrapAad = makeWrapAad(context);
  const hpkeInfo = makeHpkeInfo(context);
  let passwordBytes = null;
  let kek = null;
  let symmetricKey = null;
  let dek = null;
  let plaintext = null;
  let plaintextTransferred = false;
  const temporaryPrivateKeys = [];

  // Own and validate all recipient credentials before attempting HPKE. Invalid
  // caller input is a TypeError; authentication failures remain generic unlock failures.
  if (parsed.keyMode === KEY_MODE_RECIPIENTS) {
    if (!Array.isArray(credentials.privateKeys) || credentials.privateKeys.length === 0)
      throw unlockFailure();
    if (credentials.privateKeys.length > MAX_RECIPIENTS)
      throw new TypeError("privateKeys must contain at most " + MAX_RECIPIENTS + " recipient keys.");
    try {
      for (const rawPrivateKey of credentials.privateKeys) {
        temporaryPrivateKeys.push(asBuffer(rawPrivateKey, "recipient private key", 32));
      }
    } catch (error) {
      wipe(provider, ...temporaryPrivateKeys);
      throw error;
    }
  }

  try {
    if (parsed.keyMode === KEY_MODE_SYMMETRIC) {
      symmetricKey = asBuffer(credentials.key, "symmetric key", 32);
      const wrapNonce = parsed.keyEnvelope.subarray(0, NONCE_BYTES);
      const wrapped = parsed.keyEnvelope.subarray(NONCE_BYTES);
      dek = provider.aeadDecrypt(symmetricKey, wrapNonce, wrapAad, wrapped);
    } else if (parsed.keyMode === KEY_MODE_PASSWORD) {
      passwordBytes = readPassword(credentials.password);
      const salt = parsed.keyEnvelope.subarray(0, SALT_BYTES);
      const memoryKiB = parsed.keyEnvelope.readUInt32LE(SALT_BYTES);
      const passes = parsed.keyEnvelope.readUInt32LE(SALT_BYTES + 4);
      const lanes = parsed.keyEnvelope.readUInt32LE(SALT_BYTES + 8);
      const params = validateArgon2Params({ memoryKiB, passes, lanes });
      kek = provider.argon2id(
        passwordBytes, salt, params.memoryKiB, params.passes, params.lanes
      );
      const nonceOffset = SALT_BYTES + 12;
      const wrapNonce = parsed.keyEnvelope.subarray(nonceOffset, nonceOffset + NONCE_BYTES);
      const wrapped = parsed.keyEnvelope.subarray(nonceOffset + NONCE_BYTES);
      dek = provider.aeadDecrypt(kek, wrapNonce, wrapAad, wrapped);
    } else {
      const entries = parseRecipientEnvelope(parsed.keyEnvelope);
      const byFingerprint = new Map(entries.map((entry) => [entry.fingerprint.toString("hex"), entry]));
      for (const privateKey of temporaryPrivateKeys) {
        const publicKey = provider.x25519Public(privateKey);
        if (!Buffer.isBuffer(publicKey) || publicKey.length !== 32) continue;
        const entry = byFingerprint.get(fingerprint(publicKey).toString("hex"));
        if (!entry) continue;

        // A fingerprint is only a lookup hint. Failed HPKE authentication must
        // not prevent later candidate credentials from being tried.
        let candidateDek = null;
        try {
          candidateDek = provider.hpkeOpen(entry.enc, privateKey, hpkeInfo, wrapAad, entry.wrapped);
        } catch {
          continue;
        }
        if (Buffer.isBuffer(candidateDek) && candidateDek.length === 32) {
          dek = candidateDek;
          break;
        }
        wipe(provider, candidateDek);
      }
    }

    if (!Buffer.isBuffer(dek) || dek.length !== 32) throw unlockFailure();
    plaintext = provider.aeadDecrypt(
      dek, parsed.payloadNonce, parsed.header, parsed.ciphertextAndTag
    );
    if (!Buffer.isBuffer(plaintext) || plaintext.length !== parsed.plaintextLength) {
      throw unlockFailure();
    }
    const result = {
      plaintext,
      metadata: Object.freeze({
        bundleId: Buffer.from(parsed.bundleId),
        vmFormatVersion: parsed.vmFormatVersion,
        keyMode: parsed.keyMode,
      }),
    };
    if (options && options.includeDek === true) {
      // The opt-in copy transfers to the caller; the working DEK is still
      // wiped by the finally block below.
      result.dataEncryptionKey = Buffer.from(dek);
    }
    plaintextTransferred = true;
    return result;
  } catch (error) {
    if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") throw error;
    throw unlockFailure();
  } finally {
    if (!plaintextTransferred) wipe(provider, plaintext);
    wipe(provider, passwordBytes, kek, symmetricKey, dek, ...temporaryPrivateKeys);
  }
}


function openPayloadWithDek(input, dataEncryptionKey, provider) {
  requireProvider(provider);
  const parsed = parseEnvelope(input);
  let dek = null;
  let plaintext = null;
  let plaintextTransferred = false;
  try {
    dek = asBuffer(dataEncryptionKey, "data encryption key", 32);
    try {
      plaintext = provider.aeadDecrypt(
        dek, parsed.payloadNonce, parsed.header, parsed.ciphertextAndTag
      );
    } catch {
      throw unlockFailure();
    }
    if (!Buffer.isBuffer(plaintext) || plaintext.length !== parsed.plaintextLength) {
      throw unlockFailure();
    }
    const result = {
      plaintext,
      metadata: Object.freeze({
        bundleId: Buffer.from(parsed.bundleId),
        vmFormatVersion: parsed.vmFormatVersion,
        keyMode: parsed.keyMode,
      }),
    };
    plaintextTransferred = true;
    return result;
  } catch (error) {
    if (error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED") throw error;
    throw unlockFailure();
  } finally {
    if (!plaintextTransferred) wipe(provider, plaintext);
    wipe(provider, dek);
  }
}

module.exports = {
  UNLOCK_FAILED_MESSAGE,
  makeWrapContext,
  makeWrapAad,
  makeHpkeInfo,
  fingerprint,
  generateRecoveryKey,
  sealPayloadWithGeneratedKey,
  sealPayload,
  openPayload,
  openPayloadWithDek,
};

[executed on device: archlinux (f18e9b75-8635-47d1-906b-8bda4cddedc9)]