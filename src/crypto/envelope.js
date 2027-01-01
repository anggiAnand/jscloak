"use strict";

const MAGIC = Buffer.from([0x4a, 0x53, 0x43, 0x4c, 0x4f, 0x41, 0x4b, 0x00]); // JSCLOAK\0
const FORMAT_VERSION = 1;
const AEAD_SUITE_CHACHA20_POLY1305 = 1;
const VM_FORMAT_VERSION = 1;
const COMPRESSION_NONE = 0;

const KEY_MODE_SYMMETRIC = 1;
const KEY_MODE_PASSWORD = 2;
const KEY_MODE_RECIPIENTS = 3;

const FIXED_HEADER_BYTES = 68;
const AEAD_TAG_BYTES = 16;
const SYMMETRIC_KEY_BYTES = 32;
const NONCE_BYTES = 12;
const SALT_BYTES = 16;
const BUNDLE_ID_BYTES = 16;

const MAX_PAYLOAD_BYTES = 256 * 1024 * 1024;
const MAX_HEADER_BYTES = 0xffff;
const MAX_RECIPIENTS = 16;
const MIN_ENVELOPE_BYTES = FIXED_HEADER_BYTES + AEAD_TAG_BYTES;
const MAX_ENVELOPE_BYTES = MAX_PAYLOAD_BYTES + MAX_HEADER_BYTES + AEAD_TAG_BYTES;
const RECIPIENT_FINGERPRINT_BYTES = 16;

const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(Uint8Array.prototype);
const TYPED_ARRAY_GETTERS = Object.freeze({
  tag: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, Symbol.toStringTag).get,
  buffer: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "buffer").get,
  byteOffset: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteOffset").get,
  byteLength: Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, "byteLength").get,
});

function toEnvelopeBuffer(input, maximumLength = MAX_ENVELOPE_BYTES) {
  let tag;
  let backing;
  let byteOffset;
  let byteLength;
  try {
    tag = TYPED_ARRAY_GETTERS.tag.call(input);
    backing = TYPED_ARRAY_GETTERS.buffer.call(input);
    byteOffset = TYPED_ARRAY_GETTERS.byteOffset.call(input);
    byteLength = TYPED_ARRAY_GETTERS.byteLength.call(input);
  } catch {
    throw new TypeError("Envelope input must be a genuine Uint8Array or Buffer view.");
  }
  if (tag !== "Uint8Array") {
    throw new TypeError("Envelope input must be a Buffer or Uint8Array.");
  }
  // Reject based on intrinsic view dimensions before creating even a zero-copy
  // Buffer view. In particular, do not clone an oversized genuine Uint8Array.
  if (byteLength < MIN_ENVELOPE_BYTES)
    throw new EnvelopeFormatError("Envelope is truncated.");
  if (byteLength > maximumLength)
    throw new EnvelopeFormatError("Envelope exceeds the maximum accepted size.");
  try {
    // Re-wrap using intrinsic dimensions so instance getters cannot spoof the
    // parser's length. Preserve the previous copy semantics for Uint8Array
    // inputs while keeping Buffer parsing zero-copy.
    const view = Buffer.from(backing, byteOffset, byteLength);
    return Buffer.isBuffer(input) ? view : Buffer.from(view);
  } catch {
    throw new TypeError("Envelope input is detached or is not a valid byte view.");
  }
}
const HPKE_ENCAPSULATED_KEY_BYTES = 32;
const WRAPPED_DEK_BYTES = SYMMETRIC_KEY_BYTES + AEAD_TAG_BYTES;
const RECIPIENT_ENTRY_BYTES =
  RECIPIENT_FINGERPRINT_BYTES + HPKE_ENCAPSULATED_KEY_BYTES + WRAPPED_DEK_BYTES;

const ARGON2_DEFAULTS = Object.freeze({
  memoryKiB: 64 * 1024,
  passes: 3,
  lanes: 4,
});
const ARGON2_LIMITS = Object.freeze({
  minMemoryKiB: 8,
  maxMemoryKiB: 64 * 1024,
  maxWorkKiBPasses: 256 * 1024,
  minPasses: 1,
  maxPasses: 10,
  minLanes: 1,
  maxLanes: 16,
});

class EnvelopeFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "EnvelopeFormatError";
  }
}

function assertBuffer(value, name) {
  if (!Buffer.isBuffer(value)) throw new TypeError(name + " must be a Buffer.");
  return value;
}

function uint16(value, name) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff)
    throw new TypeError(name + " must be an unsigned 16-bit integer.");
  return value;
}

function uint32(value, name) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff)
    throw new TypeError(name + " must be an unsigned 32-bit integer.");
  return value;
}

function validateArgon2Params(params) {
  const value = { ...ARGON2_DEFAULTS, ...(params || {}) };
  uint32(value.memoryKiB, "Argon2 memoryKiB");
  uint32(value.passes, "Argon2 passes");
  uint32(value.lanes, "Argon2 lanes");
  if (value.lanes < ARGON2_LIMITS.minLanes || value.lanes > ARGON2_LIMITS.maxLanes ||
      value.passes < ARGON2_LIMITS.minPasses || value.passes > ARGON2_LIMITS.maxPasses ||
      value.memoryKiB < Math.max(ARGON2_LIMITS.minMemoryKiB, 8 * value.lanes) ||
      value.memoryKiB > ARGON2_LIMITS.maxMemoryKiB ||
      value.memoryKiB * value.passes > ARGON2_LIMITS.maxWorkKiBPasses) {
    throw new EnvelopeFormatError("Argon2id parameters exceed the accepted local policy.");
  }
  return value;
}

function validateKeyEnvelope(keyMode, keyEnvelope) {
  assertBuffer(keyEnvelope, "keyEnvelope");
  if (keyEnvelope.length > MAX_HEADER_BYTES - FIXED_HEADER_BYTES)
    throw new EnvelopeFormatError("Key-envelope metadata is too large.");

  if (keyMode === KEY_MODE_SYMMETRIC) {
    if (keyEnvelope.length !== NONCE_BYTES + WRAPPED_DEK_BYTES)
      throw new EnvelopeFormatError("Symmetric key-envelope length is invalid.");
    return;
  }

  if (keyMode === KEY_MODE_PASSWORD) {
    const expected = SALT_BYTES + 12 + NONCE_BYTES + WRAPPED_DEK_BYTES;
    if (keyEnvelope.length !== expected)
      throw new EnvelopeFormatError("Password key-envelope length is invalid.");
    const memoryKiB = keyEnvelope.readUInt32LE(SALT_BYTES);
    const passes = keyEnvelope.readUInt32LE(SALT_BYTES + 4);
    const lanes = keyEnvelope.readUInt32LE(SALT_BYTES + 8);
    validateArgon2Params({ memoryKiB, passes, lanes });
    return;
  }

  if (keyMode === KEY_MODE_RECIPIENTS) {
    if (keyEnvelope.length < 4)
      throw new EnvelopeFormatError("Recipient key-envelope is truncated.");
    const count = keyEnvelope[0];
    if (count < 1 || count > MAX_RECIPIENTS)
      throw new EnvelopeFormatError("Recipient count is outside the supported range.");
    if (keyEnvelope[1] !== 0 || keyEnvelope[2] !== 0 || keyEnvelope[3] !== 0)
      throw new EnvelopeFormatError("Recipient key-envelope reserved bytes must be zero.");
    const expected = 4 + count * RECIPIENT_ENTRY_BYTES;
    if (keyEnvelope.length !== expected)
      throw new EnvelopeFormatError("Recipient key-envelope length is invalid.");

    let previous = null;
    for (let index = 0; index < count; index += 1) {
      const offset = 4 + index * RECIPIENT_ENTRY_BYTES;
      const fingerprint = keyEnvelope.subarray(offset, offset + RECIPIENT_FINGERPRINT_BYTES);
      if (previous && Buffer.compare(previous, fingerprint) >= 0)
        throw new EnvelopeFormatError("Recipient fingerprints must be unique and canonically sorted.");
      previous = fingerprint;
    }
    return;
  }

  throw new EnvelopeFormatError("Unsupported key-envelope mode.");
}

function encodeHeader({
  keyMode,
  bundleId,
  payloadNonce,
  plaintextLength,
  ciphertextLength,
  keyEnvelope,
  vmFormatVersion = VM_FORMAT_VERSION,
}) {
  assertBuffer(bundleId, "bundleId");
  assertBuffer(payloadNonce, "payloadNonce");
  if (bundleId.length !== BUNDLE_ID_BYTES) throw new TypeError("bundleId must be 16 bytes.");
  if (payloadNonce.length !== NONCE_BYTES) throw new TypeError("payloadNonce must be 12 bytes.");
  uint16(vmFormatVersion, "vmFormatVersion");
  if (vmFormatVersion !== VM_FORMAT_VERSION)
    throw new EnvelopeFormatError("Unsupported VM image format version.");
  if (![KEY_MODE_SYMMETRIC, KEY_MODE_PASSWORD, KEY_MODE_RECIPIENTS].includes(keyMode))
    throw new EnvelopeFormatError("Unsupported key mode.");
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < 1 || plaintextLength > MAX_PAYLOAD_BYTES)
    throw new EnvelopeFormatError("Plaintext length is outside the supported range.");
  if (!Number.isSafeInteger(ciphertextLength) || ciphertextLength !== plaintextLength)
    throw new EnvelopeFormatError("Ciphertext length must equal plaintext length for the uncompressed v1 format.");

  validateKeyEnvelope(keyMode, keyEnvelope);
  const headerLength = FIXED_HEADER_BYTES + keyEnvelope.length;
  if (headerLength > MAX_HEADER_BYTES)
    throw new EnvelopeFormatError("Header exceeds the v1 maximum length.");

  const header = Buffer.alloc(headerLength);
  MAGIC.copy(header, 0);
  header.writeUInt16LE(FORMAT_VERSION, 8);
  header.writeUInt16LE(headerLength, 10);
  header.writeUInt16LE(AEAD_SUITE_CHACHA20_POLY1305, 12);
  header.writeUInt16LE(vmFormatVersion, 14);
  header.writeUInt8(keyMode, 16);
  header.writeUInt8(COMPRESSION_NONE, 17);
  header.writeUInt16LE(0, 18); // reserved flags
  bundleId.copy(header, 20);
  payloadNonce.copy(header, 36);
  header.writeBigUInt64LE(BigInt(plaintextLength), 48);
  header.writeBigUInt64LE(BigInt(ciphertextLength), 56);
  header.writeUInt32LE(keyEnvelope.length, 64);
  keyEnvelope.copy(header, FIXED_HEADER_BYTES);
  return header;
}


function serializeEnvelope(header, ciphertextAndTag) {
  assertBuffer(header, "header");
  assertBuffer(ciphertextAndTag, "ciphertextAndTag");
  if (header.length < FIXED_HEADER_BYTES || header.length > MAX_HEADER_BYTES)
    throw new EnvelopeFormatError("Serialized header length is outside the supported range.");
  const expectedHeaderLength = header.readUInt16LE(10);
  const ciphertextLength = readSafeLength(header, 56, "Ciphertext length");
  if (expectedHeaderLength !== header.length)
    throw new EnvelopeFormatError("Serialized header length does not match its encoding.");
  if (ciphertextAndTag.length !== ciphertextLength + AEAD_TAG_BYTES)
    throw new EnvelopeFormatError("Serialized ciphertext length does not match its header.");
  const result = Buffer.concat([header, ciphertextAndTag]);
  parseEnvelope(result);
  return result;
}

function readSafeLength(buffer, offset, name) {
  const raw = buffer.readBigUInt64LE(offset);
  if (raw > BigInt(Number.MAX_SAFE_INTEGER) || raw > BigInt(MAX_PAYLOAD_BYTES))
    throw new EnvelopeFormatError(name + " exceeds the supported maximum.");
  return Number(raw);
}

function parseEnvelope(input) {
  const buffer = toEnvelopeBuffer(input);
  const actualLength = buffer.length;
  if (!buffer.subarray(0, 8).equals(MAGIC))
    throw new EnvelopeFormatError("Envelope magic is invalid.");

  const formatVersion = buffer.readUInt16LE(8);
  if (formatVersion !== FORMAT_VERSION)
    throw new EnvelopeFormatError("Unsupported envelope format version.");
  const headerLength = buffer.readUInt16LE(10);
  const suiteId = buffer.readUInt16LE(12);
  const vmFormatVersion = buffer.readUInt16LE(14);
  const keyMode = buffer.readUInt8(16);
  const compression = buffer.readUInt8(17);
  const flags = buffer.readUInt16LE(18);
  const bundleId = Buffer.from(buffer.subarray(20, 36));
  const payloadNonce = Buffer.from(buffer.subarray(36, 48));
  const plaintextLength = readSafeLength(buffer, 48, "Plaintext length");
  const ciphertextLength = readSafeLength(buffer, 56, "Ciphertext length");
  const keyEnvelopeLength = buffer.readUInt32LE(64);

  if (suiteId !== AEAD_SUITE_CHACHA20_POLY1305)
    throw new EnvelopeFormatError("Unsupported payload cipher suite.");
  if (vmFormatVersion !== VM_FORMAT_VERSION)
    throw new EnvelopeFormatError("Unsupported VM image format version.");
  if (compression !== COMPRESSION_NONE)
    throw new EnvelopeFormatError("Unsupported compression identifier.");
  if (flags !== 0) throw new EnvelopeFormatError("Unknown critical header flags.");
  if (headerLength !== FIXED_HEADER_BYTES + keyEnvelopeLength || headerLength > MAX_HEADER_BYTES)
    throw new EnvelopeFormatError("Header and key-envelope lengths are inconsistent.");
  if (headerLength > buffer.length - AEAD_TAG_BYTES)
    throw new EnvelopeFormatError("Header is truncated.");
  if (plaintextLength < 1 || ciphertextLength !== plaintextLength)
    throw new EnvelopeFormatError("Payload lengths are inconsistent.");

  const expectedLength = headerLength + ciphertextLength + AEAD_TAG_BYTES;
  if (buffer.length !== expectedLength)
    throw new EnvelopeFormatError("Envelope has trailing or missing bytes.");

  const keyEnvelope = Buffer.from(buffer.subarray(FIXED_HEADER_BYTES, headerLength));
  validateKeyEnvelope(keyMode, keyEnvelope);

  return Object.freeze({
    formatVersion,
    headerLength,
    suiteId,
    vmFormatVersion,
    keyMode,
    compression,
    bundleId,
    payloadNonce,
    plaintextLength,
    ciphertextLength,
    keyEnvelope,
    header: Buffer.from(buffer.subarray(0, headerLength)),
    ciphertextAndTag: Buffer.from(buffer.subarray(headerLength)),
  });
}

module.exports = {
  MAGIC,
  FORMAT_VERSION,
  AEAD_SUITE_CHACHA20_POLY1305,
  VM_FORMAT_VERSION,
  COMPRESSION_NONE,
  KEY_MODE_SYMMETRIC,
  KEY_MODE_PASSWORD,
  KEY_MODE_RECIPIENTS,
  FIXED_HEADER_BYTES,
  AEAD_TAG_BYTES,
  SYMMETRIC_KEY_BYTES,
  NONCE_BYTES,
  SALT_BYTES,
  BUNDLE_ID_BYTES,
  MAX_PAYLOAD_BYTES,
  MAX_HEADER_BYTES,
  MAX_RECIPIENTS,
  RECIPIENT_FINGERPRINT_BYTES,
  HPKE_ENCAPSULATED_KEY_BYTES,
  WRAPPED_DEK_BYTES,
  RECIPIENT_ENTRY_BYTES,
  ARGON2_DEFAULTS,
  ARGON2_LIMITS,
  EnvelopeFormatError,
  toEnvelopeBuffer,
  validateArgon2Params,
  validateKeyEnvelope,
  encodeHeader,
  serializeEnvelope,
  parseEnvelope,
};
