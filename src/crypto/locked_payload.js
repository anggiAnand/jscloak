"use strict";

const { MAX_PAYLOAD_BYTES } = require("./envelope");

const LOCKED_PAYLOAD_MAGIC = Buffer.from("JSCVMN1\0", "ascii");
const LOCKED_PAYLOAD_HEADER_BYTES = 20;
const LOCKED_MANIFEST_MAX_BYTES = 1024 * 1024;
const LOCKED_MODULE_MAX_COUNT = 65535;

function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new TypeError("Locked payload manifest must be an object.");
  }
  if (manifest.version !== 1) throw new TypeError("Unsupported locked payload manifest version.");
  if (!Number.isSafeInteger(manifest.entryId) || manifest.entryId < 0) {
    throw new TypeError("Locked payload entryId is invalid.");
  }
  if (!Array.isArray(manifest.modules) ||
      manifest.modules.length < 1 ||
      manifest.modules.length > LOCKED_MODULE_MAX_COUNT) {
    throw new TypeError("Locked payload module list is invalid.");
  }
  if (!manifest.target || typeof manifest.target !== "object" ||
      typeof manifest.target.platform !== "string" || !manifest.target.platform ||
      typeof manifest.target.arch !== "string" || !manifest.target.arch) {
    throw new TypeError("Locked payload target is invalid.");
  }

  const seen = new Set();
  let hasEntry = false;
  const modules = manifest.modules.map((record) => {
    if (!record || typeof record !== "object" || Array.isArray(record) ||
        !Number.isSafeInteger(record.id) || record.id < 0 ||
        !Number.isSafeInteger(record.vmEntryFnId) || record.vmEntryFnId < 0 ||
        seen.has(record.id)) {
      throw new TypeError("Locked payload contains an invalid VM module record.");
    }
    seen.add(record.id);
    if (record.id === manifest.entryId) hasEntry = true;
    return Object.freeze({ id: record.id, vmEntryFnId: record.vmEntryFnId });
  });
  if (!hasEntry) throw new TypeError("Locked payload entry module is missing.");

  return Object.freeze({
    version: 1,
    entryId: manifest.entryId,
    target: Object.freeze({
      platform: manifest.target.platform,
      arch: manifest.target.arch,
    }),
    modules: Object.freeze(modules),
  });
}

function serializeLockedPayload({ entryId, modules, target, nativeBytes }) {
  if (!Buffer.isBuffer(nativeBytes) || nativeBytes.length < 1) {
    throw new TypeError("Locked payload native runtime must be a non-empty Buffer.");
  }

  const manifest = validateManifest({
    version: 1,
    entryId,
    target,
    modules: modules.map((record) => ({
      id: record.id,
      vmEntryFnId: record.vmEntryFnId,
    })),
  });
  const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
  if (manifestBytes.length < 2 || manifestBytes.length > LOCKED_MANIFEST_MAX_BYTES) {
    throw new RangeError("Locked payload manifest exceeds its size limit.");
  }

  const totalLength = LOCKED_PAYLOAD_HEADER_BYTES + manifestBytes.length + nativeBytes.length;
  if (totalLength > MAX_PAYLOAD_BYTES) {
    throw new RangeError("Locked payload exceeds the v1 payload size limit.");
  }

  const header = Buffer.alloc(LOCKED_PAYLOAD_HEADER_BYTES);
  LOCKED_PAYLOAD_MAGIC.copy(header, 0);
  header.writeUInt32LE(manifestBytes.length, 8);
  header.writeBigUInt64LE(BigInt(nativeBytes.length), 12);
  return Buffer.concat([header, manifestBytes, nativeBytes], totalLength);
}

function parseLockedPayload(input) {
  if (!Buffer.isBuffer(input) ||
      input.length < LOCKED_PAYLOAD_HEADER_BYTES + 2 + 1 ||
      input.length > MAX_PAYLOAD_BYTES) {
    throw new TypeError("Locked payload has an invalid size.");
  }
  if (!input.subarray(0, 8).equals(LOCKED_PAYLOAD_MAGIC)) {
    throw new TypeError("Locked payload magic is invalid.");
  }

  const manifestLength = input.readUInt32LE(8);
  const nativeLengthBig = input.readBigUInt64LE(12);
  if (manifestLength < 2 || manifestLength > LOCKED_MANIFEST_MAX_BYTES ||
      nativeLengthBig < 1n || nativeLengthBig > BigInt(MAX_PAYLOAD_BYTES)) {
    throw new TypeError("Locked payload lengths are outside policy.");
  }
  const nativeLength = Number(nativeLengthBig);
  const expectedLength = LOCKED_PAYLOAD_HEADER_BYTES + manifestLength + nativeLength;
  if (!Number.isSafeInteger(expectedLength) || expectedLength !== input.length) {
    throw new TypeError("Locked payload lengths are inconsistent.");
  }

  let manifest;
  try {
    manifest = JSON.parse(input.subarray(
      LOCKED_PAYLOAD_HEADER_BYTES,
      LOCKED_PAYLOAD_HEADER_BYTES + manifestLength
    ).toString("utf8"));
  } catch {
    throw new TypeError("Locked payload manifest is malformed.");
  }

  const validated = validateManifest(manifest);
  const nativeOffset = LOCKED_PAYLOAD_HEADER_BYTES + manifestLength;
  return Object.freeze({
    ...validated,
    nativeBytes: Buffer.from(input.subarray(nativeOffset)),
  });
}

module.exports = {
  LOCKED_PAYLOAD_MAGIC,
  LOCKED_PAYLOAD_HEADER_BYTES,
  LOCKED_MANIFEST_MAX_BYTES,
  serializeLockedPayload,
  parseLockedPayload,
};
