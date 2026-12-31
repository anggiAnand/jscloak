"use strict";

const { MAX_PAYLOAD_BYTES } = require("./envelope");

const LOCKED_PAYLOAD_MAGIC = Buffer.from("JSCVMN1\0", "ascii");
const PORTABLE_LOCKED_PAYLOAD_MAGIC = Buffer.from("JSCVMP2\0", "ascii");
const LOCKED_PAYLOAD_HEADER_BYTES = 20;
const PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES = 36;
const LOCKED_MANIFEST_MAX_BYTES = 1024 * 1024;
const LOCKED_MODULE_MAX_COUNT = 65535;

function validateModules(entryId, records) {
  if (!Number.isSafeInteger(entryId) || entryId < 0 || entryId >= LOCKED_MODULE_MAX_COUNT) {
    throw new TypeError("Locked payload entryId is invalid.");
  }
  if (!Array.isArray(records) || records.length < 1 || records.length > LOCKED_MODULE_MAX_COUNT) {
    throw new TypeError("Locked payload module list is invalid.");
  }
  const seen = new Set();
  let hasEntry = false;
  const modules = records.map((record) => {
    if (!record || typeof record !== "object" || Array.isArray(record) ||
        !Number.isSafeInteger(record.id) || record.id < 0 || record.id >= LOCKED_MODULE_MAX_COUNT ||
        !Number.isSafeInteger(record.vmEntryFnId) || record.vmEntryFnId < 0 || record.vmEntryFnId > 0xffff ||
        seen.has(record.id)) {
      throw new TypeError("Locked payload contains an invalid VM module record.");
    }
    seen.add(record.id);
    if (record.id === entryId) hasEntry = true;
    return Object.freeze({ id: record.id, vmEntryFnId: record.vmEntryFnId });
  });
  if (!hasEntry) throw new TypeError("Locked payload entry module is missing.");
  return Object.freeze(modules);
}

function validateVmCapabilities(value) {
  if (value === undefined || value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Locked payload VM capabilities must be an object.");
  }
  const textField = (key) => {
    const field = value[key];
    if (typeof field !== "string" || field.length < 1 || field.length > 128) {
      throw new TypeError("Locked payload VM capability '" + key + "' is invalid.");
    }
    return field;
  };
  if (!Number.isSafeInteger(value.imageFormatVersion) || value.imageFormatVersion < 1 ||
      value.imageFormatVersion > 0xffff) {
    throw new TypeError("Locked payload VM image format version is invalid.");
  }
  if (!Array.isArray(value.supportedBackends) || value.supportedBackends.length < 1 ||
      value.supportedBackends.length > 16 ||
      value.supportedBackends.some((backend) => typeof backend !== "string" ||
        backend.length < 1 || backend.length > 64) ||
      new Set(value.supportedBackends).size !== value.supportedBackends.length) {
    throw new TypeError("Locked payload VM backend capability list is invalid.");
  }
  return Object.freeze({
    architecture: textField("architecture"),
    imageFormat: textField("imageFormat"),
    imageFormatVersion: value.imageFormatVersion,
    instructionSchema: textField("instructionSchema"),
    operandEncoding: textField("operandEncoding"),
    supportedBackends: Object.freeze([...value.supportedBackends]),
  });
}

function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new TypeError("Locked payload manifest must be an object.");
  }
  if (manifest.version !== 1) throw new TypeError("Unsupported locked payload manifest version.");
  const modules = validateModules(manifest.entryId, manifest.modules);
  if (!manifest.target || typeof manifest.target !== "object" ||
      typeof manifest.target.platform !== "string" || !manifest.target.platform ||
      typeof manifest.target.arch !== "string" || !manifest.target.arch) {
    throw new TypeError("Locked payload target is invalid.");
  }
  const validated = {
    version: 1,
    entryId: manifest.entryId,
    target: Object.freeze({ platform: manifest.target.platform, arch: manifest.target.arch }),
    modules,
  };
  const vmCapabilities = validateVmCapabilities(manifest.vmCapabilities);
  if (vmCapabilities) validated.vmCapabilities = vmCapabilities;
  return Object.freeze(validated);
}

function validatePortableManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new TypeError("Portable locked payload manifest must be an object.");
  }
  if (manifest.version !== 2) throw new TypeError("Unsupported portable locked payload manifest version.");
  const modules = validateModules(manifest.entryId, manifest.modules);
  let nativeTarget = null;
  if (manifest.nativeTarget !== null) {
    if (!manifest.nativeTarget || typeof manifest.nativeTarget !== "object" ||
        typeof manifest.nativeTarget.platform !== "string" || !manifest.nativeTarget.platform ||
        typeof manifest.nativeTarget.arch !== "string" || !manifest.nativeTarget.arch) {
      throw new TypeError("Portable locked payload native target is invalid.");
    }
    nativeTarget = Object.freeze({
      platform: manifest.nativeTarget.platform,
      arch: manifest.nativeTarget.arch,
    });
  }
  const validated = { version: 2, entryId: manifest.entryId, nativeTarget, modules };
  const vmCapabilities = validateVmCapabilities(manifest.vmCapabilities);
  if (vmCapabilities) validated.vmCapabilities = vmCapabilities;
  return Object.freeze(validated);
}

function checkedBytes(value, name, required = false) {
  if (value === null || value === undefined) {
    if (required) throw new TypeError("Locked payload " + name + " is required.");
    return Buffer.alloc(0);
  }
  if (!Buffer.isBuffer(value) || (required && value.length < 1)) {
    throw new TypeError("Locked payload " + name + " must be a " + (required ? "non-empty " : "") + "Buffer.");
  }
  return value;
}

function checkPayloadSize(length) {
  if (!Number.isSafeInteger(length) || length < 1 || length > MAX_PAYLOAD_BYTES) {
    throw new RangeError("Locked payload exceeds the maximum payload size.");
  }
}

function serializeLockedPayload({ entryId, modules, target, nativeBytes, vmCapabilities = null }) {
  nativeBytes = checkedBytes(nativeBytes, "native runtime", true);
  const manifest = validateManifest({
    version: 1,
    entryId,
    target,
    modules: modules.map((record) => ({ id: record.id, vmEntryFnId: record.vmEntryFnId })),
    ...(vmCapabilities ? { vmCapabilities } : {}),
  });
  const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
  if (manifestBytes.length < 2 || manifestBytes.length > LOCKED_MANIFEST_MAX_BYTES) {
    throw new RangeError("Locked payload manifest exceeds its size limit.");
  }
  const totalLength = LOCKED_PAYLOAD_HEADER_BYTES + manifestBytes.length + nativeBytes.length;
  checkPayloadSize(totalLength);
  const header = Buffer.alloc(LOCKED_PAYLOAD_HEADER_BYTES);
  LOCKED_PAYLOAD_MAGIC.copy(header, 0);
  header.writeUInt32LE(manifestBytes.length, 8);
  header.writeBigUInt64LE(BigInt(nativeBytes.length), 12);
  return Buffer.concat([header, manifestBytes, nativeBytes], totalLength);
}

function serializePortableLockedPayload({ entryId, modules, nativeTarget = null, nativeBytes, wasmBytes, vmImage, vmCapabilities = null }) {
  nativeBytes = checkedBytes(nativeBytes, "native runtime");
  wasmBytes = checkedBytes(wasmBytes, "WASM runtime");
  vmImage = checkedBytes(vmImage, "VM image", true);
  if (nativeBytes.length === 0 && wasmBytes.length === 0 && vmImage.length === 0) {
    throw new TypeError("Portable locked payload must contain at least one executable VM tier.");
  }
  if ((nativeBytes.length > 0) !== (nativeTarget !== null)) {
    throw new TypeError("Portable locked payload native target must be present exactly when a native runtime is packaged.");
  }
  const manifest = validatePortableManifest({
    version: 2,
    entryId,
    nativeTarget,
    modules: modules.map((record) => ({ id: record.id, vmEntryFnId: record.vmEntryFnId })),
    ...(vmCapabilities ? { vmCapabilities } : {}),
  });
  const manifestBytes = Buffer.from(JSON.stringify(manifest), "utf8");
  if (manifestBytes.length < 2 || manifestBytes.length > LOCKED_MANIFEST_MAX_BYTES) {
    throw new RangeError("Portable locked payload manifest exceeds its size limit.");
  }
  const totalLength = PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES + manifestBytes.length +
    nativeBytes.length + wasmBytes.length + vmImage.length;
  checkPayloadSize(totalLength);
  const header = Buffer.alloc(PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES);
  PORTABLE_LOCKED_PAYLOAD_MAGIC.copy(header, 0);
  header.writeUInt32LE(manifestBytes.length, 8);
  header.writeBigUInt64LE(BigInt(nativeBytes.length), 12);
  header.writeBigUInt64LE(BigInt(wasmBytes.length), 20);
  header.writeBigUInt64LE(BigInt(vmImage.length), 28);
  return Buffer.concat([header, manifestBytes, nativeBytes, wasmBytes, vmImage], totalLength);
}

function parseV1(input) {
  if (input.length < LOCKED_PAYLOAD_HEADER_BYTES + 3) throw new TypeError("Locked payload has an invalid size.");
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
    manifest = JSON.parse(input.subarray(LOCKED_PAYLOAD_HEADER_BYTES,
      LOCKED_PAYLOAD_HEADER_BYTES + manifestLength).toString("utf8"));
  } catch { throw new TypeError("Locked payload manifest is malformed."); }
  const validated = validateManifest(manifest);
  const nativeOffset = LOCKED_PAYLOAD_HEADER_BYTES + manifestLength;
  return Object.freeze({
    ...validated,
    nativeBytes: Buffer.from(input.subarray(nativeOffset)),
    wasmBytes: Buffer.alloc(0),
    vmImage: Buffer.alloc(0),
  });
}

function parseV2(input) {
  if (input.length < PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES + 3) {
    throw new TypeError("Portable locked payload has an invalid size.");
  }
  const manifestLength = input.readUInt32LE(8);
  const nativeLengthBig = input.readBigUInt64LE(12);
  const wasmLengthBig = input.readBigUInt64LE(20);
  const imageLengthBig = input.readBigUInt64LE(28);
  for (const length of [nativeLengthBig, wasmLengthBig, imageLengthBig]) {
    if (length > BigInt(MAX_PAYLOAD_BYTES)) throw new TypeError("Portable locked payload component exceeds policy.");
  }
  if (manifestLength < 2 || manifestLength > LOCKED_MANIFEST_MAX_BYTES) {
    throw new TypeError("Portable locked payload manifest length is outside policy.");
  }
  const nativeLength = Number(nativeLengthBig);
  const wasmLength = Number(wasmLengthBig);
  const imageLength = Number(imageLengthBig);
  const expectedLength = PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES + manifestLength +
    nativeLength + wasmLength + imageLength;
  if (!Number.isSafeInteger(expectedLength) || expectedLength !== input.length ||
      imageLength === 0) {
    throw new TypeError("Portable locked payload lengths are inconsistent.");
  }
  let manifest;
  try {
    manifest = JSON.parse(input.subarray(PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES,
      PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES + manifestLength).toString("utf8"));
  } catch { throw new TypeError("Portable locked payload manifest is malformed."); }
  const validated = validatePortableManifest(manifest);
  if ((nativeLength > 0) !== (validated.nativeTarget !== null)) {
    throw new TypeError("Portable locked payload native target and runtime are inconsistent.");
  }
  let offset = PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES + manifestLength;
  const nativeBytes = Buffer.from(input.subarray(offset, offset + nativeLength));
  offset += nativeLength;
  const wasmBytes = Buffer.from(input.subarray(offset, offset + wasmLength));
  offset += wasmLength;
  const vmImage = Buffer.from(input.subarray(offset, offset + imageLength));
  return Object.freeze({ ...validated, nativeBytes, wasmBytes, vmImage });
}

function parseLockedPayload(input) {
  if (!Buffer.isBuffer(input) || input.length < 8 || input.length > MAX_PAYLOAD_BYTES) {
    throw new TypeError("Locked payload has an invalid size.");
  }
  const magic = input.subarray(0, 8);
  if (magic.equals(LOCKED_PAYLOAD_MAGIC)) return parseV1(input);
  if (magic.equals(PORTABLE_LOCKED_PAYLOAD_MAGIC)) return parseV2(input);
  throw new TypeError("Locked payload magic is invalid.");
}

module.exports = {
  LOCKED_PAYLOAD_MAGIC,
  PORTABLE_LOCKED_PAYLOAD_MAGIC,
  LOCKED_PAYLOAD_HEADER_BYTES,
  PORTABLE_LOCKED_PAYLOAD_HEADER_BYTES,
  LOCKED_MANIFEST_MAX_BYTES,
  serializeLockedPayload,
  serializePortableLockedPayload,
  parseLockedPayload,
};
