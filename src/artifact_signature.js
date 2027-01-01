"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SIGNATURE_FORMAT = "JSCLOAK-ARTIFACT-SIGNATURE";
const SIGNATURE_VERSION = 1;
const SIGNATURE_ALGORITHM = "Ed25519-SHA256";
const DOMAIN = Buffer.from("JSCLOAK/ARTIFACT-SIGNATURE/V1\0", "ascii");
const MAX_KEY_BYTES = 64 * 1024;
const MAX_SIGNATURE_BYTES = 4096;
const MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024;
const HASH_CHUNK_BYTES = 64 * 1024;

function readSmallRegularFile(filename, label, maxBytes) {
  const absolute = path.resolve(filename);
  const stat = fs.statSync(absolute);
  if (!stat.isFile() || stat.size < 1 || stat.size > maxBytes) {
    throw new Error(label + " must be a regular file no larger than " + maxBytes + " bytes.");
  }
  return fs.readFileSync(absolute);
}

function readArtifactDigest(filename) {
  const absolute = path.resolve(filename);
  const fd = fs.openSync(absolute, "r");
  const before = fs.fstatSync(fd, { bigint: true });
  if (!before.isFile() || before.size < 1n || before.size > BigInt(MAX_ARTIFACT_BYTES)) {
    fs.closeSync(fd);
    throw new Error("Artifact must be a non-empty regular file no larger than " + MAX_ARTIFACT_BYTES + " bytes.");
  }

  const hash = crypto.createHash("sha256");
  const chunk = Buffer.allocUnsafe(HASH_CHUNK_BYTES);
  let position = 0;
  try {
    while (true) {
      const bytesRead = fs.readSync(fd, chunk, 0, chunk.length, position);
      if (bytesRead === 0) break;
      hash.update(chunk.subarray(0, bytesRead));
      position += bytesRead;
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (before.size !== after.size || before.mtimeNs !== after.mtimeNs ||
        before.ctimeNs !== after.ctimeNs || before.ino !== after.ino ||
        before.dev !== after.dev || BigInt(position) !== after.size) {
      throw new Error("Artifact changed while its signature was being processed.");
    }
    return hash.digest("hex");
  } finally {
    chunk.fill(0);
    fs.closeSync(fd);
  }
}

function assertEd25519Key(key, label) {
  if (!key || key.asymmetricKeyType !== "ed25519") {
    throw new Error(label + " must be an Ed25519 key.");
  }
  return key;
}

function keyIdForPublicKey(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return "ed25519-sha256:" + crypto.createHash("sha256").update(der).digest("hex");
}

function makeSignedMessage(keyId, artifactSha256) {
  return Buffer.concat([
    DOMAIN,
    Buffer.from(keyId + "\0" + artifactSha256, "ascii"),
  ]);
}

function signaturePathFor(artifactPath) {
  return path.resolve(String(artifactPath) + ".sig.json");
}

function writeSignatureFile(filename, contents) {
  const absolute = path.resolve(filename);
  if (fs.existsSync(absolute)) throw new Error("Signature output already exists: " + absolute);
  const temp = absolute + ".tmp-" + crypto.randomBytes(8).toString("hex");
  try {
    fs.writeFileSync(temp, contents, { encoding: "utf8", mode: 0o644, flag: "wx" });
    fs.linkSync(temp, absolute);
  } finally {
    try { fs.unlinkSync(temp); } catch (error) { if (error.code !== "ENOENT") throw error; }
  }
  return absolute;
}

function signArtifact({ artifactPath, privateKeyPath, signaturePath = null }) {
  if (!artifactPath || !privateKeyPath) {
    throw new TypeError("Signing requires an artifact path and a private-key path.");
  }
  const privateKeyBytes = readSmallRegularFile(privateKeyPath, "Private key", MAX_KEY_BYTES);
  let privateKey;
  let publicKey;
  try {
    const passphrase = process.env.JSCLOAK_SIGNING_KEY_PASSPHRASE;
    delete process.env.JSCLOAK_SIGNING_KEY_PASSPHRASE;
    privateKey = assertEd25519Key(crypto.createPrivateKey({
      key: privateKeyBytes,
      passphrase,
    }), "Private key");
    publicKey = crypto.createPublicKey(privateKey);
  } finally {
    privateKeyBytes.fill(0);
  }

  const keyId = keyIdForPublicKey(publicKey);
  const artifactSha256 = readArtifactDigest(artifactPath);
  const signature = crypto.sign(null, makeSignedMessage(keyId, artifactSha256), privateKey);
  const document = {
    format: SIGNATURE_FORMAT,
    version: SIGNATURE_VERSION,
    algorithm: SIGNATURE_ALGORITHM,
    keyId,
    artifactSha256,
    signature: signature.toString("base64"),
  };
  signature.fill(0);
  return writeSignatureFile(
    signaturePath || signaturePathFor(artifactPath),
    JSON.stringify(document) + "\n"
  );
}

function parseSignatureDocument(filename) {
  const bytes = readSmallRegularFile(filename, "Signature sidecar", MAX_SIGNATURE_BYTES);
  let parsed;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Signature sidecar is malformed.");
  } finally {
    bytes.fill(0);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
      Object.keys(parsed).sort().join(",") !== "algorithm,artifactSha256,format,keyId,signature,version" ||
      parsed.format !== SIGNATURE_FORMAT || parsed.version !== SIGNATURE_VERSION ||
      parsed.algorithm !== SIGNATURE_ALGORITHM ||
      typeof parsed.keyId !== "string" || !/^ed25519-sha256:[a-f0-9]{64}$/.test(parsed.keyId) ||
      typeof parsed.artifactSha256 !== "string" || !/^[a-f0-9]{64}$/.test(parsed.artifactSha256) ||
      typeof parsed.signature !== "string" || parsed.signature.length !== 88) {
    throw new Error("Signature sidecar has an unsupported or invalid format.");
  }
  const signature = Buffer.from(parsed.signature, "base64");
  if (signature.length !== 64 || signature.toString("base64") !== parsed.signature) {
    signature.fill(0);
    throw new Error("Signature sidecar contains an invalid Ed25519 signature.");
  }
  return { keyId: parsed.keyId, artifactSha256: parsed.artifactSha256, signature };
}

function verifyArtifact({ artifactPath, publicKeyPaths, signaturePath = null }) {
  if (!artifactPath || !Array.isArray(publicKeyPaths) || publicKeyPaths.length < 1) {
    throw new TypeError("Verification requires an artifact path and at least one trusted public key.");
  }
  if (publicKeyPaths.length > 16) throw new Error("At most 16 trusted public keys may be supplied.");

  const trustedKeys = new Map();
  for (const filename of publicKeyPaths) {
    const bytes = readSmallRegularFile(filename, "Trusted public key", MAX_KEY_BYTES);
    let key;
    try {
      key = assertEd25519Key(crypto.createPublicKey(bytes), "Trusted public key");
    } finally {
      bytes.fill(0);
    }
    const keyId = keyIdForPublicKey(key);
    if (trustedKeys.has(keyId)) throw new Error("Trusted public-key list contains a duplicate key.");
    trustedKeys.set(keyId, key);
  }

  const parsed = parseSignatureDocument(signaturePath || signaturePathFor(artifactPath));
  try {
    const publicKey = trustedKeys.get(parsed.keyId);
    if (!publicKey) throw new Error("Artifact signature key is not in the trusted public-key set.");
    const artifactSha256 = readArtifactDigest(artifactPath);
    if (artifactSha256 !== parsed.artifactSha256) {
      throw new Error("Artifact bytes do not match the signed digest.");
    }
    if (!crypto.verify(null, makeSignedMessage(parsed.keyId, artifactSha256), publicKey, parsed.signature)) {
      throw new Error("Artifact signature is invalid.");
    }
    return Object.freeze({ keyId: parsed.keyId, artifactSha256 });
  } finally {
    parsed.signature.fill(0);
  }
}

module.exports = {
  SIGNATURE_FORMAT,
  SIGNATURE_VERSION,
  SIGNATURE_ALGORITHM,
  signaturePathFor,
  signArtifact,
  verifyArtifact,
};
