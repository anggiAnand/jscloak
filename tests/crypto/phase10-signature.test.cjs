"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const {
  SIGNATURE_FORMAT,
  signaturePathFor,
  signArtifact,
  verifyArtifact,
} = require("../../src/artifact_signature");

function makeFixture() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_signature_"));
  const artifact = path.join(directory, "locked.js");
  const privateKeyPath = path.join(directory, "signing-private.pem");
  const publicKeyPath = path.join(directory, "trusted-public.pem");
  const otherPublicKeyPath = path.join(directory, "other-public.pem");
  const keyPair = crypto.generateKeyPairSync("ed25519");
  const otherKeyPair = crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(artifact, "#!/usr/bin/env node\n/* Protected by JSCloak */\n\"use strict\";\n", "utf8");
  fs.writeFileSync(privateKeyPath, keyPair.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  fs.writeFileSync(publicKeyPath, keyPair.publicKey.export({ type: "spki", format: "pem" }));
  fs.writeFileSync(otherPublicKeyPath, otherKeyPair.publicKey.export({ type: "spki", format: "pem" }));
  return { directory, artifact, privateKeyPath, publicKeyPath, otherPublicKeyPath };
}

function removeFixture(directory) {
  fs.rmSync(directory, { recursive: true, force: true });
}

const CLI = path.resolve(__dirname, "../..", "jscloak.js");

test("detached artifact signature verifies exact bytes using a trusted Ed25519 key", () => {
  const fixture = makeFixture();
  try {
    const sidecar = signArtifact({
      artifactPath: fixture.artifact,
      privateKeyPath: fixture.privateKeyPath,
    });
    const parsed = JSON.parse(fs.readFileSync(sidecar, "utf8"));
    assert.equal(parsed.format, SIGNATURE_FORMAT);
    assert.equal(parsed.version, 1);
    assert.equal(parsed.algorithm, "Ed25519-SHA256");
    assert.equal(verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [fixture.publicKeyPath],
    }).keyId, parsed.keyId);
  } finally {
    removeFixture(fixture.directory);
  }
});

test("signature verification rejects modified artifacts and untrusted keys", () => {
  const fixture = makeFixture();
  try {
    signArtifact({ artifactPath: fixture.artifact, privateKeyPath: fixture.privateKeyPath });
    assert.throws(() => verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [fixture.otherPublicKeyPath],
    }), /not in the trusted public-key set/);
    fs.appendFileSync(fixture.artifact, "// modified\n", "utf8");
    assert.throws(() => verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [fixture.publicKeyPath],
    }), /do not match the signed digest/);
  } finally {
    removeFixture(fixture.directory);
  }
});

test("signature verification rejects malformed sidecars and unsupported keys", () => {
  const fixture = makeFixture();
  try {
    const sidecar = signaturePathFor(fixture.artifact);
    fs.writeFileSync(sidecar, JSON.stringify({ format: SIGNATURE_FORMAT, version: 2 }), "utf8");
    assert.throws(() => verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [fixture.publicKeyPath],
    }), /unsupported or invalid format/);

    const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPath = path.join(fixture.directory, "rsa-public.pem");
    fs.writeFileSync(rsaPath, rsa.publicKey.export({ type: "spki", format: "pem" }));
    assert.throws(() => verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [rsaPath],
    }), /must be an Ed25519 key/);
  } finally {
    removeFixture(fixture.directory);
  }
});

test("signature verification rejects a modified sidecar signature", () => {
  const fixture = makeFixture();
  try {
    const sidecar = signArtifact({
      artifactPath: fixture.artifact,
      privateKeyPath: fixture.privateKeyPath,
    });
    const parsed = JSON.parse(fs.readFileSync(sidecar, "utf8"));
    const signature = Buffer.from(parsed.signature, "base64");
    signature[0] ^= 1;
    parsed.signature = signature.toString("base64");
    fs.writeFileSync(sidecar, JSON.stringify(parsed), "utf8");
    assert.throws(() => verifyArtifact({
      artifactPath: fixture.artifact,
      publicKeyPaths: [fixture.publicKeyPath],
    }), /signature is invalid/);
  } finally {
    removeFixture(fixture.directory);
  }
});

test("sign and verify CLI commands support trusted-key rotation and command help", () => {
  const fixture = makeFixture();
  try {
    const signed = spawnSync(process.execPath, [
      CLI, "sign", fixture.artifact, "--key", fixture.privateKeyPath,
    ], { encoding: "utf8" });
    assert.equal(signed.status, 0, signed.stderr);
    const verified = spawnSync(process.execPath, [
      CLI, "verify", fixture.artifact,
      "--key", fixture.otherPublicKeyPath,
      "--key", fixture.publicKeyPath,
    ], { encoding: "utf8" });
    assert.equal(verified.status, 0, verified.stderr);
    assert.match(verified.stdout, /Artifact signature verified/);
    const help = spawnSync(process.execPath, [CLI, "sign", "--help"], { encoding: "utf8" });
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /Usage: jscloak sign/);
  } finally {
    removeFixture(fixture.directory);
  }
});
