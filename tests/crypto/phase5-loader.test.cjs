"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const { openPayload, sealPayload } = require("../../src/crypto/crypto");
const { parseEnvelope } = require("../../src/crypto/envelope");
const { parseLockedPayload, serializePortableLockedPayload } = require("../../src/crypto/locked_payload");
const { buildCryptoProvider, OUTPUT: PROVIDER_PATH } = require("../../scripts/build-crypto-provider");

if (!fs.existsSync(PROVIDER_PATH)) buildCryptoProvider();
const provider = loadNativeProvider();
const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");
const APP_MARKER = "JSCLOAK_PHASE5_PRIVATE_SOURCE_MARKER_8c01";

function runArtifact(file, env, timeout = 30000) {
  return spawnSync(process.execPath, [file], {
    detached: true,
    cwd: path.dirname(file),
    encoding: "utf8",
    env: { ...process.env, ...env },
    timeout,
  });
}

function extractEnvelope(source) {
    const match = source.match(/\bvar\s+_sealed\s*=\s*Buffer\.from\("([A-Za-z0-9+/=]+)"\s*,\s*"base64"\s*\);/);
  assert.ok(match, "minimal loader must embed one serialized envelope");
  return Buffer.from(match[1], "base64");
}

function buildCli(input, output, options, env = {}) {
  const args = [
    CLI,
    input,
    "--profile", "native",
    "-o", output,
    "-q",
    ...options,
  ];
  return spawnSync(process.execPath, args, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 120000,
    env: { ...process.env, ...env },
  });
}

test("[PHASE-5] native locked loader authenticates before loading the VM and omits the standard launcher", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_loader_"));
  let recoveryKey;
  let opened;
  try {
    const input = path.join(dir, "app.js");
    const output = path.join(dir, "key_locked.js");
    fs.writeFileSync(input, [
      "function phase5ProtectedValue() { return " + JSON.stringify(APP_MARKER) + "; }",
      "console.log(phase5ProtectedValue());",
      "",
    ].join("\n"), "utf8");

    const build = buildCli(input, output, ["--key"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);
    const keyMatch = build.stderr.match(/Recovery key \(base64url; keep it separate from the artifact\): ([A-Za-z0-9_-]{43})/);
    assert.ok(keyMatch, "CLI must emit the generated recovery key separately on stderr");
    recoveryKey = Buffer.from(keyMatch[1], "base64url");
    assert.equal(recoveryKey.length, 32);

    const source = fs.readFileSync(output, "utf8");
    assert.ok(recoveryKey && recoveryKey.length === 32, "generated recovery key must be returned separately");
    assert.equal(source.includes(APP_MARKER), false, "application source must not appear in the loader");
    for (const forbidden of [
      "var _D_M=",
      "var _D_F=",
      "var _D_W=",
      "var _K_M=",
      "ctrStream(",
      "astSources",
      "new Function(",
      "buildJsVmSource",
      "node:zlib",
    ]) {
      assert.equal(source.includes(forbidden), false, "locked artifact contains forbidden launcher component: " + forbidden);
    }

    const openCall = source.indexOf("_credentialFlow.resolveCredential(");
    const payloadRead = source.indexOf(".nativeBytes");
    const vmLoadCall = source.indexOf('_loadNativeAddon(', payloadRead);
    const vmInitCall = source.indexOf("__jsc_vm:null", vmLoadCall);
    assert.ok(openCall >= 0 && vmLoadCall > openCall && vmInitCall > vmLoadCall,
      "envelope authentication must precede target addon loading and VM initialization");

    const sealed = extractEnvelope(source);
    const parsed = parseEnvelope(sealed);
    assert.equal(parsed.keyMode, 1);
    opened = openPayload(sealed, { mode: "key", key: recoveryKey }, provider);
    const payload = parseLockedPayload(opened.plaintext);
    assert.equal(payload.target.platform, process.platform);
    assert.equal(payload.target.arch, process.arch);
    assert.equal(payload.modules.some((record) => record.id === payload.entryId), true);
    assert.ok(payload.nativeBytes.length > 0);
    payload.nativeBytes.fill(0);

    const valid = runArtifact(output, { JSCLOAK_KEY: recoveryKey.toString("base64url") });
    assert.equal(valid.status, 0, valid.stderr);
    assert.equal(valid.stdout.trim(), APP_MARKER);

    const missing = runArtifact(output, {});
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /Set JSCLOAK_KEY/);
    assert.doesNotMatch(missing.stdout, new RegExp(APP_MARKER));

    const wrong = runArtifact(output, { JSCLOAK_KEY: Buffer.alloc(32, 0x37).toString("base64url") });
    assert.notEqual(wrong.status, 0);
    assert.match(wrong.stderr, /Unable to unlock: the credential is invalid or the protected payload is damaged/);
    assert.doesNotMatch(wrong.stdout, new RegExp(APP_MARKER));

    const tamperedEnvelope = Buffer.from(sealed);
    tamperedEnvelope[tamperedEnvelope.length - 1] ^= 1;
    const tamperedOutput = path.join(dir, "tampered_locked.js");
    const match = source.match(/\bvar\s+_sealed\s*=\s*Buffer\.from\("([A-Za-z0-9+/=]+)"\s*,\s*"base64"\s*\);/);
    assert.ok(match);
    const tamperedSource = source.replace(
      match[0],
      'var _sealed = Buffer.from("' + tamperedEnvelope.toString("base64") + '", "base64");'
    );
    fs.writeFileSync(tamperedOutput, tamperedSource, { mode: 0o755 });
    const damaged = runArtifact(tamperedOutput, { JSCLOAK_KEY: recoveryKey.toString("base64url") });
    assert.notEqual(damaged.status, 0);
    assert.match(damaged.stderr, /Unable to unlock/);
    assert.doesNotMatch(damaged.stdout, new RegExp(APP_MARKER));

    const portablePayload = serializePortableLockedPayload({
      entryId: 0,
      modules: [{ id: 0, vmEntryFnId: 0 }],
      nativeTarget: null,
      nativeBytes: Buffer.alloc(0),
      wasmBytes: Buffer.alloc(0),
      vmImage: Buffer.from("valid-v2-runtime-image"),
    });
    let portableEnvelope;
    try {
      portableEnvelope = sealPayload(
        portablePayload,
        { mode: "key", key: recoveryKey },
        provider
      );
    } finally {
      portablePayload.fill(0);
    }
    const portableLockedOutput = path.join(dir, "portable-payload-in-native-loader.js");
    const portableLockedSource = source.replace(
      match[0],
      'var _sealed = Buffer.from("' + portableEnvelope.toString("base64") + '", "base64");'
    );
    fs.writeFileSync(portableLockedOutput, portableLockedSource, { mode: 0o755 });
    const wrongPayloadVersion = runArtifact(portableLockedOutput, {
      JSCLOAK_KEY: recoveryKey.toString("base64url"),
    });
    assert.notEqual(wrongPayloadVersion.status, 0);
    assert.match(wrongPayloadVersion.stderr, /Invalid protected artifact\./);
    assert.doesNotMatch(wrongPayloadVersion.stderr, /TypeError|Cannot read properties/);
    assert.doesNotMatch(wrongPayloadVersion.stdout, new RegExp(APP_MARKER));
    portableEnvelope.fill(0);
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    if (recoveryKey) recoveryKey.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-5] requiring a locked artifact resolves the entry module exports", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_require_exports_"));
  try {
    const input = path.join(dir, "exports.js");
    const output = path.join(dir, "exports_locked.js");
    fs.writeFileSync(input, "exports.answer = 42;\n", "utf8");
    const build = buildCli(input, output, ["--key"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);
    const keyMatch = build.stderr.match(/Recovery key \(base64url; keep it separate from the artifact\): ([A-Za-z0-9_-]{43})/);
    assert.ok(keyMatch, "build must emit the recovery key");
    const requireScript = [
      "Promise.resolve(require(" + JSON.stringify(output) + ")).then((value) => {",
      "  if (value.answer !== 42) throw new Error('wrong exported value');",
      "  process.stdout.write(String(value.answer));",
      "}).catch((error) => { console.error(error); process.exitCode = 1; });",
    ].join("\n");
    const result = spawnSync(process.execPath, ["-e", requireScript], {
      cwd: dir,
      encoding: "utf8",
      timeout: 30000,
      env: { ...process.env, JSCLOAK_KEY: keyMatch[1] },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, "42");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-5] password and multi-recipient CLI modes package authenticated native loaders", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_modes_"));
  let recipientPrivateKey;
  try {
    const input = path.join(dir, "app.js");
    const helper = path.join(dir, "helper.js");
    fs.writeFileSync(helper, 'module.exports = function() { return "PHASE5_MODE_CLI_OK"; };\n', "utf8");
    fs.writeFileSync(input, 'console.log(require("./helper")());\n', "utf8");

    const password = "Phase 5 CLI passphrase";
    const passwordOutput = path.join(dir, "password_mode.js");
    const passwordBuild = buildCli(input, passwordOutput, ["--password"], {
      JSCLOAK_BUILD_PASSWORD: password,
    });
    assert.equal(passwordBuild.status, 0, passwordBuild.stderr + passwordBuild.stdout);
    const passwordSource = fs.readFileSync(passwordOutput, "utf8");
    assert.equal(parseEnvelope(extractEnvelope(passwordSource)).keyMode, 2);
    const passOk = runArtifact(passwordOutput, { JSCLOAK_PASSWORD: password }, 90000);
    assert.equal(passOk.status, 0, passOk.stderr);
    assert.equal(passOk.stdout.trim(), "PHASE5_MODE_CLI_OK");
    const passWrong = runArtifact(passwordOutput, { JSCLOAK_PASSWORD: "incorrect" }, 90000);
    assert.notEqual(passWrong.status, 0);
    assert.match(passWrong.stderr, /Unable to unlock/);

    recipientPrivateKey = crypto.randomBytes(32);
    const recipientPublicKey = provider.x25519Public(recipientPrivateKey);
    const recipientFile = path.join(dir, "recipients.json");
    fs.writeFileSync(recipientFile, JSON.stringify([recipientPublicKey.toString("base64url")]), "utf8");
    const recipientOutput = path.join(dir, "recipient_mode.js");
    const recipientBuild = buildCli(input, recipientOutput, ["--recipients", recipientFile]);
    assert.equal(recipientBuild.status, 0, recipientBuild.stderr + recipientBuild.stdout);
    const recipientSource = fs.readFileSync(recipientOutput, "utf8");
    assert.equal(parseEnvelope(extractEnvelope(recipientSource)).keyMode, 3);
    const recipientEnv = {
      JSCLOAK_PRIVATE_KEYS: JSON.stringify([recipientPrivateKey.toString("base64url")]),
    };
    const recipientOk = runArtifact(recipientOutput, recipientEnv);
    assert.equal(recipientOk.status, 0, recipientOk.stderr);
    assert.equal(recipientOk.stdout.trim(), "PHASE5_MODE_CLI_OK");
    const recipientWrong = runArtifact(recipientOutput, {
      JSCLOAK_PRIVATE_KEYS: JSON.stringify([crypto.randomBytes(32).toString("base64url")]),
    });
    assert.notEqual(recipientWrong.status, 0);
    assert.match(recipientWrong.stderr, /Unable to unlock/);
  } finally {
    if (recipientPrivateKey) recipientPrivateKey.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-5/7] portable locked profile is accepted while selective locked builds remain rejected", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_rejections_"));
  const recoveryKey = Buffer.alloc(32, 0x51);
  try {
    const input = path.join(dir, "app.js");
    const portableOutput = path.join(dir, "portable.js");
    fs.writeFileSync(input, 'console.log("NEVER_EMIT");\n', "utf8");
    protectProject(input, portableOutput, {
      profile: "portable",
      lockedMode: "key",
      recoveryKey,
      compileNative: false,
      compileWasm: false,
      quiet: true,
    });
    assert.equal(fs.existsSync(portableOutput), true);
    assert.equal(fs.readFileSync(portableOutput, "utf8").includes("NEVER_EMIT"), false);
    assert.throws(() => protectProject(input, path.join(dir, "selective.js"), {
      profile: "native",
      lockedMode: "password",
      selective: true,
      password: "x",
      quiet: true,
    }), /do not accept prechecks, selective VM compilation/);
    assert.equal(fs.existsSync(path.join(dir, "selective.js")), false);
  } finally {
    recoveryKey.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
