"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const { openPayload } = require("../../src/crypto/crypto");
const { parseEnvelope } = require("../../src/crypto/envelope");
const { parseLockedPayload } = require("../../src/crypto/locked_payload");
const { OUTPUT: PROVIDER_PATH, buildCryptoProvider } = require("../../scripts/build-crypto-provider");

if (!fs.existsSync(PROVIDER_PATH)) buildCryptoProvider();
const provider = loadNativeProvider();
const PRIVATE_MARKER = "JSCLOAK_PHASE6_PRIVATE_SOURCE_1f6c";

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase6_eligibility_"));
}

function runArtifact(file, key) {
  return spawnSync(process.execPath, [file], {
    detached: true,
    cwd: path.dirname(file),
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, JSCLOAK_KEY: key.toString("base64url") },
  });
}

function extractEnvelope(source) {
  const match = source.match(/var _sealed = Buffer\.from\("([A-Za-z0-9+/=]+)", "base64"\);/);
  assert.ok(match, "locked loader must embed its authenticated envelope");
  return Buffer.from(match[1], "base64");
}

function lockedOptions(recoveryKey, extra = {}) {
  return {
    profile: "native",
    lockedMode: "key",
    recoveryKey,
    quiet: true,
    ...extra,
  };
}

test("[PHASE-6] complete VM eligibility includes imported JavaScript and JSON modules", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x61);
  let opened;
  try {
    const entry = path.join(dir, "entry.js");
    const helper = path.join(dir, "helper.js");
    const json = path.join(dir, "config.json");
    const output = path.join(dir, "locked.js");

    fs.writeFileSync(entry, [
      'const config = require("./config.json");',
      'const helper = require("./helper.js");',
      'console.log("PHASE6_OK:" + helper(config.value));',
      "",
    ].join("\n"));
    fs.writeFileSync(helper, [
      "module.exports = function phase6Helper(value) {",
      "  return value + 1;",
      "};",
      "",
    ].join("\n"));
    fs.writeFileSync(json, JSON.stringify({ value: 41 }) + "\n");

    const written = protectProject(entry, output, {
      ...lockedOptions(key),
      projectRoot: dir,
    });
    assert.equal(written, output);
    assert.equal(fs.existsSync(output), true);

    const artifact = fs.readFileSync(output, "utf8");
    assert.equal(artifact.includes(PRIVATE_MARKER), false);
    for (const forbidden of ["astSources", "new Function(", "patchedSource", "loweredSource"]) {
      assert.equal(artifact.includes(forbidden), false, "locked artifact leaked " + forbidden);
    }

    const envelope = extractEnvelope(artifact);
    assert.equal(parseEnvelope(envelope).keyMode, 1);
    opened = openPayload(envelope, { mode: "key", key }, provider);
    const payload = parseLockedPayload(opened.plaintext);
    assert.equal(payload.modules.length, 3, "entry, imported JS, and JSON module must all be represented");
    assert.deepEqual(payload.modules.map((record) => record.id).sort((a, b) => a - b), [0, 1, 2]);
    for (const record of payload.modules) {
      assert.ok(Number.isInteger(record.vmEntryFnId) && record.vmEntryFnId >= 0);
    }

    const run = runArtifact(output, key);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout.trim(), "PHASE6_OK:42");
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-6] unsupported code fails with file/function/construct diagnostics before artifact emission", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x62);
  try {
    const entry = path.join(dir, "unsafe.js");
    const output = path.join(dir, "unsafe_locked.js");
    fs.writeFileSync(entry, [
      "function unsafeEntry() {",
      '  return eval("40 + 2");',
      "}",
      "module.exports = unsafeEntry();",
      "",
    ].join("\n"));

    assert.throws(
      () => protectProject(entry, output, { ...lockedOptions(key), projectRoot: dir }),
      (error) => {
        assert.match(error.message, /Locked build VM eligibility failed/);
        assert.match(error.message, /unsafe\.js/);
        assert.match(error.message, /unsafeEntry/);
        assert.match(error.message, /direct eval/);
        return true;
      }
    );
    assert.equal(fs.existsSync(output), false, "ineligible source must not emit an artifact");
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-6] @cloak-ast content is rejected with the tagged function name", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x63);
  try {
    const entry = path.join(dir, "tagged.js");
    const helper = path.join(dir, "host_only.js");
    const output = path.join(dir, "tagged_locked.js");
    fs.writeFileSync(entry, 'const helper = require("./host_only.js"); console.log(helper());\n');
    fs.writeFileSync(helper, [
      "/* @cloak-ast */",
      "function hostOnlyEntry() { return 42; }",
      "module.exports = hostOnlyEntry;",
      "",
    ].join("\n"));

    assert.throws(
      () => protectProject(entry, output, { ...lockedOptions(key), projectRoot: dir }),
      (error) => {
        assert.match(error.message, /Locked build VM eligibility failed/);
        assert.match(error.message, /host_only\.js/);
        assert.match(error.message, /hostOnlyEntry/);
        assert.match(error.message, /@cloak-ast/);
        return true;
      }
    );
    assert.equal(fs.existsSync(output), false);
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-6] selective, vm-only, and skip-vm options are rejected before compilation", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x64);
  try {
    const entry = path.join(dir, "app.js");
    fs.writeFileSync(entry, "function appEntry() { return 42; } console.log(appEntry());\n");
    const cases = [
      { label: "selective", options: { selective: true } },
      { label: "vm-only", options: { vmOnly: ["appEntry"] } },
      { label: "skip-vm", options: { skipVm: ["appEntry"] } },
    ];
    for (const item of cases) {
      const output = path.join(dir, item.label + ".js");
      assert.throws(
        () => protectProject(entry, output, {
          ...lockedOptions(key),
          projectRoot: dir,
          ...item.options,
        }),
        /Locked builds do not accept/
      );
      assert.equal(fs.existsSync(output), false, item.label + " must fail before artifact emission");
    }
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
