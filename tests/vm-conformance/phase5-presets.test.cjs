"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { resolveBuildPolicy, validateVmCapabilities } = require("../../jscloak");
const { createRng } = require("../../src/ast_obf");
const { createBundleMeta } = require("../../src/packager");
const {
  serializeLockedPayload,
  serializePortableLockedPayload,
  parseLockedPayload,
} = require("../../src/crypto/locked_payload");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");
const VM_CAPABILITIES = Object.freeze({
  architecture: "stack",
  imageFormat: "jsc-vm",
  imageFormatVersion: 2,
  instructionSchema: "jsc-opcode-schema-v2",
  operandEncoding: "schema-defined-little-endian",
  supportedBackends: ["native", "wasm", "javascript"],
});

function runCli(args, options = {}) {
  const { env: extraEnv, ...spawnOptions } = options;
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 120000,
    ...spawnOptions,
    env: { ...process.env, ...(extraEnv || {}) },
  });
}

test("[PHASE-5][POLICY-01] Standard/Maximum resolution is centralized and rejects contradictory overrides", () => {
  assert.deepEqual(resolveBuildPolicy({}), {
    preset: "standard",
    profile: "native",
    useVm: true,
    compileNative: true,
    compileWasm: true,
    vmHardening: "standard",
    minify: true,
  });

  assert.deepEqual(resolveBuildPolicy({ preset: "MAXIMUM" }), {
    preset: "maximum",
    profile: "native",
    useVm: true,
    compileNative: true,
    compileWasm: false,
    vmHardening: "intense",
    minify: true,
  });

  assert.deepEqual(resolveBuildPolicy({ preset: "maximum", vmHardening: undefined }), {
    preset: "maximum",
    profile: "native",
    useVm: true,
    compileNative: true,
    compileWasm: false,
    vmHardening: "intense",
    minify: true,
  });
  assert.deepEqual(resolveBuildPolicy({ preset: "maximum", vmHardening: null }), {
    preset: "maximum",
    profile: "native",
    useVm: true,
    compileNative: true,
    compileWasm: false,
    vmHardening: "intense",
    minify: true,
  });

  assert.deepEqual(resolveBuildPolicy({
    preset: "standard",
    profile: "portable",
    profileSpecified: true,
    compileNative: false,
    compileWasm: false,
    vmHardening: "off",
    vmHardeningSpecified: true,
    minify: false,
  }), {
    preset: "standard",
    profile: "portable",
    useVm: true,
    compileNative: false,
    compileWasm: false,
    vmHardening: "off",
    minify: false,
  });

  assert.throws(() => resolveBuildPolicy({ preset: "maximum", profile: "portable", profileSpecified: true }), /native-only/);
  assert.throws(() => resolveBuildPolicy({ preset: "maximum", compileNative: false }), /requires native compilation/);
  assert.throws(() => resolveBuildPolicy({ preset: "maximum", useVm: false }), /requires VM compilation/);
  assert.throws(() => resolveBuildPolicy({ preset: "maximum", vmHardening: "standard" }), /requires --vm-hardening intense/);
  assert.throws(() => resolveBuildPolicy({ preset: "maximum", vmHardening: "off" }), /requires --vm-hardening intense/);
  assert.throws(() => resolveBuildPolicy({ preset: "unknown" }), /Expected 'standard' or 'maximum'/);
});

test("[PHASE-5][CAPABILITY-VALIDATION-01] compiler capabilities are bounded, unique, and backed by real build adapters", () => {
  const validated = validateVmCapabilities(VM_CAPABILITIES);
  assert.deepEqual(validated, VM_CAPABILITIES);
  assert.equal(Object.isFrozen(validated), true);
  assert.equal(Object.isFrozen(validated.supportedBackends), true);

  assert.throws(() => validateVmCapabilities(null), /invalid image capability descriptor/);
  assert.throws(() => validateVmCapabilities({ ...VM_CAPABILITIES, architecture: "" }), /architecture/);
  assert.throws(() => validateVmCapabilities({ ...VM_CAPABILITIES, imageFormatVersion: 0 }), /image-format version/);
  assert.throws(() => validateVmCapabilities({
    ...VM_CAPABILITIES,
    supportedBackends: ["native", "native"],
  }), /supported-backend capability list/);
  assert.throws(() => validateVmCapabilities({
    ...VM_CAPABILITIES,
    supportedBackends: ["native", "future-backend"],
  }), /without a build adapter/);
  assert.throws(() => validateVmCapabilities({
    ...VM_CAPABILITIES,
    architecture: "register",
  }), /not supported by backend adapter/);
  assert.throws(() => validateVmCapabilities({
    ...VM_CAPABILITIES,
    imageFormatVersion: 2,
    instructionSchema: "jsc-opcode-schema-v1",
  }), /not supported by backend adapter/);
  assert.throws(() => validateVmCapabilities({
    ...VM_CAPABILITIES,
    operandEncoding: "register-indexed",
  }), /not supported by backend adapter/);
});

test("[PHASE-5][CLI-01] CLI rejects invalid Maximum combinations before input processing and documents scopes", () => {
  const conflicts = [
    [["--preset", "maximum", "--profile", "portable"], /Maximum preset is native-only/],
    [["--preset", "maximum", "--no-compile"], /requires native compilation/],
    [["--preset", "maximum", "--no-vm"], /requires VM compilation/],
    [["--preset", "maximum", "--vm-hardening", "standard"], /requires --vm-hardening intense/],
    [["--preset", "maximum", "--vm-hardening", "off"], /requires --vm-hardening intense/],
    [["--preset", "not-a-preset"], /Invalid preset/],
  ];
  for (const [args, expected] of conflicts) {
    const result = runCli(args);
    assert.equal(result.status, 1, args.join(" ") + " should be rejected");
    assert.match(result.stderr, expected, result.stderr);
  }

  const help = runCli(["--help"]);
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /--preset <name>.*standard.*maximum/);
  assert.match(help.stdout, /--vm-hardening <lvl>.*off.*standard.*intense/);
  assert.match(help.stdout, /--no-minify/);
  assert.match(help.stdout, /--no-rename\s+Skip identifier renaming/);
  assert.match(help.stdout, /--no-vm\s+Disable VM compilation/);
});

test("[PHASE-5][CAPABILITY-01] authenticated package metadata records compiler-owned VM requirements", () => {
  const meta = createBundleMeta({
    entryId: 0,
    modules: [{ id: 0, vmEntryFnId: 0, isJson: false }],
    profile: "native",
    preset: "maximum",
    nativeOnly: true,
    target: [process.platform, process.arch],
    vmCapabilities: VM_CAPABILITIES,
    rng: createRng(0x5a17),
  });

  assert.equal(meta.metaObj.preset, "maximum");
  assert.equal(meta.metaObj.profile, "native");
  assert.deepEqual(meta.metaObj.vmCapabilities, VM_CAPABILITIES);
});

test("[PHASE-5][LOCKED-CAPABILITY-01] optional VM capabilities survive native and portable locked manifests", () => {
  const modules = [{ id: 0, vmEntryFnId: 0 }];
  const native = serializeLockedPayload({
    entryId: 0,
    modules,
    target: { platform: process.platform, arch: process.arch },
    nativeBytes: Buffer.from("native-runtime"),
    vmCapabilities: VM_CAPABILITIES,
  });
  const parsedNative = parseLockedPayload(native);
  assert.deepEqual(parsedNative.vmCapabilities, VM_CAPABILITIES);
  assert.deepEqual(parsedNative.nativeBytes, Buffer.from("native-runtime"));

  const portable = serializePortableLockedPayload({
    entryId: 0,
    modules,
    nativeTarget: null,
    nativeBytes: Buffer.alloc(0),
    wasmBytes: Buffer.alloc(0),
    vmImage: Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]),
    vmCapabilities: VM_CAPABILITIES,
  });
  const parsedPortable = parseLockedPayload(portable);
  assert.deepEqual(parsedPortable.vmCapabilities, VM_CAPABILITIES);
  assert.deepEqual(parsedPortable.vmImage, Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]));

  // Existing payload manifests without the additive descriptor remain readable.
  const legacyNative = serializeLockedPayload({
    entryId: 0,
    modules,
    target: { platform: process.platform, arch: process.arch },
    nativeBytes: Buffer.from("legacy-native-runtime"),
  });
  assert.equal(Object.hasOwn(parseLockedPayload(legacyNative), "vmCapabilities"), false);

  assert.throws(() => serializePortableLockedPayload({
    entryId: 0,
    modules,
    nativeTarget: null,
    nativeBytes: Buffer.alloc(0),
    wasmBytes: Buffer.alloc(0),
    vmImage: Buffer.from([1]),
    vmCapabilities: { ...VM_CAPABILITIES, imageFormatVersion: 0 },
  }), /image format version is invalid/);
});

test("[PHASE-5][MAXIMUM-01] Maximum builds an intense native-only artifact and no-minify remains syntax-checked", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_maximum_"));
  try {
    const input = path.join(dir, "entry.js");
    const output = path.join(dir, "entry.protected.js");
    fs.writeFileSync(input, 'console.log("PHASE5_MAXIMUM_OK");\n', "utf8");

    const build = runCli([input, "--output", output, "--preset", "maximum", "--no-minify"]);
    assert.equal(build.status, 0, build.stderr + "\n" + build.stdout);
    assert.match(build.stdout, /hardening=intense/);
    const artifact = fs.readFileSync(output, "utf8");
    assert.match(artifact, /^#![^\r\n]*\r?\n\/\* Protected by JSCloak \*\/\r?\n"use strict";/);
    assert.match(artifact, /"use strict";\n/, "--no-minify should retain line-oriented formatting");
    assert.doesNotMatch(artifact, /\b_D_W\b|\b_D_F\b/, "Maximum must not package WASM or JS fallback payloads");

    const execution = spawnSync(process.execPath, [output], { cwd: dir, encoding: "utf8", timeout: 30000 });
    assert.equal(execution.status, 0, execution.stderr);
    assert.equal(execution.stdout.trim(), "PHASE5_MAXIMUM_OK");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[STAGE-6][MAXIMUM-LOCKED-01] Maximum remains native-only when the VM payload is encrypted", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_stage6_maximum_locked_"));
  try {
    const input = path.join(dir, "entry.js");
    const output = path.join(dir, "entry.maximum-locked.js");
    fs.writeFileSync(input, 'console.log("STAGE6_MAXIMUM_LOCKED_OK");\n', "utf8");

    const build = runCli([input, "--output", output, "--preset", "maximum", "--key"]);
    assert.equal(build.status, 0, build.stderr + "\n" + build.stdout);
    assert.match(build.stdout, /hardening=intense/);
    const keyMatch = build.stderr.match(/Recovery key \(base64url; keep it separate from the artifact\): ([A-Za-z0-9_-]{43})/);
    assert.ok(keyMatch, "Maximum locked build must return its recovery key separately");
    const artifact = fs.readFileSync(output, "utf8");
    assert.match(artifact, /^#![^\r\n]*\r?\n\/\* Protected by JSCloak \*\/\r?\n/);
    assert.match(artifact, /\b_sealed\b/, "locked artifact must contain the authenticated envelope");
    assert.doesNotMatch(artifact, /\b_D_W\b|\b_D_F\b|\b_D_N\b|new Function\s*\(|astSources/,
      "Maximum locked artifact must use the stripped native loader, not standard/fallback launchers");

    const correct = spawnSync(process.execPath, [output], {
      cwd: dir,
      encoding: "utf8",
      timeout: 30000,
      env: { ...process.env, JSCLOAK_KEY: keyMatch[1] },
    });
    assert.equal(correct.status, 0, correct.stderr);
    assert.equal(correct.stdout.trim(), "STAGE6_MAXIMUM_LOCKED_OK");

  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
