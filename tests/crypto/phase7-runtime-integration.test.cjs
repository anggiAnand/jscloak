"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const { buildCryptoProvider, OUTPUT: NATIVE_PROVIDER_PATH } = require("../../scripts/build-crypto-provider");
const {
  createWasmProvider,
  MAX_ARENA_OPERATION_BYTES,
  estimateOperationArenaBytes,
} = require("../../src/crypto/wasm_provider");
const {
  PORTABLE_LOCKED_PAYLOAD_MAGIC,
  serializePortableLockedPayload,
  serializeLockedPayload,
  parseLockedPayload,
} = require("../../src/crypto/locked_payload");
const {
  buildCryptoWasmProvider,
  OUTPUT: WASM_PROVIDER_PATH,
} = require("../../scripts/build-crypto-wasm-provider");

if (!fs.existsSync(NATIVE_PROVIDER_PATH)) buildCryptoProvider();
if (!fs.existsSync(WASM_PROVIDER_PATH)) buildCryptoWasmProvider();
const nativeProvider = loadNativeProvider();
const wasmBytes = fs.readFileSync(WASM_PROVIDER_PATH);
const wasmProvider = createWasmProvider(wasmBytes);

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runArtifact(file, env = {}) {
  return spawnSync(process.execPath, [file], {
    detached: true,
    cwd: path.dirname(file),
    encoding: "utf8",
    timeout: 60000,
    env: {
      ...process.env,
      JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
      ...env,
    },
  });
}

function makeProject(dir) {
  const entry = path.join(dir, "entry.js");
  fs.writeFileSync(entry, [
    'const helper = require("./helper.js");',
    'const config = require("./config.json");',
    'const privateMarker = "PHASE7_PRIVATE_SOURCE_SHOULD_NOT_APPEAR";',
    'console.log("PHASE7_OK:" + helper(config.value) + ":" + privateMarker.length);',
    "",
  ].join("\n"));
  fs.writeFileSync(path.join(dir, "helper.js"), [
    "module.exports = function phase7Helper(value) {",
    "  return value + 1;",
    "};",
    "",
  ].join("\n"));
  fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ value: 41 }) + "\n");
  return entry;
}

function portableOptions(key, overrides = {}) {
  return {
    profile: "portable",
    lockedMode: "key",
    recoveryKey: key,
    quiet: true,
    ...overrides,
  };
}

test("[PHASE-7] freestanding WASM crypto provider has no imports and a bounded memory interface", () => {
  const module = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(module);
  const exports = WebAssembly.Module.exports(module).map((item) => item.name);
  assert.deepEqual(imports, []);
  for (const name of [
    "memory", "w_alloc", "w_reset", "w_aead_encrypt", "w_aead_decrypt",
    "w_argon2id", "w_hpke_seal", "w_hpke_open", "w_x25519_public",
  ]) assert.ok(exports.includes(name), "missing WASM provider export: " + name);

  const instance = new WebAssembly.Instance(module, {});
  assert.equal(instance.exports.memory.buffer.byteLength, 2 * 1024 * 1024);
  assert.equal(instance.exports.w_alloc(0xffffffff), 0,
    "allocator must reject requests beyond the 512 MiB provider budget");
});

test("[PHASE-7] WASM crypto matches native RFC/reference outputs for AEAD, HPKE, Argon2id, and X25519", () => {
  const fromHex = (value) => Buffer.from(value, "hex");
  const key = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = fromHex("070000004041424344454647");
  const aad = fromHex("50515253c0c1c2c3c4c5c6c7");
  const plaintext = Buffer.from(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  );
  const nativeSealed = nativeProvider.aeadEncrypt(key, nonce, aad, plaintext);
  const wasmSealed = wasmProvider.aeadEncrypt(key, nonce, aad, plaintext);
  assert.deepEqual(wasmSealed, nativeSealed);
  assert.deepEqual(wasmProvider.aeadDecrypt(key, nonce, aad, wasmSealed), plaintext);

  const badTag = Buffer.from(wasmSealed);
  badTag[badTag.length - 1] ^= 1;
  assert.throws(() => wasmProvider.aeadDecrypt(key, nonce, aad, badTag), /Authentication failed/);

  const skE = fromHex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
  const pkR = fromHex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
  const skR = fromHex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
  const info = fromHex("4f6465206f6e2061204772656369616e2055726e");
  const hpkeAad = fromHex("436f756e742d30");
  const hpkePlain = fromHex("4265617574792069732074727574682c20747275746820626561757479");
  const nativeHpke = nativeProvider.hpkeSeal(skE, pkR, info, hpkeAad, hpkePlain);
  const wasmHpke = wasmProvider.hpkeSeal(skE, pkR, info, hpkeAad, hpkePlain);
  assert.deepEqual(wasmHpke.enc, nativeHpke.enc);
  assert.deepEqual(wasmHpke.ciphertext, nativeHpke.ciphertext);
  assert.deepEqual(wasmProvider.hpkeOpen(
    wasmHpke.enc, skR, info, hpkeAad, wasmHpke.ciphertext
  ), hpkePlain);
  const badHpkeAad = Buffer.from(hpkeAad);
  badHpkeAad[0] ^= 1;
  assert.throws(() => nativeProvider.hpkeOpen(
    nativeHpke.enc, skR, info, badHpkeAad, nativeHpke.ciphertext
  ), /Authentication failed/);
  assert.throws(() => wasmProvider.hpkeOpen(
    wasmHpke.enc, skR, info, badHpkeAad, wasmHpke.ciphertext
  ), /Authentication failed/);
  const badEnc = Buffer.from(wasmHpke.enc);
  badEnc[0] ^= 1;
  assert.throws(() => wasmProvider.hpkeOpen(
    badEnc, skR, info, hpkeAad, wasmHpke.ciphertext
  ), /Authentication failed/);

  const password = Buffer.alloc(32, 1);
  const salt = Buffer.alloc(16, 2);
  assert.deepEqual(
    wasmProvider.argon2id(password, salt, 32, 3, 4),
    nativeProvider.argon2id(password, salt, 32, 3, 4)
  );
  const memoryBeforeInvalidParams = wasmProvider.inspect().memoryBytes;
  for (const args of [
    [32.5, 3, 4],
    ["32", 3, 4],
    [32, 0, 4],
    [32, 3, 17],
    [31, 3, 4],
    [256 * 1024 + 1, 3, 4],
    [64 * 1024 + 1, 1, 4],
    [32 * 1024, 9, 4],
  ]) {
    assert.throws(() => wasmProvider.argon2id(password, salt, ...args),
      /integer|limits/, "WASM Argon2 adapter must reject invalid parameters before invoking C");
    assert.throws(() => nativeProvider.argon2id(password, salt, ...args),
      /integer|limits/, "native and WASM providers must apply the same Argon2 parameter policy");
  }
  assert.equal(wasmProvider.inspect().memoryBytes, memoryBeforeInvalidParams,
    "invalid Argon2 parameters must be rejected before growing or allocating WASM memory");
  assert.equal(wasmProvider.inspect().maximumOperationArenaBytes, MAX_ARENA_OPERATION_BYTES);
  const boundedArgonRequest = estimateOperationArenaBytes([32, 16], [32], 256 * 1024 * 1024);
  assert.ok(boundedArgonRequest < MAX_ARENA_OPERATION_BYTES,
    "max-policy Argon2 workspace plus provider buffers must fit the operation budget");
  assert.throws(() => estimateOperationArenaBytes(
    [255 * 1024 * 1024], [255 * 1024 * 1024], 0
  ), /total memory budget/,
  "input and output allocations that exceed the total memory budget must be rejected before touching WASM memory");

  const privateKey = Buffer.alloc(32, 5);
  assert.deepEqual(
    wasmProvider.x25519Public(privateKey),
    nativeProvider.x25519Public(privateKey)
  );
});

test("[PHASE-7] secure-zero survives optimized native compilation", (t) => {
  const dir = tempDir("jscloak_phase7_wipe_");
  try {
    const source = path.join(dir, "wipe.c");
    const output = path.join(dir, process.platform === "win32" ? "wipe.exe" : "wipe");
    fs.writeFileSync(source, [
      '#include "secure_zero.h"',
      "int main(void) {",
      "  unsigned char value[4096];",
      "  for (unsigned long i = 0; i < sizeof(value); i++) value[i] = 0xa5;",
      "  jsc_secure_zero(value, sizeof(value));",
      "  for (unsigned long i = 0; i < sizeof(value); i++) if (value[i] != 0) return 1;",
      "  return 0;",
      "}",
      "",
    ].join("\n"));
    const compiler = process.env.CC || (process.platform === "win32" ? "gcc" : process.platform === "darwin" ? "clang" : "cc");
    execFileSync(compiler, [
      "-O3", "-DNDEBUG",
      "-I", path.resolve(__dirname, "../../src/crypto"),
      source, "-o", output,
    ], { stdio: "pipe" });
    const result = spawnSync(output, [], { encoding: "utf8", timeout: 10000 });
    assert.equal(result.status, 0, result.stderr || "secure-zero optimized test returned nonzero");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-7] portable locked v2 payload round-trips all optional runtime tiers and keeps native v1 intact", () => {
  const common = { entryId: 0, modules: [{ id: 0, vmEntryFnId: 0 }] };
  const nativeV1 = serializeLockedPayload({
    ...common,
    target: { platform: "linux", arch: "x64" },
    nativeBytes: Buffer.from("native"),
  });
  assert.deepEqual(parseLockedPayload(nativeV1).nativeBytes, Buffer.from("native"));

  const portableV2 = serializePortableLockedPayload({
    ...common,
    nativeTarget: { platform: "linux", arch: "x64" },
    nativeBytes: Buffer.from("native"),
    wasmBytes: Buffer.from("wasm"),
    vmImage: Buffer.from("vm-image"),
  });
  assert.deepEqual(portableV2.subarray(0, 8), PORTABLE_LOCKED_PAYLOAD_MAGIC);
  const parsed = parseLockedPayload(portableV2);
  assert.equal(parsed.version, 2);
  assert.deepEqual(parsed.nativeBytes, Buffer.from("native"));
  assert.deepEqual(parsed.wasmBytes, Buffer.from("wasm"));
  assert.deepEqual(parsed.vmImage, Buffer.from("vm-image"));

  assert.throws(() => serializePortableLockedPayload({
    ...common,
    nativeTarget: null,
    nativeBytes: null,
    wasmBytes: null,
    vmImage: null,
  }), /VM image/);
});

test("[PHASE-7] portable locked artifact executes native, WASM, and JavaScript VM tiers only after authentication", () => {
  const dir = tempDir("jscloak_phase7_tiers_");
  const key = Buffer.alloc(32, 0x73);
  try {
    const entry = makeProject(dir);
    const output = path.join(dir, "portable-locked.js");
    protectProject(entry, output, portableOptions(key));

    const artifact = fs.readFileSync(output, "utf8");
    assert.equal(artifact.includes("PHASE7_PRIVATE_SOURCE_SHOULD_NOT_APPEAR"), false,
      "source literals must remain inside the authenticated encrypted payload");
    assert.equal(artifact.includes("module.exports = function phase7Helper"), false);

    for (const tier of ["native", "wasm", "js"]) {
      const env = { JSCLOAK_KEY: key.toString("base64url") };
      if (tier === "wasm") env.JSCLOAK_FORCE_WASM = "1";
      if (tier === "js") env.JSCLOAK_FALLBACK = "1";
      const run = runArtifact(output, env);
      assert.equal(run.status, 0, tier + " tier failed: " + run.stderr);
      assert.equal(run.stdout.trim(), "PHASE7_OK:42:39", tier + " tier output mismatch");
    }

    const wrongKey = runArtifact(output, {
      JSCLOAK_KEY: Buffer.alloc(32, 0x74).toString("base64url"),
      JSCLOAK_FORCE_WASM: "1",
      JSCLOAK_FALLBACK: "1",
    });
    assert.notEqual(wrongKey.status, 0);
    assert.match(wrongKey.stderr, /Unable to unlock/);
    assert.equal(wrongKey.stdout.trim(), "",
      "authentication failure must not reach any fallback VM tier");

    const wasmOnlyDir = tempDir("jscloak_phase7_wasm_only_");
    try {
      const wasmOnlyEntry = makeProject(wasmOnlyDir);
      const wasmOnlyOutput = path.join(wasmOnlyDir, "wasm-only.js");
      protectProject(wasmOnlyEntry, wasmOnlyOutput, portableOptions(key, {
        compileNative: false,
        compileWasm: true,
      }));
      const wasmOnlyRun = runArtifact(wasmOnlyOutput, {
        JSCLOAK_KEY: key.toString("base64url"),
      });
      assert.equal(wasmOnlyRun.status, 0, wasmOnlyRun.stderr);
      assert.equal(wasmOnlyRun.stdout.trim(), "PHASE7_OK:42:39",
        "default selection must use the WASM tier when no native tier is packaged");
    } finally {
      fs.rmSync(wasmOnlyDir, { recursive: true, force: true });
    }

    const throwingDir = tempDir("jscloak_phase7_application_error_");
    try {
      const throwingEntry = path.join(throwingDir, "entry.js");
      const throwingOutput = path.join(throwingDir, "throwing.js");
      fs.writeFileSync(throwingEntry,
        'console.log("PHASE7_EXECUTION_STARTED"); throw new Error("PHASE7_APPLICATION_FAILURE");\n');
      protectProject(throwingEntry, throwingOutput, portableOptions(key));
      for (const tier of ["native", "wasm", "js"]) {
        const env = { JSCLOAK_KEY: key.toString("base64url") };
        if (tier === "wasm") env.JSCLOAK_FORCE_WASM = "1";
        if (tier === "js") env.JSCLOAK_FALLBACK = "1";
        const failed = runArtifact(throwingOutput, env);
        assert.notEqual(failed.status, 0, tier + " tier swallowed the application exception");
        assert.equal(failed.stdout.trim(), "PHASE7_EXECUTION_STARTED",
          tier + " tier executed the application more than once after an exception");
        assert.match(failed.stderr, /PHASE7_APPLICATION_FAILURE/);
      }
    } finally {
      fs.rmSync(throwingDir, { recursive: true, force: true });
    }
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-7] --no-wasm portable locked build retains the crypto helper and JavaScript-only VM path", () => {
  const dir = tempDir("jscloak_phase7_no_wasm_");
  const key = Buffer.alloc(32, 0x75);
  try {
    const entry = makeProject(dir);
    const output = path.join(dir, "portable-no-wasm.js");
    protectProject(entry, output, portableOptions(key, {
      compileNative: false,
      compileWasm: false,
    }));
    const artifact = fs.readFileSync(output, "utf8");
    assert.match(artifact, /createWasmProvider/,
      "the cryptographic WASM helper remains present when the VM WASM tier is disabled");
    const run = runArtifact(output, {
      JSCLOAK_KEY: key.toString("base64url"),
    });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout.trim(), "PHASE7_OK:42:39");
  } finally {
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-7] portable password and HPKE recipient credentials unlock through the shared WASM helper", () => {
  const dir = tempDir("jscloak_phase7_credentials_");
  try {
    const entry = path.join(dir, "entry.js");
    const output = path.join(dir, "portable-credentials.js");
    fs.writeFileSync(entry, 'console.log("PHASE7_CREDENTIALS_OK");\n');

    protectProject(entry, output, {
      projectRoot: dir,
      profile: "portable",
      lockedMode: "password",
      password: "phase7-passphrase",
      compileNative: false,
      compileWasm: false,
      quiet: true,
    });
    let run = runArtifact(output, { JSCLOAK_PASSWORD: "phase7-passphrase" });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout.trim(), "PHASE7_CREDENTIALS_OK");

    const recipientPrivate = Buffer.alloc(32, 0x29);
    const recipientPublic = nativeProvider.x25519Public(recipientPrivate);
    protectProject(entry, output, {
      projectRoot: dir,
      profile: "portable",
      lockedMode: "recipients",
      recipientPublicKeys: [recipientPublic],
      compileNative: false,
      compileWasm: false,
      quiet: true,
    });
    run = runArtifact(output, {
      JSCLOAK_PRIVATE_KEYS: JSON.stringify([recipientPrivate.toString("base64url")]),
    });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout.trim(), "PHASE7_CREDENTIALS_OK");
    recipientPrivate.fill(0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
