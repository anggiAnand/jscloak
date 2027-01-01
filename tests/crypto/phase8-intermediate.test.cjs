"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { sealPayload, openPayload } = require("../../src/crypto/crypto");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const {
  ensureCryptoWasmProvider,
  buildEnvironmentForLinker,
  OUTPUT: WASM_PROVIDER_OUTPUT,
} = require("../../scripts/build-crypto-wasm-provider");
const { buildLinkArgs } = require("../../scripts/build-crypto-provider");
const { lowerModuleToES5 } = require("../../src/lowerer");

const provider = loadNativeProvider();
const ROOT = path.resolve(__dirname, "../..");
const PRIVATE_MARKER = "JSCLOAK_PHASE8_PRIVATE_MODULE_MARKER";

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_"));
}

function runArtifact(file, env = {}) {
  return spawnSync(process.execPath, [file], {
    detached: true,
    cwd: path.dirname(file),
    encoding: "utf8",
    timeout: 90000,
    env: { ...process.env, ...env },
  });
}

function lockedOptions(profile, extra = {}) {
  return {
    profile,
    lockedMode: "key",
    recoveryKey: Buffer.alloc(32, 0x58),
    quiet: true,
    ...(profile === "portable" ? { compileNative: false, compileWasm: false } : {}),
    ...extra,
  };
}

test("[PHASE-8/M2] recipient key iteration continues after a fingerprint match fails HPKE authentication", () => {
  const recipientPrivate = crypto.randomBytes(32);
  const collidingPrivate = crypto.randomBytes(32);
  const recipientPublic = provider.x25519Public(recipientPrivate);
  const plaintext = Buffer.from("recipient iteration succeeds");
  let sealed;
  let opened;

  try {
    sealed = sealPayload(plaintext, { mode: "recipients", publicKeys: [recipientPublic] }, provider);
    const candidateProvider = Object.create(null);
    for (const name of ["aeadEncrypt", "aeadDecrypt", "argon2id", "hpkeSeal", "hpkeOpen", "x25519Public", "wipe"]) {
      candidateProvider[name] = name === "x25519Public"
        ? (privateKey) => privateKey.equals(collidingPrivate)
          ? recipientPublic
          : provider.x25519Public(privateKey)
        : provider[name].bind(provider);
    }

    opened = openPayload(sealed, {
      mode: "recipients",
      privateKeys: [collidingPrivate, recipientPrivate],
    }, candidateProvider);
    assert.deepEqual(opened.plaintext, plaintext);

    assert.throws(() => openPayload(sealed, {
      mode: "recipients",
      privateKeys: ["not-a-byte-buffer"],
    }, provider), TypeError, "invalid recipient credential types must not be silently skipped");
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    if (sealed) sealed.fill(0);
    recipientPrivate.fill(0);
    collidingPrivate.fill(0);
    recipientPublic.fill(0);
    plaintext.fill(0);
  }
});

test("[PHASE-8/L3] WASM runtime converts a missing host exception handle into the opaque E0 error", () => {
  const source = fs.readFileSync(path.join(ROOT, "src", "runtime", "vm_wasm_tpl.js"), "utf8");
  assert.match(source, /if \(eh < 0 \|\| eh >= _vals\.length\) throw new Error\("E0"\);/);
  assert.doesNotMatch(source, /throw _vals\[-1\]/);
});

test("[PHASE-8/L4] native crypto provider accepts Uint8Array views with Buffer parity", () => {
  const key = Buffer.alloc(32, 0x61);
  const nonce = Buffer.alloc(12, 0x62);
  const aad = Buffer.from("native-Uint8Array-parity");
  const plaintext = Buffer.from("typed-array inputs are supported");
  const view = (buffer) => new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  try {
    const encrypted = provider.aeadEncrypt(view(key), view(nonce), view(aad), view(plaintext));
    assert.deepEqual(
      provider.aeadDecrypt(view(key), view(nonce), view(aad), view(encrypted)),
      plaintext
    );
    assert.deepEqual(provider.x25519Public(view(key)), provider.x25519Public(key));
    assert.throws(() => provider.aeadEncrypt(new Uint16Array(16), nonce, aad, plaintext),
      /Buffer or Uint8Array/);
  } finally {
    key.fill(0);
    nonce.fill(0);
    plaintext.fill(0);
  }
});

test("[PHASE-8/L5] crypto linker flags match platform VM addon hardening and custom WASM_LD reaches clang PATH", () => {
  const linux = buildLinkArgs("linux");
  assert.ok(linux.includes("-Wl,--gc-sections"));
  assert.ok(linux.includes("-Wl,-s"));

  const windows = buildLinkArgs("win32", "C:/node/node.lib");
  assert.ok(windows.includes("-Wl,--gc-sections"));
  assert.ok(windows.includes("-Wl,--exclude-all-symbols"));
  assert.ok(windows.includes("C:/node/node.lib"));

  const macos = buildLinkArgs("darwin");
  assert.ok(macos.includes("-bundle"));
  assert.ok(macos.includes("-undefined"));
  assert.ok(macos.includes("dynamic_lookup"));
  assert.ok(macos.includes("-framework"));
  assert.ok(macos.includes("Security"));
  assert.ok(macos.includes("CoreFoundation"));
  assert.ok(windows.includes("-ladvapi32"));

  const env = buildEnvironmentForLinker("/opt/llvm/bin/wasm-ld", { PATH: "/usr/bin", MARKER: "yes" });
  assert.equal(env.PATH, `/opt/llvm/bin${path.delimiter}/usr/bin`);
  assert.equal(env.MARKER, "yes");
});

test("[PHASE-8/M3] portable crypto provider ensure helper reuses a cached output without invoking the toolchain", () => {
  const dir = tempDir();
  try {
    const cached = path.join(dir, "cached-provider.wasm");
    fs.writeFileSync(cached, Buffer.from("already-built-provider"));
    const before = fs.readFileSync(cached);
    const resolved = ensureCryptoWasmProvider({ outputPath: cached, compiler: "missing-compiler-must-not-run" });
    assert.equal(resolved, cached);
    assert.deepEqual(fs.readFileSync(cached), before);
    assert.equal(fs.readdirSync(dir).length, 1, "cache hit must not create a temporary build directory");

    const coldOutput = path.join(dir, "cold-provider.wasm");
    const coldResolved = ensureCryptoWasmProvider({ outputPath: coldOutput });
    assert.equal(coldResolved, coldOutput);
    assert.ok(fs.statSync(coldOutput).size > 1024, "cold build must publish a complete WASM binary");
    assert.deepEqual(fs.readdirSync(dir).sort(), ["cached-provider.wasm", "cold-provider.wasm"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(fs.existsSync(WASM_PROVIDER_OUTPUT), "the integration suite should have a built WASM helper");
});

test("[PHASE-8/M4/L1] portable and native locked loaders preserve typed credential errors; portable marker and warning work", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x58);
  const recipientPrivateKeys = Array.from({ length: 16 }, () => crypto.randomBytes(32));
  let recipientPublicKey = null;
  try {
    const input = path.join(dir, "app.js");
    fs.writeFileSync(input, `console.log(${JSON.stringify(PRIVATE_MARKER)});\n`, "utf8");

    const nativeTemplate = fs.readFileSync(path.join(ROOT, "src", "runtime", "minimal_crypto_loader.js"), "utf8");
    assert.doesNotMatch(nativeTemplate, /\/\^Set \\|\^JSCLOAK_/,
      "native credential diagnostics must use an explicit code, not message-prefix matching");

    const nativeOutput = path.join(dir, "native-custom-key.js");
    protectProject(input, nativeOutput, lockedOptions("native", { keyEnv: "CUSTOM_KEY", recoveryKey: key }));
    const nativeInvalid = runArtifact(nativeOutput, { CUSTOM_KEY: "not base64url!" });
    assert.notEqual(nativeInvalid.status, 0);
    assert.match(nativeInvalid.stderr, /CUSTOM_KEY must be unpadded base64url of the expected length/);
    assert.doesNotMatch(nativeInvalid.stderr, /Invalid protected artifact/);

    recipientPublicKey = provider.x25519Public(recipientPrivateKeys[0]);

    const nativeRecipientsOutput = path.join(dir, "native-recipients.js");
    protectProject(input, nativeRecipientsOutput, {
      ...lockedOptions("native", { recoveryKey: key }),
      lockedMode: "recipients",
      recipientPublicKeys: [recipientPublicKey],
    });
    const nativeRecipientsInvalid = runArtifact(nativeRecipientsOutput, { JSCLOAK_PRIVATE_KEYS: "{" });
    assert.notEqual(nativeRecipientsInvalid.status, 0);
    assert.match(nativeRecipientsInvalid.stderr, /JSCLOAK_PRIVATE_KEYS must be a JSON array/);
    assert.doesNotMatch(nativeRecipientsInvalid.stderr, /Invalid protected artifact/);

    const portableOutput = path.join(dir, "portable-recipients.js");
    protectProject(input, portableOutput, {
      ...lockedOptions("portable", { recoveryKey: key }),
      lockedMode: "recipients",
      recipientPublicKeys: [recipientPublicKey],
    });
    const portableSource = fs.readFileSync(portableOutput, "utf8");
    assert.ok(portableSource.startsWith("#!/usr/bin/env node\n/* Protected by JSCloak */"));

    const portableInvalid = runArtifact(portableOutput, { JSCLOAK_PRIVATE_KEYS: "{" });
    assert.notEqual(portableInvalid.status, 0);
    assert.match(portableInvalid.stderr, /JSCLOAK_PRIVATE_KEYS must be a JSON array/);
    assert.doesNotMatch(portableInvalid.stderr, /Invalid protected artifact/);

    const validPrivateKeys = "[\n" + recipientPrivateKeys
      .map((privateKey) => "\"" + privateKey.toString("base64url") + "\"")
      .join(",\n" + " ".repeat(80)) + "\n]";
    assert.ok(Buffer.byteLength(validPrivateKeys, "utf8") > 1024);
    assert.ok(Buffer.byteLength(validPrivateKeys, "utf8") < 4096);
    const fallback = runArtifact(portableOutput, { JSCLOAK_PRIVATE_KEYS: validPrivateKeys, JSCLOAK_FALLBACK: "1" });
    assert.equal(fallback.status, 0, fallback.stderr);
    assert.equal(fallback.stdout.trim(), PRIVATE_MARKER);
    assert.match(fallback.stderr, /Warning: executing the JavaScript fallback tier/);

    const suppressed = runArtifact(portableOutput, {
      JSCLOAK_PRIVATE_KEYS: validPrivateKeys,
      JSCLOAK_FALLBACK: "1",
      JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
    });
    assert.equal(suppressed.status, 0, suppressed.stderr);
    assert.doesNotMatch(suppressed.stderr, /Warning: executing the JavaScript fallback tier/);
  } finally {
    key.fill(0);
    for (const privateKey of recipientPrivateKeys) privateKey.fill(0);
    if (recipientPublicKey) recipientPublicKey.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-8/M6/M7] locked .mjs modules lower to CommonJS and JSON __proto__ remains an own data property", () => {
  const dir = tempDir();
  const key = Buffer.alloc(32, 0x59);
  let opened;
  try {
    const entry = path.join(dir, "entry.mjs");
    const helper = path.join(dir, "helper.mjs");
    const config = path.join(dir, "config.json");
    const output = path.join(dir, "locked-esm-json.js");

    fs.writeFileSync(helper, "export const value = 35;\n", "utf8");
    // JSON.stringify omits an object-literal __proto__ property; write the JSON
    // source explicitly so the module has a real own '__proto__' key.
    fs.writeFileSync(config, '{"__proto__":{"polluted":true},"value":7}\n', "utf8");
    fs.writeFileSync(entry, [
      'import { value } from "./helper.mjs";',
      'import config from "./config.json";',
      'console.log("PHASE8:" + value + ":" + config.value + ":" +',
      '  Object.prototype.hasOwnProperty.call(config, "__proto__") + ":" +',
      '  config.__proto__.polluted + ":" + ({}).polluted);',
      "",
    ].join("\n"), "utf8");

    const written = protectProject(entry, output, lockedOptions("native", { recoveryKey: key, projectRoot: dir }));
    assert.equal(written, output);

    const artifact = fs.readFileSync(output, "utf8");
    assert.equal(artifact.includes(PRIVATE_MARKER), false);
    const envelopeMatch = artifact.match(/\bvar\s+_sealed\s*=\s*Buffer\.from\("([A-Za-z0-9+/=]+)"\s*,\s*"base64"\s*\);/);
    assert.ok(envelopeMatch, "locked artifact must embed an encrypted envelope");
    const envelope = Buffer.from(envelopeMatch[1], "base64");
    opened = require("../../src/crypto/crypto").openPayload(
      envelope,
      { mode: "key", key },
      provider
    );
    const parsed = require("../../src/crypto/locked_payload").parseLockedPayload(opened.plaintext);
    assert.equal(parsed.modules.length, 3);
    parsed.nativeBytes.fill(0);
    parsed.wasmBytes.fill(0);
    parsed.vmImage.fill(0);

    const result = runArtifact(output, { JSCLOAK_KEY: key.toString("base64url") });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "PHASE8:35:7:true:true:undefined");
  } finally {
    if (opened && Buffer.isBuffer(opened.plaintext)) opened.plaintext.fill(0);
    key.fill(0);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-8/M7] .mjs and .mts filenames both emit CommonJS under the locked compiler profile", () => {
  const dir = tempDir();
  try {
    const javascriptModule = lowerModuleToES5({
      id: 0,
      filePath: path.join(dir, "module.mjs"),
      relPath: "module.mjs",
      isJson: false,
      resolvedDeps: {},
      source: "export const answer = 42;",
    });
    assert.match(javascriptModule.loweredSource, /exports\.answer/);
    assert.doesNotMatch(javascriptModule.loweredSource, /\bexport\s/);

    const typescriptModule = lowerModuleToES5({
      id: 1,
      filePath: path.join(dir, "module.mts"),
      relPath: "module.mts",
      isJson: false,
      resolvedDeps: {},
      source: "export const answer: number = 42;",
    });
    assert.match(typescriptModule.loweredSource, /exports\.answer/);
    assert.doesNotMatch(typescriptModule.loweredSource, /\bexport\s/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-8/M6] JSON module lowering strips a leading BOM before JSON.parse", () => {
  const dir = tempDir();
  try {
    const lowered = lowerModuleToES5({
      id: 0,
      filePath: path.join(dir, "bom.json"),
      relPath: "bom.json",
      isJson: true,
      source: "\uFEFF{\"value\":42}",
    });
    assert.match(lowered.loweredSource, /JSON\.parse/);
    assert.doesNotMatch(lowered.loweredSource, /\uFEFF/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-8/M6] invalid .json source is rejected at build time rather than emitted as JavaScript", () => {
  const dir = tempDir();
  try {
    assert.throws(() => lowerModuleToES5({
      id: 0,
      filePath: path.join(dir, "bad.json"),
      relPath: "bad.json",
      isJson: true,
      source: "({ value: process.env.BAD })",
    }), /Invalid JSON module 'bad.json'/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// The portable builder is deliberately fed source strings containing String.replace
// metacharacters to guard against replacement-pattern expansion ($&, $`, $').
test("[PHASE-8/L2] portable source injection uses literal replacement callbacks", () => {
  const source = fs.readFileSync(path.join(ROOT, "src", "runtime", "minimal_crypto_loader_portable.js"), "utf8");
  const callbackReplacements = source.match(/\.replace\("__JSC_[^"]+", \(\) =>/g) || [];
  assert.equal(callbackReplacements.length, 11, "all generated source and binary substitutions must use callback replacers");
});
