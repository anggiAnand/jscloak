"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const { loadNativeProvider } = require("../../src/crypto/native_provider");
const {
  createWasmProvider,
  WASM_PROVIDER_STACK_BYTES,
} = require("../../src/crypto/wasm_provider");
const {
  ensureCryptoWasmProvider,
  buildArgs: buildWasmArgs,
} = require("../../scripts/build-crypto-wasm-provider");

const ROOT = path.resolve(__dirname, "../..");

function readSource(relativePath) {
  return fs.readFileSync(path.join(ROOT, relativePath), "utf8");
}

function assertZeroCall(source, name, label) {
  const pattern = new RegExp(
    "jsc_secure_zero\\(\\s*" + name + "\\s*,\\s*sizeof\\(\\s*" + name + "\\s*\\)\\s*\\)"
  );
  assert.match(source, pattern, label + " must be explicitly zeroed after its final use");
}

function makeWasmProvider() {
  return createWasmProvider(fs.readFileSync(ensureCryptoWasmProvider()));
}

function assertWasmStackClean(provider, label) {
  const state = provider.inspect();
  assert.equal(state.stackBytes, WASM_PROVIDER_STACK_BYTES, label + ": stack size");
  assert.equal(state.stackPointer, WASM_PROVIDER_STACK_BYTES, label + ": restored stack pointer");
  assert.equal(state.stackZeroed, true, label + ": complete provider stack is zero");
}

test("[M1/SOURCE-01] HACL HPKE, HKDF/HMAC, SHA-256, X25519, ChaCha20, and Poly1305 local buffers are cleared", () => {
  const hpke = readSource("vendor/crypto/hacl-packages/src/Hacl_HPKE_Curve51_CP32_SHA256.c");
  for (const name of [
    "o_dh", "dh", "o_eae_prk", "o_shared", "shared", "o_secret",
    "o_context", "ctx_key", "ctx_nonce", "ctx_exporter", "nonce", "enc",
    "o_kemcontext", "kemcontext", "o_psk_id_hash", "o_info_hash",
    "tmp0", "tmp1", "tmp2", "tmp3", "tmp4",
  ]) assertZeroCall(hpke, name, "HPKE " + name);

  const hmac = readSource("src/crypto/hacl_sha256_hmac.c");
  for (const name of ["key_block", "ipad", "opad", "st"]) {
    assertZeroCall(hmac, name, "HMAC-SHA256 " + name);
  }

  const hkdf = readSource("src/crypto/hacl_sha256_hkdf.c");
  assertZeroCall(hkdf, "text", "HKDF-expand T/info/counter buffer");

  const sha256 = readSource("vendor/crypto/hacl-packages/src/Hacl_Hash_SHA2.c");
  for (const name of ["hash_old", "ws", "last", "totlen_buf", "hbuf", "st"]) {
    assertZeroCall(sha256, name, "SHA-256 " + name);
  }

  const curve = readSource("vendor/crypto/hacl-packages/src/Hacl_Curve25519_51.c");
  for (const name of ["tmp2", "p01_tmp1_swap", "t1", "tmp_w", "u64s", "init"]) {
    assertZeroCall(curve, name, "X25519 " + name);
  }

  const chacha = readSource("vendor/crypto/hacl-packages/src/Hacl_Chacha20.c");
  for (const name of ["k", "bl", "plain", "ctx"]) {
    assertZeroCall(chacha, name, "ChaCha20 " + name);
  }

  const aead = readSource("vendor/crypto/hacl-packages/src/Hacl_AEAD_Chacha20Poly1305.c");
  for (const name of ["e", "tmp", "ctx", "block", "computed_tag"]) {
    assertZeroCall(aead, name, "ChaCha20-Poly1305 " + name);
  }

  const poly1305 = readSource("vendor/crypto/hacl-packages/src/Hacl_MAC_Poly1305.c");
  for (const name of ["e", "tmp", "r1", "ctx", "tmp_block_state"]) {
    assertZeroCall(poly1305, name, "Poly1305 streaming/one-shot " + name);
  }
  assert.match(poly1305, /jsc_secure_zero\(block_state, 25U \* sizeof\(\*block_state\)\)/);
  assert.match(poly1305, /jsc_secure_zero\(k_, 32U \* sizeof\(\*k_\)\)/);

  const monocypher = readSource("vendor/crypto/monocypher/src/monocypher.c");
  assert.match(monocypher, /crypto_wipe\(&index_block, sizeof\(index_block\)\)/,
    "Argon2 indexing block must be cleared after the segment is complete");
  assert.match(monocypher, /WIPE_BUFFER\(initial_hash\)/);
  assert.match(monocypher, /WIPE_BUFFER\(hash_area\)/);
  assert.match(monocypher, /WIPE_BUFFER\(final_block\)/);
});

test("[M1/WASM-STACK-01] crypto helper exports a fixed stack contract and clears it after every provider operation", () => {
  const args = buildWasmArgs(path.join(ROOT, "build", "m1-stack-contract-test.wasm"));
  assert.ok(args.includes("-Wl,--stack-first"));
  assert.ok(args.includes("-Wl,-z,stack-size=" + WASM_PROVIDER_STACK_BYTES));
  assert.ok(args.includes("-Wl,--export=__stack_pointer"));
  assert.ok(args.includes("-Wl,--export=__heap_base"));

  const provider = makeWasmProvider();
  const initial = provider.inspect();
  assert.deepEqual(initial.imports, [], "provider stack clearing depends on no host imports or re-entry");
  assert.ok(initial.exports.includes("__stack_pointer"));
  assert.ok(initial.exports.includes("__heap_base"));
  assert.equal(initial.stackBytes, 1024 * 1024);
  assert.ok(initial.heapBase > initial.stackBytes,
    "static data and the allocator heap must begin strictly above the wiped stack region");
  assertWasmStackClean(provider, "fresh module");

  const privateKey = Buffer.alloc(32, 0x49);
  const publicKey = provider.x25519Public(privateKey);
  assert.equal(publicKey.length, 32);
  assertWasmStackClean(provider, "X25519 public-key derivation");

  const key = Buffer.alloc(32, 0x33);
  const nonce = Buffer.alloc(12, 0x72);
  const aad = Buffer.from("M1 stack wipe AAD");
  const plaintext = Buffer.from("The full WASM stack is cleared after AEAD.");
  const ciphertext = provider.aeadEncrypt(key, nonce, aad, plaintext);
  assertWasmStackClean(provider, "AEAD encryption");
  const opened = provider.aeadDecrypt(key, nonce, aad, ciphertext);
  assert.deepEqual(opened, plaintext);
  assertWasmStackClean(provider, "AEAD decryption");

  const tampered = Buffer.from(ciphertext);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => provider.aeadDecrypt(key, nonce, aad, tampered), /Authentication failed/);
  assertWasmStackClean(provider, "AEAD authentication failure");

  const password = Buffer.from("synthetic M1 test password");
  const salt = Buffer.alloc(16, 0x27);
  const derived = provider.argon2id(password, salt, 8192, 1, 1);
  assert.equal(derived.length, 32);
  assertWasmStackClean(provider, "Argon2id completion");

  for (const value of [privateKey, publicKey, key, nonce, aad, plaintext, ciphertext, opened,
    tampered, password, salt, derived]) value.fill(0);
});

test("[M1/HPKE-01] native and WASM HPKE remain interoperable after cleanup on success and authentication failure", () => {
  const native = loadNativeProvider();
  const wasm = makeWasmProvider();
  const recipientPrivate = Buffer.alloc(32, 0x42);
  const ephemeralPrivate = Buffer.alloc(32, 0x73);
  const recipientPublic = native.x25519Public(recipientPrivate);
  const info = Buffer.from("M1 HPKE interop context");
  const aad = Buffer.from("M1 HPKE associated data");
  const generated = [];

  try {
    for (const size of [1, 16, 17, 255, 1024]) {
      const plaintext = Buffer.alloc(size);
      for (let index = 0; index < plaintext.length; index++) plaintext[index] = (index * 31 + 7) & 0xff;
      generated.push(plaintext);

      const nativeSealed = native.hpkeSeal(ephemeralPrivate, recipientPublic, info, aad, plaintext);
      generated.push(nativeSealed.enc, nativeSealed.ciphertext);
      const wasmOpened = wasm.hpkeOpen(nativeSealed.enc, recipientPrivate, info, aad, nativeSealed.ciphertext);
      generated.push(wasmOpened);
      assert.deepEqual(wasmOpened, plaintext, "WASM opens native HPKE payload of " + size + " bytes");
      assertWasmStackClean(wasm, "native-to-WASM HPKE open (" + size + " bytes)");

      const wasmSealed = wasm.hpkeSeal(ephemeralPrivate, recipientPublic, info, aad, plaintext);
      generated.push(wasmSealed.enc, wasmSealed.ciphertext);
      const nativeOpened = native.hpkeOpen(wasmSealed.enc, recipientPrivate, info, aad, wasmSealed.ciphertext);
      generated.push(nativeOpened);
      assert.deepEqual(nativeOpened, plaintext, "native opens WASM HPKE payload of " + size + " bytes");
      assertWasmStackClean(wasm, "WASM-to-native HPKE seal (" + size + " bytes)");

      const corrupted = Buffer.from(nativeSealed.ciphertext);
      generated.push(corrupted);
      corrupted[corrupted.length - 1] ^= 1;
      assert.throws(() => wasm.hpkeOpen(nativeSealed.enc, recipientPrivate, info, aad, corrupted),
        /Authentication failed/);
      assertWasmStackClean(wasm, "HPKE authentication failure (" + size + " bytes)");
    }
  } finally {
    for (const value of generated) value.fill(0);
    recipientPrivate.fill(0);
    ephemeralPrivate.fill(0);
    recipientPublic.fill(0);
    info.fill(0);
    aad.fill(0);
  }
});
