"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { createWasmProvider } = require("../../src/crypto/wasm_provider");
const { parseEnvelope } = require("../../src/crypto/envelope");
const { buildCryptoWasmProvider, OUTPUT: WASM_PROVIDER_PATH } = require("../../scripts/build-crypto-wasm-provider");

const ROOT = path.resolve(__dirname, "../..");
const wasmBytes = (buildCryptoWasmProvider(), fs.readFileSync(WASM_PROVIDER_PATH));
const wasmModule = new WebAssembly.Module(wasmBytes);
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
    env: { ...process.env, JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1", ...env },
  });
}

function portableOptions(key, overrides = {}) {
  return { profile: "portable", lockedMode: "key", recoveryKey: key, quiet: true, ...overrides };
}

class SpoofedByteLengthView extends Uint8Array {
  get byteLength() { return 1024; }
}

test("[PHASE-7.2 H1] spoofed typed-array dimensions cannot enlarge WASM crypto operations or envelope reads", () => {
  const key = Buffer.alloc(32, 0x31);
  const nonce = Buffer.alloc(12, 0x42);
  const aad = Buffer.from("h1-aad");
  const plaintext = new SpoofedByteLengthView(4);
  plaintext.set([1, 2, 3, 4]);

  const ciphertext = wasmProvider.aeadEncrypt(key, nonce, aad, plaintext);
  assert.equal(ciphertext.length, 20,
    "four plaintext bytes must allocate/write exactly 4 + 16 ciphertext bytes, not 1024 + 16");
  assert.deepEqual(wasmProvider.aeadDecrypt(key, nonce, aad, ciphertext), Buffer.from([1, 2, 3, 4]));

  const malformedEnvelopeView = new SpoofedByteLengthView(4);
  malformedEnvelopeView.set([0x4a, 0x53, 0x43, 0x4c]);
  assert.throws(() => parseEnvelope(malformedEnvelopeView), /Envelope is truncated/,
    "parseEnvelope must enforce the actual four-byte view length despite a spoofed byteLength");

  const instance = new WebAssembly.Instance(wasmModule, {});
  assert.equal(instance.exports.w_aead_encrypt(1, 2, 3, 1, 4, 1, 5), -1,
    "C entrypoints must reject pointers that do not identify active arena allocations, without trapping");
  const alloc = instance.exports.w_alloc;
  const wasmKey = alloc(32);
  const wasmNonce = alloc(12);
  const wasmAad = alloc(1);
  const wasmPlain = alloc(4);
  const wasmOutput = alloc(21);
  assert.ok(wasmKey && wasmNonce && wasmAad && wasmPlain && wasmOutput);
  assert.equal(instance.exports.w_aead_encrypt(wasmKey, wasmNonce, wasmAad, 0, wasmPlain, 5, wasmOutput), -1,
    "C entrypoints must reject a length that extends beyond the specific active allocation, even when it remains inside the arena");
  key.fill(0);
  nonce.fill(0);
  ciphertext.fill(0);
});

test("[PHASE-7.2 H2] secure-zero platform selection compiles and wipes under Apple and old-glibc feature sets", () => {
  const dir = tempDir("jscloak_phase72_secure_zero_");
  try {
    const source = path.join(dir, "wipe.c");
    const oldGlibcPrelude = path.join(dir, "old_glibc.h");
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
    fs.writeFileSync(oldGlibcPrelude, [
      "#include <features.h>",
      "#undef __GLIBC__",
      "#define __GLIBC__ 2",
      "#undef __GLIBC_MINOR__",
      "#define __GLIBC_MINOR__ 24",
      "",
    ].join("\n"));

    const compiler = process.env.CC || (process.platform === "win32" ? "gcc" : process.platform === "darwin" ? "clang" : "cc");
    const compileAndRun = (name, platformArgs) => {
      const output = path.join(dir, name + (process.platform === "win32" ? ".exe" : ""));
      execFileSync(compiler, [
        "-O3", "-DNDEBUG", "-Werror=implicit-function-declaration",
        ...platformArgs,
        "-I", path.join(ROOT, "src", "crypto"),
        source, "-o", output,
      ], { stdio: "pipe" });
      const result = spawnSync(output, [], { encoding: "utf8", timeout: 10000 });
      assert.equal(result.status, 0, name + " secure-zero executable must return 0: " + (result.stderr || ""));
    };

    const header = fs.readFileSync(path.join(ROOT, "src", "crypto", "secure_zero.h"), "utf8");
    assert.ok(header.indexOf("#define __STDC_WANT_LIB_EXT1__ 1") < header.indexOf("#include <string.h>"),
      "Annex K feature request must precede string.h");
    assert.match(header, /^#elif !defined\(__wasm__\) && !defined\(__APPLE__\)/m,
      "Apple SDKs must select the portable volatile fallback, not explicit_bzero");
    assert.match(header, /__GLIBC_MINOR__ >= 25/,
      "explicit_bzero on glibc must be gated to glibc 2.25 or newer");

    compileAndRun("apple-fallback", ["-D__APPLE__"]);
    // features.h is a glibc header and is not present in the macOS or MinGW
    // toolchains. Windows exercises its SecureZeroMemory branch; the Linux
    // runner performs the old-glibc feature-path simulation.
    if (process.platform === "linux") {
      compileAndRun("old-glibc-fallback", ["-include", oldGlibcPrelude]);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-7.2 H3] native and WASM VM allocator templates guard growth, OOM, and argument counts", () => {
  // Git may check out CRLF on Windows; normalize before extracting C snippets.
  const native = fs.readFileSync(path.join(ROOT, "src", "runtime", "vm_core_tpl.js"), "utf8").replace(/\r\n/g, "\n");
  const wasm = fs.readFileSync(path.join(ROOT, "src", "runtime", "vm_wasm_tpl.js"), "utf8").replace(/\r\n/g, "\n");

  assert.match(native, /jsc_next_capacity\(uint32_t current, uint32_t used, uint32_t need/);
  assert.match(native, /need > UINT32_MAX - used/);
  assert.match(native, /if \(!replacement\) return -1;/,
    "native realloc must retain its old allocation when growth fails");
  assert.match(native, /argc > 65536u \|\| argc > SIZE_MAX \/ sizeof\(napi_value\)/);
  assert.match(native, /length_number <= 65536\.0/,
    "vm_entry_call must cap array-like argument counts before allocation");
  assert.match(native, /if \(!vm\) \{/,
    "NAPI module initialization must check calloc before dereferencing VMState");
  assert.match(native, /#define ENSURE_STK\(need\).*napi_throw_error\(env, NULL, "E0"\)/,
    "native baseline stack-growth OOM must propagate a pending error");
  assert.match(native, /if \(!stk \|\| !try_stk\) \{[\s\S]*?napi_throw_error\(env, NULL, "E0"\)/,
    "initial native VM stack allocation OOM must not silently return NULL");

  assert.match(wasm, /sz > UINT32_MAX - 7u/,
    "WASM allocation alignment must not wrap");
  assert.match(wasm, /end64 > \(uint64_t\)UINTPTR_MAX/,
    "WASM heap pointer addition must be bounded before narrowing");
  assert.match(wasm, /previous_pages == \(size_t\)-1/,
    "WASM memory.grow failure must be checked using its unsigned failure sentinel");
  assert.match(wasm, /if \(!nb\) return -1;/,
    "WASM stack and try-stack allocation failures must leave old pointers intact");
  assert.match(wasm, /ncap > UINT32_MAX \/ \(uint32_t\)sizeof\(WTry\)/,
    "WASM try-stack multiplication must be overflow-checked");

  // Compile the exact generated capacity helpers in a tiny C harness and
  // force realloc failure. The old allocation and capacity must survive.
  const helperStart = native.indexOf("static int jsc_next_capacity(");
  const helperEnd = native.indexOf("\nstatic int jsc_ensure_stk(", helperStart);
  assert.ok(helperStart >= 0 && helperEnd > helperStart, "native checked allocation helpers must be extractable");
  const nativeHarness = [
    "#include <stdint.h>",
    "#include <stddef.h>",
    "#include <stdlib.h>",
    "typedef void *napi_value;",
    "typedef struct { uint32_t catch_ip; uint32_t saved_sp; } TryEntry;",
    "static int force_realloc_failure = 0;",
    "static void *test_realloc(void *ptr, size_t size);",
    "#define realloc test_realloc",
    native.slice(helperStart, helperEnd),
    "#undef realloc",
    "static void *test_realloc(void *ptr, size_t size) {",
    "  if (force_realloc_failure) return NULL;",
    "  return realloc(ptr, size);",
    "}",
    "int main(void) {",
    "  uint32_t next = 0;",
    "  if (jsc_next_capacity(UINT32_MAX - 1u, UINT32_MAX - 1u, 2u, sizeof(void *), &next) == 0) return 1;",
    "  napi_value *values = (napi_value *)malloc(2u * sizeof(napi_value));",
    "  TryEntry *tries = (TryEntry *)malloc(2u * sizeof(TryEntry));",
    "  if (!values || !tries) return 2;",
    "  values[0] = (void *)(uintptr_t)0x1234u;",
    "  tries[0].saved_sp = 0x5678u;",
    "  napi_value *old_values = values;",
    "  TryEntry *old_tries = tries;",
    "  uint32_t values_cap = 2u, tries_cap = 2u;",
    "  force_realloc_failure = 1;",
    "  if (jsc_reserve_napi_stack(&values, &values_cap, 2u, 1u) == 0) return 3;",
    "  if (values != old_values || values_cap != 2u || values[0] != (void *)(uintptr_t)0x1234u) return 4;",
    "  if (jsc_reserve_try_stack(&tries, &tries_cap, 2u, 1u) == 0) return 5;",
    "  if (tries != old_tries || tries_cap != 2u || tries[0].saved_sp != 0x5678u) return 6;",
    "  force_realloc_failure = 0;",
    "  free(values); free(tries);",
    "  return 0;",
    "}",
    "",
  ].join("\n");
  const nativeDir = tempDir("jscloak_phase72_vm_alloc_");
  try {
    const source = path.join(nativeDir, "native_alloc.c");
    const output = path.join(nativeDir, "native_alloc");
    fs.writeFileSync(source, nativeHarness);
    const compiler = process.env.CC || "cc";
    execFileSync(compiler, ["-O2", "-Wall", "-Wextra", "-Werror", source, "-o", output], { stdio: "pipe" });
    const run = spawnSync(output, [], { encoding: "utf8", timeout: 10000 });
    assert.equal(run.status, 0, run.stderr || "native allocation failure harness failed");
  } finally {
    fs.rmSync(nativeDir, { recursive: true, force: true });
  }

  // Exercise the actual WASM allocator and ensure_stk implementations with a
  // fixed one-page memory. Oversized requests must return failure, not trap.
  const wasmAllocStart = wasm.indexOf("static void *w_alloc(uint32_t sz) {");
  const wasmAllocEnd = wasm.indexOf("\n}\n\nstatic void w_memcpy", wasmAllocStart);
  const wasmStackStart = wasm.indexOf("static int ensure_stk(uint32_t need) {");
  const wasmStackEnd = wasm.indexOf("\nstatic int ensure_trys(", wasmStackStart);
  assert.ok(wasmAllocStart >= 0 && wasmAllocEnd > wasmAllocStart && wasmStackEnd > wasmStackStart,
    "WASM allocator implementations must be extractable for bounded-memory validation");
  const wasmHarness = [
    "#include <stdint.h>",
    "#include <stddef.h>",
    "extern unsigned char __heap_base;",
    "static uintptr_t heap_ptr = 0;",
    wasm.slice(wasmAllocStart, wasmAllocEnd + 2),
    "static void w_memcpy(void *dst, const void *src, uint32_t n) {",
    "  uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;",
    "  for (uint32_t i = 0; i < n; i++) d[i] = s[i];",
    "}",
    "static int32_t *g_stk = 0;",
    "static uint32_t g_stk_cap = 0;",
    "static uint32_t g_sp = 0;",
    wasm.slice(wasmStackStart, wasmStackEnd),
    "__attribute__((export_name(\"test_wasm_failures\")))",
    "int test_wasm_failures(void) {",
    "  if (w_alloc(UINT32_MAX) != 0) return 1;",
    "  if (ensure_stk(UINT32_MAX) == 0 || g_stk != 0 || g_stk_cap != 0) return 2;",
    "  if (ensure_stk(50000u) == 0 || g_stk != 0 || g_stk_cap != 0) return 3;",
    "  return 0;",
    "}",
    "",
  ].join("\n");
  const wasmDir = tempDir("jscloak_phase72_wasm_alloc_");
  try {
    const source = path.join(wasmDir, "wasm_alloc.c");
    const output = path.join(wasmDir, "wasm_alloc.wasm");
    fs.writeFileSync(source, wasmHarness);
    const compiler = process.env.WASM_CC || "clang";
    execFileSync(compiler, [
      "--target=wasm32", "-O2", "-nostdlib", "-Werror",
      "-Wl,--no-entry", "-Wl,--export-memory", "-Wl,--initial-memory=65536",
      "-Wl,--max-memory=65536", "-Wl,-z,stack-size=16384",
      "-Wl,--export=test_wasm_failures", source, "-o", output,
    ], { stdio: "pipe" });
    const module = new WebAssembly.Module(fs.readFileSync(output));
    const instance = new WebAssembly.Instance(module, {});
    assert.equal(instance.exports.test_wasm_failures(), 0,
      "WASM overflow and memory-growth failures must return errors without trapping or corrupting stack state");
  } finally {
    fs.rmSync(wasmDir, { recursive: true, force: true });
  }

  const baselineDir = tempDir("jscloak_phase72_vm_baseline_");
  const key = Buffer.alloc(32, 0x62);
  try {
    const entry = path.join(baselineDir, "entry.js");
    const output = path.join(baselineDir, "portable-baseline.js");
    fs.writeFileSync(entry, 'console.log("PHASE72_H3_BASELINE_OK");\n');
    protectProject(entry, output, portableOptions(key, { vmHardening: "off" }));

    const nativeRun = runArtifact(output, { JSCLOAK_KEY: key.toString("base64url") });
    assert.equal(nativeRun.status, 0, nativeRun.stderr);
    assert.equal(nativeRun.stdout.trim(), "PHASE72_H3_BASELINE_OK");

    const wasmRun = runArtifact(output, {
      JSCLOAK_KEY: key.toString("base64url"),
      JSCLOAK_FORCE_WASM: "1",
    });
    assert.equal(wasmRun.status, 0, wasmRun.stderr);
    assert.equal(wasmRun.stdout.trim(), "PHASE72_H3_BASELINE_OK");
  } finally {
    key.fill(0);
    fs.rmSync(baselineDir, { recursive: true, force: true });
  }
});
