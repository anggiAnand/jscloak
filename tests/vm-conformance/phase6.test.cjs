"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");
const SOURCE = [
  "function phase6Answer() { return 6 * 7; }",
  "console.log(phase6Answer());",
  "",
].join("\n");
const KEY = "PHASE6_KEY_REQUIRED_FOR_NATIVE_INITIALIZATION";
const KEY_ENV = "JSCLOAK_PHASE6_KEY";

function runNode(args, options = {}) {
  return spawnSync(process.execPath, args, {
    cwd: options.cwd || ROOT,
    encoding: "utf8",
    timeout: options.timeout || 45000,
    ...options,
  });
}

function buildBundle(dir, name, extraArgs = []) {
  const input = path.join(dir, name + ".js");
  const output = path.join(dir, name + "_protected.js");
  fs.writeFileSync(input, SOURCE, "utf8");
  const result = runNode([CLI, input, "-o", output, "-q", ...extraArgs], {
    cwd: dir,
    timeout: 120000,
    env: { ...process.env, JSCLOAK_BUILD_LEGACY_KEY: KEY },
  });
  assert.equal(result.status, 0, name + " build failed:\n" + result.stderr + "\n" + result.stdout);
  assert.ok(fs.existsSync(output), name + " output was not created");
  return { input, output, build: result, source: fs.readFileSync(output, "utf8") };
}

function runBundle(output, env = {}, bootstrap = null) {
  const script = bootstrap
    ? bootstrap(output)
    : "require(" + JSON.stringify(output) + ");";
  return runNode(["-e", script], {
    cwd: path.dirname(output),
    env: { ...process.env, ...env },
    timeout: 30000,
  });
}

function assertAnswer(result, label) {
  assert.equal(result.status, 0, label + " failed:\n" + result.stderr + "\n" + result.stdout);
  assert.equal(result.stdout.trim(), "42", label + " returned the wrong result");
}

function runtimeErrorText(result) {
  const marker = result.stderr.lastIndexOf("\nError:");
  return marker >= 0 ? result.stderr.slice(marker) : result.stderr;
}

function corruptPayload(bundle, name) {
  const declaration = new RegExp("\\bvar\\s+" + name + "\\s*=\\s*[\\s\\S]*?;");
  assert.match(bundle, declaration, "missing payload declaration " + name);
  return bundle.replace(declaration, "var " + name + " = \"corrupted-payload\";" + "\n");
}

test("[PHASE-6] native-first profiles, explicit portable fallback, and fail-closed tier selection", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase6_"));
  try {
    const help = runNode([CLI, "--help"]);
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /--profile <name>\s+Standard runtime profile: native \(default\) or portable/);
    assert.doesNotMatch(help.stdout, /--native-only/);

    await t.test("native is the default and omits every fallback representation", () => {
      const native = buildBundle(dir, "phase6_default_native");
      assert.doesNotMatch(native.source, /\b_D_W\b|\b_D_F\b/);
      assert.doesNotMatch(native.source, /new Function\s*\(/);
      assert.match(native.source, /\bvar\s+_D_N\s*=/);
      assert.doesNotMatch(native.build.stderr, /portable profile embeds/);
      assertAnswer(runBundle(native.output), "default native profile");

      for (const forcedTier of ["JSCLOAK_FALLBACK", "JSCLOAK_FORCE_WASM"]) {
        const rejected = runBundle(native.output, { [forcedTier]: "1" });
        assert.notEqual(rejected.status, 0, forcedTier + " must not activate an omitted tier");
        assert.match(rejected.stderr, /E0/);
        assert.doesNotMatch(rejected.stderr, /JavaScript fallback tier/);
      }

      const legacyFlag = runNode([CLI, native.input, "-o", path.join(dir, "legacy.js"), "--native-only"]);
      assert.equal(legacyFlag.status, 1);
      assert.match(legacyFlag.stderr, /native is now the default/);
    });

    await t.test("portable is an explicit opt-in and warns at build and runtime when JS fallback executes", () => {
      const portable = buildBundle(dir, "phase6_portable", ["--profile", "portable"]);
      assert.match(portable.build.stderr, /portable profile embeds a JavaScript fallback/);
      assert.match(portable.source, /\b_D_W\b/);
      assert.match(portable.source, /\b_D_F\b/);
      assertAnswer(runBundle(portable.output), "portable default native tier");

      const wasm = runBundle(portable.output, { JSCLOAK_FORCE_WASM: "1" });
      assertAnswer(wasm, "portable forced-WASM tier");
      assert.doesNotMatch(wasm.stderr, /JavaScript fallback tier/);

      const fallback = runBundle(portable.output, { JSCLOAK_FALLBACK: "1" });
      assertAnswer(fallback, "portable forced-JavaScript tier");
      assert.match(fallback.stderr, /Warning: executing the JavaScript fallback tier/);
    });

    await t.test("fallback is permitted when higher tiers are unavailable, with an explicit runtime notice", () => {
      const portable = path.join(dir, "phase6_portable_protected.js");
      const script = [
        "const os = require('node:os');",
        "os.tmpdir = function() { return '/path/that/does/not/exist/jscloak-stage6'; };",
        "Object.defineProperty(globalThis, 'WebAssembly', { value: undefined, configurable: true });",
        "require(" + JSON.stringify(portable) + ");",
      ].join("\n");
      const result = runNode(["-e", script], { cwd: dir, timeout: 30000 });
      assertAnswer(result, "portable after native loader and WebAssembly become unavailable");
      assert.match(result.stderr, /Warning: executing the JavaScript fallback tier/);
    });

    await t.test("payload decoding failures and proof rejection never silently downgrade", () => {
      const portable = path.join(dir, "phase6_portable_protected.js");
      const original = fs.readFileSync(portable, "utf8");

      const badNative = path.join(dir, "phase6_bad_native.js");
      fs.writeFileSync(badNative, corruptPayload(original, "_D_N"), "utf8");
      const nativeDecodeFailure = runBundle(badNative);
      assert.notEqual(nativeDecodeFailure.status, 0);
      assert.match(runtimeErrorText(nativeDecodeFailure), /E0/);
      assert.equal(nativeDecodeFailure.stdout.trim(), "", "rejected native payload must not execute the JS fallback");

      const keyed = buildBundle(dir, "phase6_keyed_portable", [
        "--profile", "portable", "--legacy-key-proof", "--legacy-key-env", KEY_ENV,
      ]);
      const missingKeyNative = runBundle(keyed.output);
      assert.notEqual(missingKeyNative.status, 0, "missing runtime key must reject native initialization");
      assert.match(runtimeErrorText(missingKeyNative), /E0/);
      assert.equal(missingKeyNative.stdout.trim(), "", "missing native credential must not execute the JS fallback");

      const missingKeyWasm = runBundle(keyed.output, { JSCLOAK_FORCE_WASM: "1" });
      assert.notEqual(missingKeyWasm.status, 0, "missing runtime key must reject WASM initialization");
      assert.match(runtimeErrorText(missingKeyWasm), /E0/);
      assert.equal(missingKeyWasm.stdout.trim(), "", "missing WASM credential must not execute the JS fallback");
    });

    await t.test("native profile cannot be weakened through --no-compile", () => {
      const input = path.join(dir, "phase6_no_compile.js");
      fs.writeFileSync(input, SOURCE, "utf8");
      const rejected = runNode([CLI, input, "-o", path.join(dir, "no_compile.js"), "--no-compile"]);
      assert.equal(rejected.status, 1);
      assert.match(rejected.stderr, /native profile requires native compilation/);

      const portableNoNative = buildBundle(dir, "phase6_portable_no_native", [
        "--profile", "portable", "--no-compile",
      ]);
      assert.match(portableNoNative.build.stderr, /portable profile embeds a JavaScript fallback/);
      assertAnswer(runBundle(portableNoNative.output, { JSCLOAK_FALLBACK: "1" }), "portable profile without native compilation");
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
