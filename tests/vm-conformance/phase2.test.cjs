"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const phase1Fixtures = require("./phase1-fixtures.cjs");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");

function runNode(args, opts = {}) {
  const isCliBuild = args[0] === CLI && args.length > 1 && !args.includes("--help") && !args.includes("--version");
  const commandArgs = isCliBuild && !args.includes("--profile")
    ? [args[0], "--profile", "portable", ...args.slice(1)]
    : args;
  const { env: extraEnv, ...spawnOptions } = opts;
  return spawnSync(process.execPath, commandArgs, {
    cwd: opts.cwd || ROOT,
    encoding: "utf8",
    timeout: opts.timeout || 30000,
    ...spawnOptions,
    env: {
      ...process.env,
      JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
      ...(extraEnv || {}),
    },
  });
}

function instrumentBackendProbe(source) {
  return `
function __jsc_backend_probe_factory() {
  return function __jsc_backend_probe() { return 7; };
}
const __jsc_backend_probe = __jsc_backend_probe_factory();
const __jsc_original_console_log = console.log;
console.log = function(value) {
  const probeSource = __jsc_backend_probe.toString();
  const backend = probeSource.indexOf("[native code]") >= 0
    ? "native"
    : probeSource.indexOf("_jsc_fn") >= 0
      ? "fallback"
      : "wasm";
  __jsc_original_console_log(JSON.stringify({
    __jsc_backend: backend,
    payload: JSON.parse(value)
  }));
};
${source}
`;
}

function replacePayload(bundleText, name) {
  const pattern = new RegExp(String.raw`\bvar\s+${name}\s*=\s*[\s\S]*?;`);
  const matches = bundleText.match(pattern);
  assert.equal(matches && matches.length, 1, "expected one payload declaration for " + name);
  return bundleText.replace(pattern, "var " + name + " = \"\";");
}

function decodeJsonOutput(result, label) {
  assert.equal(
    result.status,
    0,
    label + " exited with " + result.status + "\\nstderr:\\n" + result.stderr + "\\nstdout:\\n" + result.stdout
  );
  try {
    return JSON.parse(result.stdout.trim());
  } catch (error) {
    assert.fail(label + " did not emit one JSON value: " + error.message + "\\n" + result.stdout);
  }
}

function buildHybrid(dir, name, source) {
  const input = path.join(dir, name + ".js");
  const output = path.join(dir, name + "_hybrid.js");
  fs.writeFileSync(input, source, "utf8");
  const build = runNode([CLI, input, "-o", output], { cwd: dir, timeout: 60000 });
  assert.equal(build.status, 0, "[" + name + "] hybrid build failed:\\n" + build.stderr + "\\n" + build.stdout);
  assert.match(
    build.stdout,
    /\(\d+\/1 full module\(s\) virtualized\)/,
    "[" + name + "] fixture must be fully VM-virtualized before backend identity can be inferred:\\n" + build.stdout
  );
  return { input, output, build };
}

function runAndDecode(output, env, expectedBackend, expectedPayload, label) {
  const result = runNode([output], { env: { ...process.env, ...env } });
  const actual = decodeJsonOutput(result, label);
  assert.equal(result.stderr, "", label + " emitted unexpected stderr");
  assert.equal(actual.__jsc_backend, expectedBackend, label + " executed a different backend");
  assert.deepStrictEqual(actual.payload, expectedPayload, label + " semantic result differs from Node");
  return result;
}

function assertUnavailable(output, env, label) {
  const result = runNode([output], { env: { ...process.env, ...env } });
  assert.notEqual(
    result.status,
    0,
    label + " unexpectedly completed without its requested backend. stdout=" + result.stdout
  );
}

test("[PHASE-2][IDENTITY] prove each backend with exclusive payloads and fail-closed negative controls", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase2_identity_"));
  try {
    const fixture = phase1Fixtures.find((item) => item.name === "closures");
    const source = instrumentBackendProbe(fixture.source);
    const { output } = buildHybrid(dir, "identity", source);
    const original = decodeJsonOutput(runNode([path.join(dir, "identity.js")], { cwd: dir }), "original Node fixture");
    const expected = original.payload;
    const bundleText = fs.readFileSync(output, "utf8");

    // Each positive case retains exactly one VM payload, so success cannot be a silent fallback.
    const nativeOnly = path.join(dir, "identity_native_only.js");
    fs.writeFileSync(nativeOnly, replacePayload(replacePayload(bundleText, "_D_W"), "_D_F"), "utf8");
    runAndDecode(nativeOnly, {}, "native", expected, "native-only payload control");

    const wasmOnly = path.join(dir, "identity_wasm_only.js");
    fs.writeFileSync(wasmOnly, replacePayload(replacePayload(bundleText, "_D_N"), "_D_F"), "utf8");
    runAndDecode(wasmOnly, { JSCLOAK_FORCE_WASM: "1" }, "wasm", expected, "WASM-only payload control");

    const fallbackOnly = path.join(dir, "identity_fallback_only.js");
    fs.writeFileSync(fallbackOnly, replacePayload(replacePayload(bundleText, "_D_N"), "_D_W"), "utf8");
    runAndDecode(fallbackOnly, { JSCLOAK_FALLBACK: "1" }, "fallback", expected, "fallback-only payload control");

    // Mixed controls prove that a failed higher-priority backend is identified as a fallback,
    // rather than misreported as the backend the test attempted to select.
    const nativeUnavailable = path.join(dir, "identity_native_unavailable.js");
    fs.writeFileSync(nativeUnavailable, replacePayload(replacePayload(bundleText, "_D_N"), "_D_F"), "utf8");
    runAndDecode(nativeUnavailable, {}, "wasm", expected, "native unavailable; WASM selected");

    const wasmUnavailable = path.join(dir, "identity_wasm_unavailable.js");
    fs.writeFileSync(wasmUnavailable, replacePayload(replacePayload(bundleText, "_D_N"), "_D_W"), "utf8");
    runAndDecode(
      wasmUnavailable,
      { JSCLOAK_FORCE_WASM: "1" },
      "fallback",
      expected,
      "WASM unavailable; fallback selected"
    );

    const fallbackUnavailable = path.join(dir, "identity_fallback_unavailable.js");
    fs.writeFileSync(fallbackUnavailable, replacePayload(bundleText, "_D_F"), "utf8");
    assertUnavailable(
      fallbackUnavailable,
      { JSCLOAK_FALLBACK: "1" },
      "forced fallback with fallback payload absent despite other payloads"
    );

    // Negative controls: all three payloads are absent. None of the forced selections may pass.
    const allMissing = path.join(dir, "identity_all_missing.js");
    const allMissingText = replacePayload(
      replacePayload(replacePayload(bundleText, "_D_N"), "_D_W"),
      "_D_F"
    );
    fs.writeFileSync(allMissing, allMissingText, "utf8");
    assertUnavailable(allMissing, {}, "native selection with no native/WASM/fallback payload");
    assertUnavailable(
      allMissing,
      { JSCLOAK_FORCE_WASM: "1" },
      "forced WASM with no native/WASM/fallback payload"
    );
    assertUnavailable(
      allMissing,
      { JSCLOAK_FALLBACK: "1" },
      "forced fallback with no native/WASM/fallback payload"
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-2][PARITY] compare every Phase 1 fixture against native, WASM, and fallback", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase2_parity_"));
  try {
    for (const fixture of phase1Fixtures) {
      const originalFile = path.join(dir, fixture.name + "_original.js");
      fs.writeFileSync(originalFile, fixture.source, "utf8");
      const originalRun = runNode([originalFile], { cwd: dir });
      assert.equal(
        originalRun.status,
        0,
        "[" + fixture.name + "] original Node execution failed:\\n" + originalRun.stderr + "\\n" + originalRun.stdout
      );
      assert.equal(originalRun.stderr, "", "[" + fixture.name + "] unexpected original stderr");
      let expected;
      try {
        expected = JSON.parse(originalRun.stdout.trim());
      } catch (error) {
        assert.fail("[" + fixture.name + "] original did not emit JSON: " + error.message);
      }

      const instrumented = instrumentBackendProbe(fixture.source);
      const { output } = buildHybrid(dir, fixture.name, instrumented);

      runAndDecode(output, {}, "native", expected, "[" + fixture.name + "] native");
      runAndDecode(
        output,
        { JSCLOAK_FORCE_WASM: "1" },
        "wasm",
        expected,
        "[" + fixture.name + "] forced WASM"
      );
      runAndDecode(
        output,
        { JSCLOAK_FALLBACK: "1" },
        "fallback",
        expected,
        "[" + fixture.name + "] forced fallback"
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-2][ERROR] compare thrown values and host-callback exceptions across all backends", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase2_errors_"));
  try {
    const source = `
function capture(thunk) {
  try {
    return { caught: false, value: thunk() };
  } catch (error) {
    return {
      caught: true,
      type: typeof error,
      name: error && error.name !== undefined ? error.name : null,
      message: error && error.message !== undefined ? error.message : null,
      value: typeof error === "string" ? error : null
    };
  }
}
function throwPrimitive() { throw "primitive-marker"; }
function throwError() { throw new TypeError("vm-error-marker"); }
function throwFromHost() { return JSON.parse("{"); }
const result = {
  primitive: capture(throwPrimitive),
  error: capture(throwError),
  hostCallback: capture(throwFromHost)
};
console.log(JSON.stringify(result));
`;
    const originalFile = path.join(dir, "errors_original.js");
    fs.writeFileSync(originalFile, source, "utf8");
    const originalRun = runNode([originalFile], { cwd: dir });
    assert.equal(originalRun.status, 0, "original error fixture failed: " + originalRun.stderr);
    const expected = JSON.parse(originalRun.stdout.trim());

    const { output } = buildHybrid(dir, "errors", instrumentBackendProbe(source));
    runAndDecode(output, {}, "native", expected, "native thrown-value fixture");
    runAndDecode(output, { JSCLOAK_FORCE_WASM: "1" }, "wasm", expected, "WASM thrown-value fixture");
    runAndDecode(output, { JSCLOAK_FALLBACK: "1" }, "fallback", expected, "fallback thrown-value fixture");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
