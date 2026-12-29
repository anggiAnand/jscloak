"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const {
  normalizeAntiDebugPolicy,
  classifyAntiDebugObservation,
  evaluateAntiDebugPolicy,
  emitAntiDebugC,
} = require("../../src/runtime/vm_hardening");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");
const SOURCE = [
  "function phase8Answer() { return 42; }",
  "console.log(phase8Answer());",
  "",
].join("\n");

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
  });
  assert.equal(result.status, 0, name + " build failed:\n" + result.stderr + "\n" + result.stdout);
  assert.ok(fs.existsSync(output), name + " output was not created");
  return { input, output, build: result };
}

function runBundle(output, env = {}) {
  return runNode([output], {
    cwd: path.dirname(output),
    env: { ...process.env, ...env },
    timeout: 30000,
  });
}

function assertAnswer(result, label) {
  assert.equal(result.status, 0, label + " failed:\n" + result.stderr + "\n" + result.stdout);
  assert.equal(result.stdout.trim(), "42", label + " returned the wrong answer");
}

test("[PHASE-8] anti-debug observations, policy decisions, KDF independence, and profile semantics", async (t) => {
  await t.test("[AD-01][AD-02] detector classifications and policy decisions are independent and exhaustive", () => {
    assert.equal(normalizeAntiDebugPolicy(), "off");
    assert.equal(normalizeAntiDebugPolicy(" OBSERVE "), "observe");
    assert.equal(normalizeAntiDebugPolicy("enforce"), "enforce");
    assert.equal(normalizeAntiDebugPolicy(null, true), "enforce");
    assert.throws(() => normalizeAntiDebugPolicy("block"), /Expected: off, observe, or enforce/);

    assert.equal(classifyAntiDebugObservation({ signals: 0, unavailable: 0 }), "clear");
    assert.equal(classifyAntiDebugObservation({ signals: 1, unavailable: 0 }), "signal");
    assert.equal(classifyAntiDebugObservation({ signals: 0, unavailable: 1 }), "unavailable");
    assert.equal(classifyAntiDebugObservation({ signals: 2, unavailable: 1 }), "signal");

    const observations = [
      { name: "clear", value: { signals: 0, unavailable: 0 }, status: "clear" },
      { name: "tracer", value: { signals: 1, unavailable: 0 }, status: "signal" },
      { name: "instrumentation", value: { signals: 2, unavailable: 0 }, status: "signal" },
      { name: "unavailable", value: { signals: 0, unavailable: 1 }, status: "unavailable" },
      { name: "partial", value: { signals: 2, unavailable: 1 }, status: "signal" },
    ];
    for (const observation of observations) {
      for (const policy of ["off", "observe", "enforce"]) {
        const decision = evaluateAntiDebugPolicy(policy, observation.value);
        assert.equal(decision.status, observation.status, policy + "/" + observation.name + " status");
        const shouldReject = policy === "enforce" && observation.status !== "clear";
        assert.equal(decision.decision, shouldReject ? "reject" : "continue",
          policy + "/" + observation.name + " decision");
        assert.equal(decision.signals, observation.value.signals);
        assert.equal(decision.unavailable, observation.value.unavailable);
      }
    }

    const emitted = emitAntiDebugC("observe", false);
    assert.match(emitted, /typedef struct \{ uint32_t signals; uint32_t unavailable; \} JSCEnvObservation/);
    assert.match(emitted, /JSC_AD_SIGNAL_TRACER/);
    assert.match(emitted, /JSC_AD_SIGNAL_INSTRUMENTATION/);
    assert.match(emitted, /JSC_AD_UNAVAILABLE_TRACE/);
    assert.match(emitted, /JSC_AD_POLICY_MODE 1u/);
    assert.ok(!emitted.includes("TracerPid:"));
    assert.ok(!emitted.includes("LD_PRELOAD"));
    assert.ok(!emitted.includes("/proc/self/status"));
    assert.match(emitAntiDebugC("off", false), /JSC_AD_POLICY_MODE 0u/);
  });

  await t.test("[AD-06] CLI validates policy values, legacy alias, and profile restrictions", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_cli_"));
    try {
      const input = path.join(dir, "input.js");
      fs.writeFileSync(input, SOURCE, "utf8");

      const invalid = runNode([CLI, input, "-o", path.join(dir, "invalid.js"), "--anti-debug-policy", "block"]);
      assert.equal(invalid.status, 1);
      assert.match(invalid.stderr, /Expected: off, observe, or enforce/);

      const conflict = runNode([
        CLI, input, "-o", path.join(dir, "conflict.js"),
        "--anti-debug", "--anti-debug-policy", "observe",
      ]);
      assert.equal(conflict.status, 1);
      assert.match(conflict.stderr, /Use either --anti-debug or --anti-debug-policy/);

      const portableEnforce = runNode([
        CLI, input, "-o", path.join(dir, "portable_enforce.js"),
        "--profile", "portable", "--anti-debug-policy", "enforce",
      ]);
      assert.equal(portableEnforce.status, 1);
      assert.match(portableEnforce.stderr, /requires the native profile/);

      const portableNoNativeObserve = runNode([
        CLI, input, "-o", path.join(dir, "portable_no_native.js"),
        "--profile", "portable", "--no-compile", "--anti-debug-policy", "observe",
      ]);
      assert.equal(portableNoNativeObserve.status, 1);
      assert.match(portableNoNativeObserve.stderr, /requires a native tier/);

      const help = runNode([CLI, "--help"]);
      assert.equal(help.status, 0);
      assert.match(help.stdout, /--anti-debug-policy <mode>.*off.*observe.*enforce/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("[AD-03][AD-04][AD-07] observe mode tolerates a benign instrumentation signal and keeps VM key derivation stable", () => {
    if (process.platform !== "linux") {
      t.skip("LD_PRELOAD integration is Linux-specific; policy matrix is tested above.");
      return;
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_observe_"));
    try {
      const noop = path.join(dir, "noop.c");
      const shared = path.join(dir, "noop.so");
      fs.writeFileSync(noop, "void jsc_phase8_noop(void) {}\n", "utf8");
      const compiler = spawnSync("gcc", ["-shared", "-fPIC", noop, "-o", shared], {
        encoding: "utf8",
        timeout: 30000,
      });
      if (compiler.status !== 0) {
        t.skip("gcc is required for the benign LD_PRELOAD test");
        return;
      }

      const bundle = buildBundle(dir, "observe", [
        "--profile", "native", "--anti-debug-policy", "observe",
      ]);
      assertAnswer(runBundle(bundle.output), "clean observe-mode execution");

      const observed = runBundle(bundle.output, {
        LD_PRELOAD: shared,
        JSCLOAK_AD_DIAGNOSTICS: "1",
      });
      assertAnswer(observed, "observe-mode execution with a benign preload signal");
      assert.match(observed.stderr, /\[jscloak:anti-debug\] signals=0x00000002 unavailable=0x00000000/);
      assert.doesNotMatch(observed.stderr, /E0|TypeError/);
      assert.doesNotMatch(observed.stderr, /\\n\[jscloak:anti-debug\]/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("[AD-04][AD-05] enforce mode rejects a positive signal through E0 without dispatcher poisoning", () => {
    if (process.platform !== "linux") {
      t.skip("LD_PRELOAD integration is Linux-specific; policy matrix is tested above.");
      return;
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_enforce_"));
    try {
      const noop = path.join(dir, "noop.c");
      const shared = path.join(dir, "noop.so");
      fs.writeFileSync(noop, "void jsc_phase8_noop(void) {}\n", "utf8");
      const compiler = spawnSync("gcc", ["-shared", "-fPIC", noop, "-o", shared], {
        encoding: "utf8",
        timeout: 30000,
      });
      if (compiler.status !== 0) {
        t.skip("gcc is required for the benign LD_PRELOAD test");
        return;
      }

      const bundle = buildBundle(dir, "enforce", [
        "--profile", "native", "--anti-debug-policy", "enforce",
      ]);
      assertAnswer(runBundle(bundle.output), "clean enforce-mode execution");

      const rejected = runBundle(bundle.output, { LD_PRELOAD: shared });
      assert.notEqual(rejected.status, 0);
      assert.match(rejected.stderr, /TypeError: E0/);
      assert.doesNotMatch(rejected.stderr, /anti-debug.*signals=/);

      const nativeSource = fs.readFileSync(path.join(ROOT, "src/runtime/vm_core_tpl.js"), "utf8");
      assert.doesNotMatch(nativeSource, /vm->disp_xor\\s*\\^=/);
      assert.doesNotMatch(nativeSource, /vm->run_salt\\s*\\^=/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  await t.test("[AD-06][AD-07] portable observe mode labels unobserved WASM and JavaScript fallback execution", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase8_portable_"));
    try {
      const bundle = buildBundle(dir, "portable_observe", [
        "--profile", "portable", "--anti-debug-policy", "observe",
      ]);
      assert.match(bundle.build.stderr, /anti-debug observation applies only while the native VM tier is selected/);
      assertAnswer(runBundle(bundle.output), "portable native-tier observe execution");

      const wasm = runBundle(bundle.output, { JSCLOAK_FORCE_WASM: "1" });
      assertAnswer(wasm, "portable forced-WASM execution");
      assert.match(wasm.stderr, /anti-debug observation is native-tier only/);

      const fallback = runBundle(bundle.output, {
        JSCLOAK_FALLBACK: "1",
        JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
      });
      assertAnswer(fallback, "portable forced-fallback execution");
      assert.match(fallback.stderr, /anti-debug observation is native-tier only/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
