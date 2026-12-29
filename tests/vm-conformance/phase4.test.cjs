"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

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

function buildHybrid(dir, name, source) {
  const input = path.join(dir, name + ".js");
  const output = path.join(dir, name + "_hybrid.js");
  fs.writeFileSync(input, instrumentBackendProbe(source), "utf8");
  const build = runNode([CLI, input, "-o", output, "--vm-hardening", "standard"], {
    cwd: dir,
    timeout: 60000,
  });
  assert.equal(build.status, 0, `[${name}] build failed:\n${build.stderr}\n${build.stdout}`);
  assert.match(build.stdout, /\(\d+\/1 full module\(s\) virtualized\)/,
    `[${name}] fixture was not fully VM-virtualized:\n${build.stdout}`);
  return { input, output };
}

function runOracle(input, scriptBody, dir, label) {
  const script = `
${scriptBody.setup || ""}
const mod = require(${JSON.stringify(input)});
const payload = (${scriptBody.expression});
process.stdout.write(JSON.stringify(payload));
`;
  const result = runNode(["-e", script], { cwd: dir, timeout: scriptBody.timeout || 15000 });
  assert.equal(result.status, 0, `${label} Node oracle failed:\n${result.stderr}\n${result.stdout}`);
  try {
    return JSON.parse(result.stdout.trim());
  } catch (error) {
    assert.fail(`${label} oracle did not emit JSON: ${error.message}\n${result.stdout}`);
  }
}

function runBackend(output, env, scriptBody, dir, expectedBackend, label) {
  const script = `
${scriptBody.setup || ""}
const mod = require(${JSON.stringify(output)});
const payload = (${scriptBody.expression});
console.log(JSON.stringify(payload));
`;
  const result = runNode([...(scriptBody.exposeGc ? ["--expose-gc"] : []), "-e", script], {
    cwd: dir,
    env: { ...process.env, ...env },
    timeout: scriptBody.timeout || 20000,
  });
  assert.equal(result.status, 0, `${label} failed (exit ${result.status}):\n${result.stderr}\n${result.stdout}`);
  assert.equal(result.stderr, "", `${label} emitted unexpected stderr`);
  let actual;
  try {
    actual = JSON.parse(result.stdout.trim());
  } catch (error) {
    assert.fail(`${label} did not emit JSON: ${error.message}\n${result.stdout}`);
  }
  assert.equal(actual.__jsc_backend, expectedBackend, `${label} selected a different backend`);
  return actual.payload;
}

const BACKENDS = [
  ["native", {}],
  ["wasm", { JSCLOAK_FORCE_WASM: "1" }],
  ["fallback", { JSCLOAK_FALLBACK: "1" }],
];

test("[PHASE-4][LIFE-01] nested VM entry from a host callback preserves return and throw state", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase4_reentry_"));
  try {
    const source = `
exports.nested = function(base) {
  const inner = function(delta) { return base + delta; };
  return __phase4Reenter(inner, 4);
};
exports.nestedThrow = function(base) {
  const inner = function(delta) { return base + delta; };
  try {
    return __phase4ReenterThrow(inner, 2);
  } catch (error) {
    return [error.marker, inner(3)];
  }
};
`;
    const { input, output } = buildHybrid(dir, "reentry", source);
    const setup = `
      globalThis.__phase4Reenter = (fn, value) => fn(value) * 2;
      globalThis.__phase4ReenterThrow = (fn, value) => {
        const marker = fn(value);
        throw { marker };
      };
    `;
    const expression = `({ nested: mod.nested(6), nestedThrow: mod.nestedThrow(7) })`;
    const expected = runOracle(input, { setup, expression }, dir, "nested-entry");
    assert.deepEqual(expected, { nested: 20, nestedThrow: [9, 10] });

    for (const [backend, env] of BACKENDS) {
      const actual = runBackend(output, env, { setup, expression }, dir, backend, `LIFE-01 ${backend}`);
      assert.deepEqual(actual, expected, `LIFE-01 ${backend} differs from Node`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-4][LIFE-02] recursion is bounded consistently and later calls remain valid", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase4_recursion_"));
  try {
    const source = `
function descend(n) {
  if (n <= 0) return 0;
  return descend(n - 1) + 1;
}
exports.depth = function(n) { return descend(n); };
`;
    const { input, output } = buildHybrid(dir, "recursion", source);
    const setup = "";
    const oracleExpression = `({ safe: mod.depth(254), recovered: mod.depth(8) })`;
    const oracle = runOracle(input, { setup, expression: oracleExpression }, dir, "recursion");
    assert.deepEqual(oracle, { safe: 254, recovered: 8 });
    const expression = `(() => {
      const safe = mod.depth(254);
      let failure;
      try { mod.depth(255); }
      catch (error) { failure = { name: error && error.name, message: error && error.message }; }
      const recovered = mod.depth(8);
      return { safe, failure, recovered };
    })()`;

    for (const [backend, env] of BACKENDS) {
      const actual = runBackend(output, env, { setup, expression, timeout: 15000 }, dir, backend, `LIFE-02 ${backend}`);
      assert.equal(actual.safe, oracle.safe, `LIFE-02 ${backend} safe-depth result differs from Node`);
      assert.equal(actual.recovered, oracle.recovered, `LIFE-02 ${backend} state did not recover`);
      assert.deepEqual(actual.failure, {
        name: "RangeError",
        message: "Maximum call stack size exceeded",
      }, `LIFE-02 ${backend} must reject depth 255 at the documented execution-depth boundary`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-4][LIFE-03] nested exception unwinding keeps a captured closure alive", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase4_unwind_"));
  try {
    const source = `
function makeCounter(start) {
  let value = start;
  return function(step) { value += step; return value; };
}
function throwDeep() {
  function deepest() { throw { marker: "nested-failure" }; }
  function middle() { return deepest(); }
  return middle();
}
exports.exercise = function(rounds) {
  const retained = makeCounter(3);
  let caught = 0;
  for (let i = 0; i < rounds; i++) {
    try { throwDeep(); }
    catch (error) { if (error.marker === "nested-failure") caught++; }
  }
  return { caught, first: retained(2), second: retained(4) };
};
`;
    const { input, output } = buildHybrid(dir, "unwind", source);
    const setup = "";
    const expression = `mod.exercise(120)`;
    const expected = runOracle(input, { setup, expression }, dir, "exception-unwind");
    assert.deepEqual(expected, { caught: 120, first: 5, second: 9 });

    for (const [backend, env] of BACKENDS) {
      const actual = runBackend(output, env, { setup, expression }, dir, backend, `LIFE-03 ${backend}`);
      assert.deepEqual(actual, expected, `LIFE-03 ${backend} differs from Node`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-4][LIFE-04] repeated closure churn preserves results and a retained control closure", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase4_churn_"));
  try {
    const source = `
function makeCounter(start) {
  let value = start;
  return function(step) { value += step; return value; };
}
exports.runBatch = function(count) {
  let total = 0;
  for (let i = 0; i < count; i++) {
    const transient = makeCounter(i);
    total += transient(1);
  }
  return total;
};
exports.makeControl = function() { return makeCounter(10); };
`;
    const { input, output } = buildHybrid(dir, "churn", source);
    const expression = `(() => {
      const control = mod.makeControl();
      const batches = [];
      const controlValues = [];
      for (let round = 0; round < 8; round++) {
        batches.push(mod.runBatch(1500));
        controlValues.push(control(1));
        if (global.gc) global.gc();
      }
      return { batches, controlValues };
    })()`;
    const expected = runOracle(input, { expression }, dir, "closure-churn");
    assert.deepEqual(expected, {
      batches: Array(8).fill(1500 * 1501 / 2),
      controlValues: [11, 12, 13, 14, 15, 16, 17, 18],
    });

    for (const [backend, env] of BACKENDS) {
      const actual = runBackend(output, env, { expression, exposeGc: true, timeout: 20000 }, dir, backend, `LIFE-04 ${backend}`);
      assert.deepEqual(actual, expected, `LIFE-04 ${backend} differs from Node`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
