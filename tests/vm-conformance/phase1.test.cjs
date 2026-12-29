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
  return spawnSync(process.execPath, args, {
    cwd: opts.cwd || ROOT,
    encoding: "utf8",
    timeout: opts.timeout || 30000,
    ...opts,
  });
}

function runNativeFixture(name, source) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase1_"));
  try {
    const input = path.join(dir, name + ".js");
    const output = path.join(dir, name + "_native.js");
    fs.writeFileSync(input, source, "utf8");

    const original = runNode([input], { cwd: dir });
    assert.equal(
      original.status,
      0,
      "[" + name + "] original Node execution failed:\n" + original.stderr + "\n" + original.stdout
    );

    const build = runNode(
      [CLI, input, "-o", output, "--profile", "native", "-q"],
      { cwd: dir, timeout: 45000 }
    );
    assert.equal(
      build.status,
      0,
      "[" + name + "] native-only build failed:\n" + build.stderr + "\n" + build.stdout
    );

    const protectedRun = runNode([output], { cwd: dir });
    assert.equal(
      protectedRun.status,
      original.status,
      "[" + name + "] exit status differs:\noriginal=" + original.status +
        "\nprotected=" + protectedRun.status + "\n" + protectedRun.stderr
    );
    assert.equal(
      protectedRun.stderr,
      original.stderr,
      "[" + name + "] stderr differs:\noriginal:\n" + original.stderr +
        "\nprotected:\n" + protectedRun.stderr
    );

    let expected;
    let actual;
    try {
      expected = JSON.parse(original.stdout.trim());
      actual = JSON.parse(protectedRun.stdout.trim());
    } catch (error) {
      assert.fail(
        "[" + name + "] expected both executions to emit one JSON value; " +
        "parse error: " + error.message + "\noriginal:\n" + original.stdout +
        "\nprotected:\n" + protectedRun.stdout
      );
    }
    assert.deepStrictEqual(
      actual,
      expected,
      "[" + name + "] protected native VM result differs from original Node result"
    );
    return { expected, actual };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const fixtures = require("./phase1-fixtures.cjs");

for (const fixture of fixtures) {
  test(fixture.title, () => runNativeFixture(fixture.name, fixture.source));
}
