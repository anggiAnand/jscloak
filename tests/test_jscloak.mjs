import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import "./vm-conformance/todo.test.cjs";
import "./vm-conformance/phase1.test.cjs";
import "./vm-conformance/phase2.test.cjs";
import "./vm-conformance/phase3.test.cjs";
import "./vm-conformance/vm-diversification.test.cjs";
import "./vm-conformance/phase4.test.cjs";
import "./vm-conformance/phase5.test.cjs";
import "./vm-conformance/phase5-presets.test.cjs";
import "./vm-conformance/phase6.test.cjs";
import "./vm-conformance/phase7.test.cjs";
import "./vm-conformance/phase8.test.cjs";
import "./crypto/phase3-4.test.cjs";
import "./crypto/phase5-loader.test.cjs";
import "./crypto/phase6-eligibility.test.cjs";
import "./crypto/phase7-runtime-integration.test.cjs";
import "./crypto/phase7-hardening.test.cjs";
import "./crypto/phase8-intermediate.test.cjs";
import "./crypto/phase8-credential-ux.test.cjs";
import "./crypto/phase9-security.test.cjs";
import "./crypto/phase10-signature.test.cjs";
import "./crypto/m1-zeroization.test.cjs";
import "./loader-obfuscator.test.cjs";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "jscloak.js");
const importFile = (modulePath) => import(pathToFileURL(modulePath).href);
const clangTargetArgs = process.platform === "win32" ? ["--target=x86_64-w64-windows-gnu"] : [];

function runNode(args, opts = {}) {
  const isCliBuild = args[0] === CLI && args.length > 1 && !args.includes("--help") && !args.includes("--version");
  const commandArgs = isCliBuild && !args.includes("--profile")
    ? [args[0], "--profile", "portable", ...args.slice(1)]
    : args;
  const { env: extraEnv, ...spawnOptions } = opts;
  return spawnSync(process.execPath, commandArgs, {
    encoding: "utf8",
    ...spawnOptions,
    env: {
      ...process.env,
      JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
      ...(extraEnv || {}),
    },
  });
}

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_test_"));
}

function parsePeExportNames(output) {
  const marker = "[Ordinal/Name Pointer] Table";
  const table = output.split(marker)[1];
  if (!table) throw new Error("PE addon has no export-name table");
  const names = [];
  for (const line of table.split(String.fromCharCode(10))) {
    const match = line.trim().match(
      /^\[\s*\d+\]\s+(?:\+base\[\s*\d+\]\s+)?(?:[0-9a-fA-F]{4}\s+)?([^\s]+)/
    );
    if (match) names.push(match[1].replace(/^_/, ""));
  }
  return names;
}

test("PE export parser handles GNU objdump name-pointer table variants", () => {
  const output = [
    "The Export Tables (interpreted .edata section contents)",
    "[Ordinal/Name Pointer] Table -- Ordinal Base 1",
    "    Ordinal Hint Name",
    "    [   0] +base[   1] 0000 napi_register_module_v1",
    "    [   1] +base[   2] 0001 node_api_get_version",
    "",
  ].join(String.fromCharCode(10));
  assert.deepEqual(parsePeExportNames(output), [
    "napi_register_module_v1",
    "node_api_get_version",
  ]);
});

function readNativeSymbols(nodeFile) {
  if (process.platform === "win32") {
    const output = execFileSync("objdump", ["-p", nodeFile], { encoding: "utf8" });
    const names = parsePeExportNames(output);
    if (names.length === 0) {
      throw new Error("No PE export names parsed; objdump output:\\n" + output.slice(0, 2400));
    }
    return names;
  }

  const args = process.platform === "darwin"
    ? ["-gU", nodeFile]
    : ["-D", "--defined-only", nodeFile];
  const output = execFileSync("nm", args, { encoding: "utf8" });
  return output.split(String.fromCharCode(10)).map((line) => line.trim()).filter(Boolean)
    .map((line) => line.replaceAll(String.fromCharCode(9), " ").split(" ").filter(Boolean).pop().replace(/^_/, ""));
}

test("complex ES2023 + TypeScript single-file across .node, .wasm, JS fallback, and Bun", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "app.ts");
    const out = path.join(dir, "app_protected.js");
    fs.writeFileSync(
      src,
      `
const SECRET_API_KEY = "SUPER_JS_SECRET_999";
const MAGIC_NUM = 54321;

interface Config { host?: string; port?: number }

class BaseWorker {
  tag: string;
  constructor(tag: string) { this.tag = tag; }
  work(n: number): number { return n * 2; }
}

class SmartWorker extends BaseWorker {
  bonus = 3;
  override work(n: number): number { return super.work(n) + this.bonus; }
}

function makeCounter(start: number) {
  let count = start;
  return (step: number) => {
    count += step;
    return count;
  };
}

function* genSeq(limit: number) {
  for (let i = 0; i < limit; i++) {
    if (i === 1) continue;
    yield i * 10;
  }
}

async function asyncCompute(cfg: Config): Promise<string> {
  const host = cfg?.host ?? "localhost";
  const val = await Promise.resolve(MAGIC_NUM + 1);
  return \`\${host}:\${val}\`;
}

function tryAndSwitch(x: number): string {
  let acc = "";
  switch (x) {
    case 1:
      acc += "A";
    case 2:
      acc += "B";
      break;
    default:
      acc = "Z";
  }
  try {
    JSON.parse("{bad");
  } catch (e: any) {
    acc += ":" + (e instanceof SyntaxError);
  } finally {
    acc += ":F";
  }
  return acc;
}

function secretFn(x: number) {
  const rx = /^js_[0-9]+$/;
  return rx.test("js_" + x) ? SECRET_API_KEY.slice(-3) : "no";
}

async function main() {
  const w = new SmartWorker("w1");
  const c = makeCounter(10);
  const g = [];
  for (const v of genSeq(4)) g.push(v);
  const obj: Record<string, number> = { a: 1, b: 2 };
  const keys = [];
  for (const k in obj) keys.push(k);
  const res = {
    isMain: require.main === module,
    argv: process.argv.slice(2),
    worker: w.work(10),
    counter: [c(2), c(5)],
    gen: g,
    asyncRes: await asyncCompute({}),
    sw: tryAndSwitch(1),
    rx: secretFn(42),
    keys,
    fnStr: Function.prototype.toString.call(secretFn),
  };
  console.log(JSON.stringify(res));
}

if (require.main === module) {
  main();
}
`,
      "utf8"
    );

    const build = runNode([CLI, src, "-o", out, "-q"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const bundleText = fs.readFileSync(out, "utf8");
    assert.ok(!bundleText.includes("SUPER_JS_SECRET_999"));
    assert.ok(!bundleText.includes("secretFn"));
    assert.ok(!bundleText.includes("54321"));

    // 1. Native .node tier
    const rNode = runNode([out, "--arg1", "7"]);
    assert.equal(rNode.status, 0, rNode.stderr);
    const dNode = JSON.parse(rNode.stdout);
    assert.equal(dNode.isMain, true);
    assert.deepEqual(dNode.argv, ["--arg1", "7"]);
    assert.equal(dNode.worker, 23);
    assert.deepEqual(dNode.counter, [12, 17]);
    assert.deepEqual(dNode.gen, [0, 20, 30]);
    assert.equal(dNode.asyncRes, "localhost:54322");
    assert.equal(dNode.sw, "AB:true:F");
    assert.equal(dNode.rx, "999");
    assert.deepEqual(dNode.keys.sort(), ["a", "b"]);
    assert.ok(dNode.fnStr.includes("[native code]"), `Expected native code, got: ${dNode.fnStr}`);

    // 2. Portable .wasm middle tier
    const rWasm = runNode([out, "--arg1", "7"], {
      env: { ...process.env, JSCLOAK_FORCE_WASM: "1" },
    });
    assert.equal(rWasm.status, 0, rWasm.stderr);
    const dWasm = JSON.parse(rWasm.stdout);
    assert.deepEqual({ ...dWasm, fnStr: "" }, { ...dNode, fnStr: "" });
    assert.ok(!dWasm.fnStr.includes("[native code]"));

    // 3. Pure-JS VM fallback tier
    const rFb = runNode([out, "--arg1", "7"], {
      env: { ...process.env, JSCLOAK_FALLBACK: "1" },
    });
    assert.equal(rFb.status, 0, rFb.stderr);
    const dFb = JSON.parse(rFb.stdout);
    assert.deepEqual({ ...dFb, fnStr: "" }, { ...dNode, fnStr: "" });

    // 4. Bun native .node execution (if bun is installed)
    const bunCheck = spawnSync("bun", ["--version"], { encoding: "utf8" });
    if (bunCheck.status === 0) {
      const rBun = spawnSync("bun", ["run", out, "--arg1", "7"], { encoding: "utf8" });
      assert.equal(rBun.status, 0, rBun.stderr + rBun.stdout);
      const dBun = JSON.parse(rBun.stdout);
      assert.deepEqual({ ...dBun, fnStr: "" }, { ...dNode, fnStr: "" });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("multi-file TS + ESM + CJS + JSON + circular imports across all 3 tiers", () => {
  const dir = makeTempDir();
  try {
    fs.mkdirSync(path.join(dir, "lib"));
    fs.writeFileSync(path.join(dir, "lib", "cfg.json"), '{"tag":"JSCLOAK_PKG_OK"}', "utf8");
    fs.writeFileSync(
      path.join(dir, "lib", "math.ts"),
      `export function mulAdd(a: number, b: number): number { return a * b + 9; }\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "lib", "a.js"),
      `const b = require("./b"); exports.fa = (n) => (n <= 0 ? 0 : n + b.fb(n - 1));\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "lib", "b.js"),
      `const a = require("./a"); exports.fb = (n) => (n <= 0 ? 0 : n + a.fa(n - 1));\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "app.ts"),
      `
import { mulAdd } from "./lib/math.js";
import cfg from "./lib/cfg.json";
const a = require("./lib/a");
console.log(JSON.stringify({ tag: cfg.tag, calc: mulAdd(4, 5), circ: a.fa(4) }));
`,
      "utf8"
    );

    const out = path.join(dir, "bundle.js");
    const build = runNode([CLI, path.join(dir, "app.ts"), "-r", dir, "-o", out, "-q"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);
    assert.ok(!fs.readFileSync(out, "utf8").includes("JSCLOAK_PKG_OK"));

    for (const envExtra of [{}, { JSCLOAK_FORCE_WASM: "1" }, { JSCLOAK_FALLBACK: "1" }]) {
      const r = runNode([out], { env: { ...process.env, ...envExtra } });
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(JSON.parse(r.stdout), { tag: "JSCLOAK_PKG_OK", calc: 29, circ: 10 });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("native profile strict mode, no fallback/eval, mismatch rejection, and dlopen cleanup", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "strict.ts");
    const out = path.join(dir, "strict_native.js");
    fs.writeFileSync(
      src,
      `
async function runCheck(k: string) {
  const v = await Promise.resolve(k + "_VERIFIED");
  return v;
}
runCheck("NAT").then((r) => console.log(r));
`,
      "utf8"
    );

    const build = runNode([CLI, src, "-o", out, "--profile", "native", "-q"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const stub = fs.readFileSync(out, "utf8");
    assert.ok(!stub.includes("_D_F"));
    assert.ok(!stub.includes("_D_W"));
    assert.ok(!stub.includes("new Function"));
    assert.ok(!stub.includes("eval("));

    const okRun = runNode([out]);
    assert.equal(okRun.status, 0, okRun.stderr);
    assert.equal(okRun.stdout.trim(), "NAT_VERIFIED");

    // JSCLOAK_FALLBACK=1 must fail without exposing the internal build mode.
    const fbRun = runNode([out], { env: { ...process.env, JSCLOAK_FALLBACK: "1" } });
    assert.notEqual(fbRun.status, 0);
    assert.ok(fbRun.stderr.includes("E0"));
    assert.ok(!fbRun.stderr.includes("native-only"));

    // Platform mismatch must fail with the same opaque infrastructure error.
    const mmCode = `
      Object.defineProperty(process, "platform", { value: "android" });
      Object.defineProperty(process, "arch", { value: "arm64" });
      require(${JSON.stringify(out)});
    `;
    const mmRun = runNode(["-e", mmCode]);
    assert.notEqual(mmRun.status, 0);
    assert.ok(mmRun.stderr.includes("E0"));
    assert.ok(!mmRun.stderr.includes("android/arm64"));

    // dlopen failure must clean up temp .node immediately
    const tdir = makeTempDir();
    try {
      const dlCode = `
        const os = require("node:os");
        os.tmpdir = () => ${JSON.stringify(tdir)};
        process.dlopen = () => { throw new Error("mock_dlopen_err"); };
        try {
          require(${JSON.stringify(out)});
        } catch (e) {
          console.log("CAUGHT:" + e.message);
        }
        console.log("LEFT:" + require("node:fs").readdirSync(${JSON.stringify(tdir)}).length);
      `;
      const dlRun = runNode(["-e", dlCode]);
      assert.equal(dlRun.status, 0, dlRun.stderr);
      assert.ok(dlRun.stdout.includes("CAUGHT:E0"));
      assert.ok(dlRun.stdout.includes("LEFT:0"));
    } finally {
      fs.rmSync(tdir, { recursive: true, force: true });
    }

    // Unsupported async generators are rejected by every VM profile. The
    // explicit AST-only mode remains the compatibility path for this syntax.
    const agSrc = path.join(dir, "agen.js");
    fs.writeFileSync(
      agSrc,
      `async function* agen() { yield 11; yield 22; }
(async () => { let s = 0; for await (const x of agen()) s += x; console.log(s); })();
`,
      "utf8"
    );
    for (const [label, profileArgs] of [
      ["native", ["--profile", "native"]],
      ["portable", ["--profile", "portable", "--no-compile", "--no-wasm"]],
    ]) {
      const agOut = path.join(dir, "ag_" + label + ".js");
      const build = runNode([CLI, agSrc, "-o", agOut, ...profileArgs, "-q"]);
      assert.notEqual(build.status, 0, label + " VM build must reject async generators");
      assert.ok(build.stderr.includes("async generator"), build.stderr);
      assert.equal(fs.existsSync(agOut), false);
    }

    const agAstOut = path.join(dir, "ag_ast.js");
    const agAst = runNode([CLI, agSrc, "-o", agAstOut, "--no-vm", "--no-compile", "--no-wasm", "-q"]);
    assert.equal(agAst.status, 0, agAst.stderr);
    const agAstRun = runNode([agAstOut]);
    assert.equal(agAstRun.status, 0, agAstRun.stderr);
    assert.equal(agAstRun.stdout.trim(), "33");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("VM builds enforce whole-module virtualization and --no-vm remains AST-only", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "sel.js");
    fs.writeFileSync(
      src,
      `
/* @cloak-vm */
function secretAlgo(x) {
  return x * 7 + 3;
}
function ioGlue(x) {
  return secretAlgo(x);
}
console.log(ioGlue(5));
`,
      "utf8"
    );

    const outVm = path.join(dir, "vm_out.js");
    const bVm = runNode([CLI, src, "-o", outVm, "-q"]);
    assert.equal(bVm.status, 0, bVm.stderr);
    const vmArtifact = fs.readFileSync(outVm, "utf8");
    assert.doesNotMatch(vmArtifact, /astSources|new Function\s*\(/);
    const rVm = runNode([outVm]);
    assert.equal(rVm.status, 0, rVm.stderr);
    assert.equal(rVm.stdout.trim(), "38");

    for (const selection of [
      ["--selective"],
      ["--vm-only", "secretAlgo"],
      ["--skip-vm", "secretAlgo"],
    ]) {
      const rejectedOut = path.join(dir, "rejected_" + selection[0].slice(2) + ".js");
      const rejected = runNode([CLI, src, "-o", rejectedOut, ...selection, "-q"]);
      assert.equal(rejected.status, 1);
      assert.match(rejected.stderr, /VM builds always require complete whole-module VM compilation/);
      assert.equal(fs.existsSync(rejectedOut), false);
    }

    // --no-vm remains the separate AST-obfuscation mode.
    const outAst = path.join(dir, "ast_only.js");
    const bAst = runNode([CLI, src, "-o", outAst, "--no-vm", "--no-compile", "--no-wasm", "-q"]);
    assert.equal(bAst.status, 0, bAst.stderr);
    const rAst = runNode([outAst]);
    assert.equal(rAst.status, 0, rAst.stderr);
    assert.equal(rAst.stdout.trim(), "38");

    const proofWithNoVm = runNode([CLI, src, "-o", path.join(dir, "bad_proof_ast.js"), "--no-vm", "--legacy-key-proof", "-q"]);
    assert.equal(proofWithNoVm.status, 1);
    assert.match(proofWithNoVm.stderr, /--legacy-key-proof and prechecks require VM mode/);
    const precheckPath = path.join(dir, "precheck.js");
    fs.writeFileSync(precheckPath, "module.exports = true;\n", "utf8");
    const precheckWithNoVm = runNode([CLI, src, "-o", path.join(dir, "bad_precheck_ast.js"), "--no-vm", "--precheck", precheckPath, "-q"]);
    assert.equal(precheckWithNoVm.status, 1);
    assert.match(precheckWithNoVm.stderr, /--legacy-key-proof and prechecks require VM mode/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("missing toolchain warnings, --help without deps, and recursive-cloak guard", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "hi.js");
    const out = path.join(dir, "hi_out.js");
    fs.writeFileSync(src, `console.log("HI_TERMUX_JS");\n`, "utf8");

    // --help works with empty PATH and TERMUX_VERSION
    const h = runNode([CLI, "--help"], { env: { ...process.env, PATH: "" } });
    assert.equal(h.status, 0, h.stderr);
    assert.ok(h.stdout.includes("JSCloak"));

    // Empty PATH (no gcc/clang/wasm-ld) in Hybrid mode warns & falls back to JS VM
    const hyb = runNode([CLI, src, "-o", out], {
      env: { ...process.env, PATH: "", TERMUX_VERSION: "0.118" },
    });
    assert.equal(hyb.status, 0, hyb.stderr + hyb.stdout);
    assert.ok(hyb.stderr.includes("Warning: Native .node compilation unavailable"));
    assert.ok(hyb.stderr.includes("pkg install clang nodejs"));
    const runOut = runNode([out]);
    assert.equal(runOut.status, 0, runOut.stderr);
    assert.equal(runOut.stdout.trim(), "HI_TERMUX_JS");

    // Empty PATH with the native profile fails cleanly without traceback
    const strict = runNode([CLI, src, "-o", path.join(dir, "s.js"), "--profile", "native"], {
      env: { ...process.env, PATH: "", TERMUX_VERSION: "0.118" },
    });
    assert.equal(strict.status, 1);
    assert.ok(strict.stderr.includes("[!] Error: No C compiler"));
    assert.ok(!strict.stderr.includes("at "));

    // Recursive obfuscation guard blocks unless --force-recloak
    const recBlocked = runNode([CLI, out, "-o", path.join(dir, "r2.js")]);
    assert.equal(recBlocked.status, 1);
    assert.ok(recBlocked.stderr.includes("already protected by JSCloak"));

    const recForced = runNode([
      CLI,
      out,
      "-o",
      path.join(dir, "r2.js"),
      "--force-recloak",
      "--no-compile",
      "--no-wasm",
      "-q",
    ]);
    assert.equal(recForced.status, 0, recForced.stderr);
    const r2Run = runNode([path.join(dir, "r2.js")]);
    assert.equal(r2Run.stdout.trim(), "HI_TERMUX_JS");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("compiled .node addon exports only Node-API registration/version symbols and hides secrets", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { compileNativeNodeAddon } = await importFile(path.join(ROOT, "src", "native_compiler.js"));

  const dir = makeTempDir();
  try {
    const rng = createRng(12345n);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "s.js"),
          relPath: "s.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `var s = "MY_BINARY_SECRET_TOKEN_XYZ"; exports.val = 99991;`,
        },
      ],
      { rng }
    );
    const nat = compileNativeNodeAddon(vmRes.vmImage, vmRes.opcodes, rng);
    const nodeFile = path.join(dir, "test.node");
    fs.writeFileSync(nodeFile, nat.nodeBytes);

    const syms = readNativeSymbols(nodeFile);
    assert.ok(syms.length > 0, "native add-on must expose at least one module symbol");
    assert.ok(syms.every((symbol) =>
      symbol.startsWith("napi_register_module") || symbol.startsWith("node_api_")
    ), "unexpected native add-on symbols: " + syms.join(", "));

    const strOut = execFileSync("strings", [nodeFile], { encoding: "utf8" });
    assert.ok(!strOut.includes("MY_BINARY_SECRET_TOKEN_XYZ"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--compiler clang and interactive prompt mode", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "inter.js");
    const out = path.join(dir, "inter_out.js");
    fs.writeFileSync(src, `console.log("CLANG_INTER_OK", 6 * 7);\n`, "utf8");

    // 1. Explicit --compiler clang
    const outClang = path.join(dir, "clang_out.js");
    const bc = runNode([CLI, src, "-o", outClang, "--compiler", "clang", "--profile", "native", "-q"]);
    assert.equal(bc.status, 0, bc.stderr + bc.stdout);
    const rc = runNode([outClang]);
    assert.equal(rc.status, 0, rc.stderr);
    assert.equal(rc.stdout.trim(), "CLANG_INTER_OK 42");

    // 2. Interactive mode (no CLI args)
    const stdinData = `${src}\n${out}\n\n\n\n`;
    const bi = runNode([CLI], { input: stdinData });
    assert.equal(bi.status, 0, bi.stderr + bi.stdout);
    assert.ok(!fs.readFileSync(out, "utf8").includes("_D_F"));
    const ri = runNode([out]);
    assert.equal(ri.status, 0, ri.stderr);
    assert.equal(ri.stdout.trim(), "CLANG_INTER_OK 42");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("regression tests for bugs 1-14 across .node, .wasm, JS fallback, and --no-vm", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "reg.js");
    const outVm = path.join(dir, "reg_vm.js");
    const outNoVm = path.join(dir, "reg_novm.js");
    const outNoRename = path.join(dir, "reg_no_rename.js");

    const bigArr = Array.from({ length: 300 }, (_, i) => i).join(",");
    const deepTry =
      Array.from({ length: 40 }, () => "try { ").join("") +
      `(() => { throw new Error("DEEP_40"); })()` +
      Array.from({ length: 40 }, (_, i) => ` } catch (e${i}) { if (${i} === 39) caughtDeep = e${i}.message; else throw e${i}; }`).join("");

    fs.writeFileSync(
      src,
      `
"use strict";
function testBug1() {
  var out = [];
  try { var nf = 123; nf(); out.push("miss1"); } catch (e) { out.push(e instanceof TypeError); }
  try { var nl = null; void nl.prop; out.push("miss2"); } catch (e) { out.push(e instanceof TypeError); }
  try { var nc = 123; new nc(); out.push("miss3"); } catch (e) { out.push(e instanceof TypeError); }
  try { var b = 1 instanceof 2; out.push(b); } catch (e) { out.push(e instanceof TypeError); }
  return out;
}

function testBug2() {
  function strictCheck(label) { return label + ":" + (this === undefined) + ":" + (this === null) + ":" + typeof this; }
  var obj = { m: strictCheck };
  var roErr = false;
  try { undefined = 1; } catch (e) { roErr = e instanceof TypeError; }
  return [
    strictCheck("plain"),
    strictCheck.call(null, "null"),
    strictCheck.call(42, "num"),
    obj.m("method"),
    roErr,
  ];
}

function testBug3() {
  var a = 12345678901234567890n;
  var b = 10n;
  var posErr = false, ushrErr = false;
  try { void (+b); } catch (e) { posErr = e instanceof TypeError; }
  try { void (b >>> 1n); } catch (e) { ushrErr = e instanceof TypeError; }
  return {
    sum: (a + b).toString(),
    sub: (a - b).toString(),
    mul: (b * 3n).toString(),
    div: (b / 2n).toString(),
    mod: (b % 3n).toString(),
    pow: (b ** 3n).toString(),
    bit: ((b & 6n) | (1n << 4n) ^ 3n).toString(),
    neg: (-b).toString(),
    bnot: (~b).toString(),
    posErr,
    ushrErr,
  };
}

function testBug4() {
  var arr = [${bigArr}];
  var caughtDeep = "";
  ${deepTry}
  return { len: arr.length, last: arr[299], caughtDeep };
}

function testBug5() {
  var rxErr = false, proxyErr = false;
  try { new RegExp("[unclosed"); } catch (e) { rxErr = e instanceof SyntaxError; }
  var px = new Proxy({}, { ownKeys() { throw new RangeError("PROXY_KEYS_ERR"); } });
  try { for (var k in px) { void k; } } catch (e) { proxyErr = e instanceof RangeError; }
  return { rxErr, proxyErr };
}

function testBug6(mode) {
  function finRet() {
    try { return "try_val"; }
    finally { return "fin_override"; }
  }
  function finLoop() {
    var log = [];
    for (var i = 0; i < 4; i++) {
      try {
        if (i === 1) continue;
        if (i === 3) break;
        log.push("t" + i);
      } finally {
        if (i === 1) { log.push("c1"); continue; }
        if (i === 2) { log.push("b2"); break; }
      }
    }
    return log.join(",");
  }
  return mode === 0 ? finRet() : finLoop();
}

function testBug7() {
  var fact = function selfFact(n) {
    return (function inner() {
      return n <= 1 ? 1 : n * selfFact(n - 1);
    })();
  };
  return fact(5);
}

function testBug8(flag) {
  function pick() { return "outer"; }
  var res = pick();
  if (flag) {
    function pick() { return "inner"; }
    res += ":" + pick();
  }
  res += ":" + pick();
  return res;
}

function testBug9(a, b) {
  var fn = () => arguments[0] + arguments[1] + arguments.length;
  return fn();
}

function testBug10() {
  var same = arguments === arguments;
  arguments.expTag = "EXPANDO_OK_" + arguments[0];
  return [same, arguments.expTag];
}

function testBug11() {
  var obj = { a: 1 };
  var removed = delete (((obj.a)));
  return [typeof (((neverDeclaredAuditName))), removed, Object.prototype.hasOwnProperty.call(obj, "a")];
}

function testBug12() {
  var obj = { x: 2n };
  obj.x **= 3n;
  var arr = [3n];
  var index = 0;
  arr[index] **= 2n;
  return [String(obj.x), String(arr[0])];
}

function testBug13() {
  function returnThroughFinally() {
    try { try { return "x"; } finally { throw new Error("INNER_FIN"); } }
    catch (e) { return "CAUGHT:" + e.message; }
  }
  function breakThroughFinally() {
    for (var i = 0; i < 1; i++) {
      try { try { break; } finally { throw new Error("LOOP_FIN2"); } }
      catch (e) { return "CAUGHT:" + e.message; }
    }
    return "MISSED";
  }
  return [returnThroughFinally(), breakThroughFinally()];
}

function testBug14() {
  var o = { x: 2n };
  (o.x) **= 3n;
  var x = 2n;
  (x) **= 3n;
  return [String(o.x), String(x)];
}

console.log(JSON.stringify({
  b1: testBug1(),
  b2: testBug2(),
  b3: testBug3(),
  b4: testBug4(),
  b5: testBug5(),
  b6: [testBug6(0), testBug6(1)],
  b7: testBug7(),
  b8: [testBug8(false), testBug8(true)],
  b9: testBug9(10, 20),
  b10: testBug10(7),
  b11: testBug11(),
  b12: testBug12(),
  b13: testBug13(),
  b14: testBug14(),
}));
`,
      "utf8"
    );

    const bVm = runNode([CLI, src, "-o", outVm, "-q"]);
    assert.equal(bVm.status, 0, bVm.stderr + bVm.stdout);

    const bNoVm = runNode([CLI, src, "-o", outNoVm, "--no-vm", "-q"]);
    assert.equal(bNoVm.status, 0, bNoVm.stderr + bNoVm.stdout);
    const bNoRename = runNode([CLI, src, "-o", outNoRename, "--no-rename", "-q"]);
    assert.equal(bNoRename.status, 0, bNoRename.stderr + bNoRename.stdout);

    const expected = JSON.parse(runNode([src]).stdout);
    assert.deepEqual(expected.b1, [true, true, true, true]);
    assert.deepEqual(expected.b2, [
      "plain:true:false:undefined",
      "null:false:true:object",
      "num:false:false:number",
      "method:false:false:object",
      true,
    ]);
    assert.equal(expected.b3.sum, "12345678901234567900");
    assert.deepEqual(expected.b4, { len: 300, last: 299, caughtDeep: "DEEP_40" });
    assert.deepEqual(expected.b5, { rxErr: true, proxyErr: true });
    assert.deepEqual(expected.b6, ["fin_override", "t0,c1,t2,b2"]);
    assert.equal(expected.b7, 120);
    assert.deepEqual(expected.b8, ["outer:outer", "outer:inner:outer"]);
    assert.equal(expected.b9, 32);
    assert.deepEqual(expected.b10, [true, "EXPANDO_OK_7"]);
    assert.deepEqual(expected.b11, ["undefined", true, false]);
    assert.deepEqual(expected.b12, ["8", "9"]);
    assert.deepEqual(expected.b13, ["CAUGHT:INNER_FIN", "CAUGHT:LOOP_FIN2"]);
    assert.deepEqual(expected.b14, ["8", "8"]);

    for (const [label, args, env] of [
      [".node", [outVm], process.env],
      [".wasm", [outVm], { ...process.env, JSCLOAK_FORCE_WASM: "1" }],
      ["JS fallback", [outVm], { ...process.env, JSCLOAK_FALLBACK: "1" }],
      ["--no-vm", [outNoVm], process.env],
      ["--no-rename", [outNoRename], process.env],
    ]) {
      const r = runNode(args, { env });
      assert.equal(r.status, 0, `${label} failed: ${r.stderr}\n${r.stdout}`);
      assert.deepEqual(JSON.parse(r.stdout), expected, `Parity mismatch in ${label}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("native profile supports .json modules, BigIntLiteral, and object-literal getters/setters", () => {
  const dir = makeTempDir();
  try {
    fs.writeFileSync(path.join(dir, "cfg.json"), '{"key":"NATIVE_JSON_SECRET","n":21}', "utf8");
    const entry = path.join(dir, "app.js");
    const out = path.join(dir, "app_native.js");
    fs.writeFileSync(
      entry,
      `
const cfg = require("./cfg.json");
const obj = {
  _v: 10,
  get val() { return this._v + cfg.n; },
  set val(x) { this._v = x * 2; }
};
obj.val = 5;
const big = 900719925474099312345n + 5n;
console.log(JSON.stringify({ key: cfg.key, v: obj.val, big: big.toString() }));
`,
      "utf8"
    );

    const build = runNode([CLI, entry, "-o", out, "--profile", "native", "--no-wasm", "-q"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);
    const bundleText = fs.readFileSync(out, "utf8");
    assert.ok(!bundleText.includes("_D_F"));
    assert.ok(!bundleText.includes("NATIVE_JSON_SECRET"));

    const runRes = runNode([out]);
    assert.equal(runRes.status, 0, runRes.stderr);
    assert.deepEqual(JSON.parse(runRes.stdout), {
      key: "NATIVE_JSON_SECRET",
      v: 31,
      big: "900719925474099312350",
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("legacy partial-VM CLI options are rejected before compilation", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "sel.js");
    fs.writeFileSync(src, "function selected(x) { return x * 3; } console.log(selected(7));", "utf8");

    for (const selection of [
      ["--selective"],
      ["--vm-only", "selected"],
      ["--skip-vm", "selected"],
    ]) {
      const out = path.join(dir, "sel_" + selection[0].slice(2) + ".js");
      const build = runNode([CLI, src, "-o", out, ...selection, "-q"]);
      assert.equal(build.status, 1);
      assert.match(build.stderr, /VM builds always require complete whole-module VM compilation/);
      assert.equal(fs.existsSync(out), false);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("VM hardening levels (off, standard, intense) parity across .node and .wasm", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "hard.ts");
    fs.writeFileSync(
      src,
      `
"use strict";
function makeAcc(start: number) {
  let acc = start;
  return function step(x: number) {
    acc += x;
    return acc;
  };
}
function stress(n: number) {
  const f = makeAcc(5);
  let sum = 0;
  for (let i = 1; i <= n; i++) {
    try {
      if (i === 3) throw new RangeError("R3");
      sum += f(i);
    } catch (e: any) {
      sum += e.message.length;
    } finally {
      sum += 1;
    }
  }
  const rx = /^[a-z]+_\\d+$/;
  const big = (9007199254740993n + 7n).toString();
  const sameArgs = arguments === arguments;
  return { sum, rx: rx.test("ok_77"), big, sameArgs };
}
console.log(JSON.stringify(stress(5)));
`,
      "utf8"
    );

    const expected = { sum: 50, rx: true, big: "9007199254741000", sameArgs: true };
    for (const lvl of ["off", "standard", "intense"]) {
      const out = path.join(dir, `hard_${lvl}.js`);
      const build = runNode([CLI, src, "-o", out, "--vm-hardening", lvl, "-q"]);
      assert.equal(build.status, 0, `${lvl} build failed: ${build.stderr}`);

      const rNode = runNode([out]);
      assert.equal(rNode.status, 0, `${lvl} .node failed: ${rNode.stderr}`);
      assert.deepEqual(JSON.parse(rNode.stdout), expected);

      const rWasm = runNode([out], { env: { ...process.env, JSCLOAK_FORCE_WASM: "1" } });
      assert.equal(rWasm.status, 0, `${lvl} .wasm failed: ${rWasm.stderr}`);
      assert.deepEqual(JSON.parse(rWasm.stdout), expected);

      // Verify .node and .wasm didn't silently fall back to _D_F by stripping _D_F in memory check:
      const noFb = fs.readFileSync(out, "utf8").replace(/\bvar\s+_D_F\s*=\s*\([\s\S]*?\);/, 'var _D_F="";');
      const noFbFile = path.join(dir, `hard_${lvl}_nofb.js`);
      fs.writeFileSync(noFbFile, noFb, "utf8");
      const rNodeStrict = runNode([noFbFile]);
      assert.equal(rNodeStrict.status, 0, `${lvl} .node actually fell back to JS! ${rNodeStrict.stderr}`);
      assert.deepEqual(JSON.parse(rNodeStrict.stdout), expected);
      const rWasmStrict = runNode([noFbFile], { env: { ...process.env, JSCLOAK_FORCE_WASM: "1" } });
      assert.equal(rWasmStrict.status, 0, `${lvl} .wasm actually fell back to JS! ${rWasmStrict.stderr}`);
      assert.deepEqual(JSON.parse(rWasmStrict.stdout), expected);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("encrypted h_src, stripped diagnostics, and randomized .wasm import names", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { compileNativeNodeAddon, compileWasmModule } = await importFile(
    path.join(ROOT, "src", "native_compiler.js")
  );

  const dir = makeTempDir();
  try {
    const rng = createRng(987654321n);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "x.js"),
          relPath: "x.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `exports.ans = (function(a){ return /^hi/.test(a) ? 777 : 0; })("hi");`,
        },
      ],
      { rng }
    );
    const nat = compileNativeNodeAddon(vmRes.vmImage, vmRes.opcodes, rng, {
      vmHardening: "standard",
    });
    const nodeFile = path.join(dir, "hcheck.node");
    fs.writeFileSync(nodeFile, nat.nodeBytes);
    const strOut = execFileSync("strings", [nodeFile], { encoding: "utf8" });

    assert.ok(!strOut.includes("Reflect.apply"), "h_src leaked into .rodata");
    assert.ok(!strOut.includes("new RegExp"), "h_src regex helper leaked into .rodata");
    assert.ok(!strOut.includes("is not defined"), "h_src ReferenceError string leaked into .rodata");
    assert.ok(!strOut.includes("Corrupted VM instruction"), "VM diagnostic leaked into .rodata");

    const wm = compileWasmModule(vmRes.vmImage, vmRes.opcodes, rng, {
      vmHardening: "standard",
    });
    const mod = new WebAssembly.Module(wm.wasmBytes);
    const impNames = WebAssembly.Module.imports(mod).map((i) => i.name);
    for (const plainName of ["h_c_prim", "h_new_env", "h_call", "h_prop"]) {
      assert.ok(!impNames.includes(plainName), `Plain WASM import '${plainName}' exposed`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("legacy proof-derived decryption (--legacy-key-proof / --precheck) and anti-tamper across all tiers", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "app.js");
    const pcFile = path.join(dir, "precheck.js");
    const outHybrid = path.join(dir, "app_key_hyb.js");
    const outNative = path.join(dir, "app_key_nat.js");

    fs.writeFileSync(
      pcFile,
      `module.exports = function() { return process.env.ALLOW_PC === "1" ? "PC_MATCH_99" : "PC_BAD"; };\n`,
      "utf8"
    );
    fs.writeFileSync(src, `console.log("UNLOCKED_OK");\n`, "utf8");

    const bHyb = runNode([
      CLI,
      src,
      "-o",
      outHybrid,
      "--legacy-key-proof",
      "--legacy-key-env",
      "MY_APP_KEY",
      "--precheck",
      pcFile,
      "--precheck-expected",
      "PC_MATCH_99",
      "-q",
    ], { env: { JSCLOAK_BUILD_LEGACY_KEY: "MY_SECRET_PASS_42" } });
    assert.equal(bHyb.status, 0, bHyb.stderr + bHyb.stdout);

    const bNat = runNode([
      CLI,
      src,
      "-o",
      outNative,
      "--profile", "native",
      "--vm-hardening",
      "intense",
      "--anti-debug",
      "--legacy-key-proof",
      "--legacy-key-env",
      "MY_APP_KEY",
      "--precheck",
      pcFile,
      "--precheck-expected",
      "PC_MATCH_99",
      "-q",
    ], { env: { JSCLOAK_BUILD_LEGACY_KEY: "MY_SECRET_PASS_42" } });
    assert.equal(bNat.status, 0, bNat.stderr + bNat.stdout);

    for (const bundleFile of [outHybrid, outNative]) {
      const txt = fs.readFileSync(bundleFile, "utf8");
      assert.ok(!txt.includes("MY_SECRET_PASS_42"), "Key secret leaked in bundle");
      assert.ok(!txt.includes("PC_MATCH_99"), "Precheck expected value leaked in bundle");
      assert.ok(!txt.includes("UNLOCKED_OK"), "Payload string leaked in bundle");
    }

    // Valid key + valid precheck succeeds on .node, .wasm, fallback, and native profile
    for (const [label, target, extra] of [
      ["hyb .node", outHybrid, {}],
      ["hyb .wasm", outHybrid, { JSCLOAK_FORCE_WASM: "1" }],
      ["hyb fallback", outHybrid, { JSCLOAK_FALLBACK: "1" }],
      ["nat .node + antidebug", outNative, {}],
    ]) {
      const ok = runNode([target], {
        env: { ...process.env, MY_APP_KEY: "MY_SECRET_PASS_42", ALLOW_PC: "1", ...extra },
      });
      assert.equal(ok.status, 0, `${label} failed: ${ok.stderr}`);
      assert.equal(ok.stdout.trim(), "UNLOCKED_OK");

      // Wrong key must fail
      const badKey = runNode([target], {
        env: { ...process.env, MY_APP_KEY: "WRONG_KEY", ALLOW_PC: "1", ...extra },
      });
      assert.notEqual(badKey.status, 0, `${label} unexpectedly succeeded with wrong key`);

      // Failing precheck must fail
      const badPc = runNode([target], {
        env: { ...process.env, MY_APP_KEY: "MY_SECRET_PASS_42", ALLOW_PC: "0", ...extra },
      });
      assert.notEqual(badPc.status, 0, `${label} unexpectedly succeeded with failing precheck`);
    }

    // Anti-tamper check: hooking process.dlopen without throwing must break KDF & fail
    const hookTest = runNode([
      "-e",
      `
      const orig = process.dlopen;
      process.dlopen = function(m, p) { return orig.call(process, m, p); };
      require(${JSON.stringify(outNative)});
      `,
    ], {
      env: { ...process.env, MY_APP_KEY: "MY_SECRET_PASS_42", ALLOW_PC: "1" },
    });
    assert.notEqual(hookTest.status, 0, "Tampered process.dlopen hook should break key derivation");

    // Mutating _D_M without updating KDF breaks initialization
    const tampered = fs
      .readFileSync(outNative, "utf8")
      .replace(/var _D_M\s*=\s*"([^"]{6})/, (_, prefix) => {
        const flipped = prefix.slice(0, 5) + (prefix[5] === "A" ? "B" : "A");
        return `var _D_M="${flipped}`;
      });
    const tamperFile = path.join(dir, "tampered.js");
    fs.writeFileSync(tamperFile, tampered, "utf8");
    const tamperRun = runNode([tamperFile], {
      env: { ...process.env, MY_APP_KEY: "MY_SECRET_PASS_42", ALLOW_PC: "1" },
    });
    assert.notEqual(tamperRun.status, 0, "Mutated _D_M bundle must fail initialization");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("hardening edge cases: --anti-debug triggers, inline @cloak-precheck, full-VM legacy proof, deep recursion, and standalone .node init", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { compileNativeNodeAddon } = await importFile(path.join(ROOT, "src", "native_compiler.js"));

  const dir = makeTempDir();
  try {
    // 1. Standalone .node with intense + antiDebug: zero TracerPid/LD_PRELOAD strings, single-arg init, repeated init
    const rng = createRng(44444n);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "rec.js"),
          relPath: "rec.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `
            exports.fibTry = function f(n) {
              try {
                if (n <= 1) throw n;
                return f(n - 1) + f(n - 2);
              } catch (v) {
                return v;
              }
            };
          `,
        },
      ],
      { rng }
    );
    const nat = compileNativeNodeAddon(vmRes.vmImage, vmRes.opcodes, rng, {
      vmHardening: "intense",
      antiDebug: true,
    });
    const standaloneNode = path.join(dir, "standalone_intense.node");
    fs.writeFileSync(standaloneNode, nat.nodeBytes);

    const adStrings = execFileSync("strings", [standaloneNode], { encoding: "utf8" });
    assert.ok(!adStrings.includes("TracerPid:"), "TracerPid: string leaked into --anti-debug .node");
    assert.ok(!adStrings.includes("LD_PRELOAD"), "LD_PRELOAD string leaked into --anti-debug .node");
    assert.ok(!adStrings.includes("/proc/self/status"), "/proc/self/status leaked into --anti-debug .node");

    const entryId = vmRes.modules[0].vmEntryFnId;
    const standaloneCheck = runNode([
      "-e",
      `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(standaloneNode)});
      const run1 = m.exports({ console });
      const run2 = m.exports({ console });
      const exp = {};
      run1(${entryId}, exp, [exp, () => {}, { exports: exp }, "a", "."]);
      const r1 = exp.fibTry(10);
      run2(${entryId}, exp, [exp, () => {}, { exports: exp }, "a", "."]);
      console.log(r1 + ":" + exp.fibTry(7));
      `,
    ]);
    assert.equal(standaloneCheck.status, 0, standaloneCheck.stderr);
    assert.equal(standaloneCheck.stdout.trim(), "55:13");

    // 2. Linux-specific LD_PRELOAD positive-signal integration.
    if (process.platform === "linux") {
    const adSrc = path.join(dir, "ad.js");
    const adOut = path.join(dir, "ad_out.js");
    fs.writeFileSync(adSrc, `console.log("CLEAN_NO_TRACE");\n`, "utf8");
    const bAd = runNode([
      CLI,
      adSrc,
      "-o",
      adOut,
      "--profile", "native",
      "--vm-hardening",
      "intense",
      "--anti-debug",
      "-q",
    ]);
    assert.equal(bAd.status, 0, bAd.stderr + bAd.stdout);

    const okAd = runNode([adOut]);
    assert.equal(okAd.status, 0, okAd.stderr);
    assert.equal(okAd.stdout.trim(), "CLEAN_NO_TRACE");

    const preloadAd = runNode([adOut], {
      env: { ...process.env, LD_PRELOAD: standaloneNode },
    });
    assert.notEqual(preloadAd.status, 0, "LD_PRELOAD instrumentation signal must be rejected by the native enforce policy");
    }

    // 3. Inline /* @cloak-precheck */ inside .ts + numeric --precheck-expected + native profile intense
    const inlSrc = path.join(dir, "inl.ts");
    const inlOut = path.join(dir, "inl_out.js");
    fs.writeFileSync(
      inlSrc,
      `
/* @cloak-precheck */
function checkEnvGate(): number {
  return process.env.GATE_VAL === "go" ? 42 : 0;
}
function runApp(n: number): number {
  return n * 2;
}
console.log("GATE_NUM:" + runApp(21));
`,
      "utf8"
    );
    const bInl = runNode([
      CLI,
      inlSrc,
      "-o",
      inlOut,
      "--profile", "native",
      "--vm-hardening",
      "intense",
      "--precheck-expected",
      "42",
      "-q",
    ]);
    assert.equal(bInl.status, 0, bInl.stderr + bInl.stdout);

    const okGate = runNode([inlOut], { env: { ...process.env, GATE_VAL: "go" } });
    assert.equal(okGate.status, 0, okGate.stderr);
    assert.equal(okGate.stdout.trim(), "GATE_NUM:42");

    const badGate = runNode([inlOut], { env: { ...process.env, GATE_VAL: "stop" } });
    assert.notEqual(badGate.status, 0, "Failing inline @cloak-precheck must abort bundle");

    // 4. Full-VM --legacy-key-proof + --vm-hardening intense parity + wrong-key failure
    const selSrc = path.join(dir, "selk.js");
    const selOut = path.join(dir, "selk_out.js");
    fs.writeFileSync(
      selSrc,
      `
/* @cloak-vm */
function lockedMul(a, b) { return a * b + 11; }
function plainWrap(x) { return "SEL:" + lockedMul(x, 3); }
console.log(plainWrap(9));
`,
      "utf8"
    );
    const bSel = runNode([
      CLI,
      selSrc,
      "-o",
      selOut,
      "--vm-hardening",
      "intense",
      "--legacy-key-proof",
      "-q",
    ], { env: { JSCLOAK_BUILD_LEGACY_KEY: "SEL_PASS_7" } });
    assert.equal(bSel.status, 0, bSel.stderr + bSel.stdout);

    for (const extra of [{}, { JSCLOAK_FORCE_WASM: "1" }]) {
      const okSel = runNode([selOut], {
        env: { ...process.env, JSCLOAK_LEGACY_KEY: "SEL_PASS_7", ...extra },
      });
      assert.equal(okSel.status, 0, okSel.stderr);
      assert.equal(okSel.stdout.trim(), "SEL:38");

      const badSel = runNode([selOut], {
        env: { ...process.env, JSCLOAK_LEGACY_KEY: "BAD", ...extra },
      });
      assert.notEqual(badSel.status, 0);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Phase 1 Fixes: AUDIT-11 (re-entrancy/workers), AUDIT-05 (POSIX unlink), AUDIT-03 (GC/reclaim)
// ---------------------------------------------------------------------------

test("[AUDIT-11] guards re-entrant _addon.exports init, verifies proof on READY, and isolates worker_threads", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { compileNativeNodeAddon } = await importFile(path.join(ROOT, "src", "native_compiler.js"));

  const dir = makeTempDir();
  try {
    const rng = createRng(11111n);
    const proof = Buffer.alloc(32, 0x5a);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "w.js"),
          relPath: "w.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `var b = 999n; exports.calc = function(x) { return x * 11 + Number(b - 996n); };`,
        },
      ],
      { rng }
    );
    const nat = compileNativeNodeAddon(vmRes.vmImage, vmRes.opcodes, rng, {
      vmHardening: "standard",
      externalProof: proof,
    });
    const nodeFile = path.join(dir, "reentry.node");
    fs.writeFileSync(nodeFile, nat.nodeBytes);
    const entryId = vmRes.modules[0].vmEntryFnId;

    // 1. Re-entrant BigInt hook inside vm_bootstrap fails init with the same opaque E0 infrastructure error
    const reOut = runNode([
      "-e",
      `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(nodeFile)});
      const OrigBigInt = globalThis.BigInt;
      let reentryErr = null;
      let count = 0;
      globalThis.BigInt = function(v) {
        count++;
        if (count === 1) {
          try { m.exports({ console }, Buffer.from(${JSON.stringify(proof.toString("hex"))}, "hex")); }
          catch (e) { reentryErr = e.code + ":" + e.message; }
        }
        return OrigBigInt(v);
      };
      const fn = m.exports({ console }, Buffer.from(${JSON.stringify(proof.toString("hex"))}, "hex"));
      const exp = {};
      fn(${entryId}, exp, [exp, () => {}, { exports: exp }, "a", "."]);
      console.log(JSON.stringify({ reentryErr, ans: exp.calc(4) }));
      `,
    ]);
    assert.equal(reOut.status, 0, reOut.stderr);
    const reJson = JSON.parse(reOut.stdout);
    assert.equal(reJson.reentryErr, "E0:E0");
    assert.equal(reJson.ans, 47);

    // 1b. A BigInt construction exception during constant deserialization must
    // abort vm_bootstrap and be converted to the established generic E0 failure.
    const bigintFailureOut = runNode([
      "-e",
      `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(nodeFile)});
      globalThis.BigInt = function() { throw new RangeError("synthetic BigInt decode failure"); };
      let failure = null;
      try { m.exports({ console }, Buffer.from(${JSON.stringify(proof.toString("hex"))}, "hex")); }
      catch (e) { failure = { code: e.code, message: e.message }; }
      console.log(JSON.stringify(failure));
      `,
    ]);
    assert.equal(bigintFailureOut.status, 0, bigintFailureOut.stderr);
    assert.deepEqual(JSON.parse(bigintFailureOut.stdout), { code: "E0", message: "E0" });

    // 2. Subsequent call on READY rejects wrong/missing proof, accepts matching proof
    const readyOut = runNode([
      "-e",
      `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(nodeFile)});
      const p = Buffer.from(${JSON.stringify(proof.toString("hex"))}, "hex");
      const r1 = m.exports({ console }, p);
      let badCode = "", missCode = "";
      try { m.exports({ console }, Buffer.alloc(32, 0x11)); } catch (e) { badCode = e.code; }
      try { m.exports({ console }); } catch (e) { missCode = e.code; }
      const r2 = m.exports({ console }, p);
      console.log(JSON.stringify({ same: r1 === r2, badCode, missCode }));
      `,
    ]);
    assert.equal(readyOut.status, 0, readyOut.stderr);
    assert.deepEqual(JSON.parse(readyOut.stdout), {
      same: true,
      badCode: "E0",
      missCode: "E0",
    });

    // 3. Concurrent worker_threads isolated VMState instances
    const wkOut = runNode([
      "-e",
      `
      const { Worker } = require("node:worker_threads");
      const pHex = ${JSON.stringify(proof.toString("hex"))};
      const code = \`
        const { parentPort, workerData } = require("node:worker_threads");
        const m = { exports: {} };
        process.dlopen(m, workerData.nodeFile);
        const run = m.exports({ console }, Buffer.from(workerData.pHex, "hex"));
        const exp = {};
        run(workerData.entryId, exp, [exp, () => {}, { exports: exp }, "a", "."]);
        parentPort.postMessage(exp.calc(workerData.idx));
      \`;
      Promise.all([0, 1, 2, 3].map((idx) => new Promise((res, rej) => {
        const w = new Worker(code, { eval: true, workerData: { nodeFile: ${JSON.stringify(nodeFile)}, pHex, entryId: ${entryId}, idx } });
        w.on("message", res);
        w.on("error", rej);
      }))).then((vals) => console.log(JSON.stringify(vals)));
      `,
    ]);
    assert.equal(wkOut.status, 0, wkOut.stderr);
    assert.deepEqual(JSON.parse(wkOut.stdout), [3, 14, 25, 36]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-05] stages .node with 0600 + wx, immediately unlinks on POSIX after dlopen, and retains exit fallback on unlink failure", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "u5.js");
    const out = path.join(dir, "u5_out.js");
    fs.writeFileSync(src, `exports.ping = (n) => "U5_" + (n + 1);`, "utf8");
    const b = runNode([CLI, src, "-o", out, "--profile", "native", "-q"]);
    assert.equal(b.status, 0, b.stderr + b.stdout);

    // 1. Immediate unlink check via fs spies (without mutating process.dlopen so anti-tamper stays intact)
    const spyOut = runNode([
      "-e",
      `
      const fs = require("node:fs");
      const os = require("node:os");
      const stageDir = fs.mkdtempSync(require("node:path").join(os.tmpdir(), "u5_stage_"));
      os.tmpdir = () => stageDir;
      let capturedWrite = null;
      let dlPath = null;
      let unlinkedDuringRequire = false;
      const origWrite = fs.writeFileSync;
      fs.writeFileSync = function(p, d, opts) {
        if (String(p).endsWith(".node")) {
          dlPath = p;
          capturedWrite = { mode: opts && opts.mode, flag: opts && opts.flag };
        }
        return origWrite.apply(this, arguments);
      };
      const origUnlink = fs.unlinkSync;
      fs.unlinkSync = function(p) {
        if (String(p).endsWith(".node")) unlinkedDuringRequire = true;
        return origUnlink.apply(this, arguments);
      };
      const res = require(${JSON.stringify(out)});
      console.log(JSON.stringify({
        capturedWrite,
        unlinkedDuringRequire,
        existsAfterRequire: dlPath ? fs.existsSync(dlPath) : null,
        stageEntriesLeft: fs.readdirSync(stageDir).length,
        ping: res.ping(41),
        stageDir,
      }));
      `,
    ]);
    assert.equal(spyOut.status, 0, spyOut.stderr);
    const immediateUnlink = process.platform !== "win32";
    const spyResult = JSON.parse(spyOut.stdout);
    const spyStageDir = spyResult.stageDir;
    delete spyResult.stageDir;
    try {
      assert.deepEqual(spyResult, {
        capturedWrite: { mode: 0o600, flag: "wx" },
        unlinkedDuringRequire: immediateUnlink,
        existsAfterRequire: !immediateUnlink,
        stageEntriesLeft: immediateUnlink ? 0 : 1,
        ping: "U5_42",
      });
    } finally {
      // On Windows the child cannot remove a loaded DLL; the parent can
      // reclaim the staging directory after the child process has exited.
      fs.rmSync(spyStageDir, { recursive: true, force: true });
    }

    // 2. Simulated unlink failure during dlopen finally falls back to exit cleanup without uncaught errors
    const stageFb = fs.mkdtempSync(path.join(os.tmpdir(), "u5_fb_"));
    try {
      const fbOut = runNode([
        "-e",
        `
        const fs = require("node:fs");
        const os = require("node:os");
        os.tmpdir = () => ${JSON.stringify(stageFb)};
        const origUnlink = fs.unlinkSync;
        let blockedOnce = false;
        fs.unlinkSync = function(p) {
          if (!blockedOnce && String(p).endsWith(".node")) {
            blockedOnce = true;
            const err = new Error("EBUSY");
            err.code = "EBUSY";
            throw err;
          }
          return origUnlink.apply(this, arguments);
        };
        const res = require(${JSON.stringify(out)});
        console.log("PING:" + res.ping(9) + "|STILL_THERE:" + (fs.readdirSync(${JSON.stringify(stageFb)}).length === 1));
        `,
      ]);
      assert.equal(fbOut.status, 0, fbOut.stderr);
      assert.ok(fbOut.stdout.includes("PING:U5_10|STILL_THERE:true"), fbOut.stdout);
      // POSIX exit cleanup must remove the addon staging directory. On Windows,
      // the loaded DLL may remain locked during the exit hook; the parent can
      // reclaim that directory once the child process has fully terminated.
      const remainingEntries = fs.readdirSync(stageFb).length;
      if (process.platform !== "win32") {
        assert.equal(remainingEntries, 0);
      } else {
        assert.ok(remainingEntries === 0 || remainingEntries === 1, `unexpected Windows exit-cleanup residue: ${remainingEntries}`);
      }
    } finally {
      fs.rmSync(stageFb, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-03] reclaims .node EnvFrame/ClosureCtx and .wasm _vals slots across GC soak, double-release, and worker.terminate()", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { compileWasmModule } = await importFile(path.join(ROOT, "src", "native_compiler.js"));
  const { buildWasmBridgeSource } = await importFile(path.join(ROOT, "src", "runtime", "vm_wasm_tpl.js"));

  const dir = makeTempDir();
  try {
    // 1. Direct WASM bridge unit check: _vals plateau across closure churn, nested parent chain, and safe double-release
    const rng = createRng(33333n);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "churn.js"),
          relPath: "churn.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `
            exports.makeNested = function(a) {
              var b = a + 10;
              return function(c) {
                return function(d) { return b + c + d; };
              };
            };
          `,
        },
      ],
      { rng }
    );
    const wasmMod = compileWasmModule(vmRes.vmImage, vmRes.opcodes, rng, { vmHardening: "standard" });
    const bridgeCode = buildWasmBridgeSource("_bridge", wasmMod.importMap, { exposeStats: true });
    const wasmEntryId = vmRes.modules[0].vmEntryFnId;
    const wasmFile = path.join(dir, "churn.wasm");
    fs.writeFileSync(wasmFile, wasmMod.wasmBytes);

    const wasmUnit = runNode([
      "--expose-gc",
      "-e",
      `
      const fs = require("node:fs");
      ${bridgeCode}
      const vmExec = _bridge(fs.readFileSync(${JSON.stringify(wasmFile)}), { console });
      const exp = {};
      vmExec(${wasmEntryId}, exp, [exp, () => {}, { exports: exp }, "a", "."]);
      // Double release + generation mismatch safety test
      const cls = exp.makeNested(1)(2);
      const envMeta = vmExec._wdbg.getClosureEnv(cls);
      const firstRel = vmExec._wdbg.releaseClosure(cls);
      const secondRel = vmExec._wdbg.releaseClosure(cls);
      const staleGenRel = vmExec._wdbg.releaseEnv(envMeta.s, envMeta.g);
      // Churn loop across async GC turns (FinalizationRegistry runs on host task turn after GC)
      (async () => {
        let total = 0;
        const lens = [];
        for (let round = 0; round < 5; round++) {
          for (let i = 0; i < 400; i++) {
            let mid = exp.makeNested(i);
            let leaf = mid(1);
            total += leaf(2);
            mid = null; leaf = null;
          }
          global.gc();
          await new Promise((r) => setTimeout(r, 15));
          global.gc();
          await new Promise((r) => setTimeout(r, 15));
          lens.push(vmExec._wdbg.stats().valsLen);
        }
        console.log(JSON.stringify({ total, firstRel, secondRel, staleGenRel, lens }));
      })();
      `,
    ]);
    assert.equal(wasmUnit.status, 0, wasmUnit.stderr);
    const wu = JSON.parse(wasmUnit.stdout);
    assert.equal(wu.firstRel, true);
    assert.equal(wu.secondRel, false);
    assert.equal(wu.staleGenRel, false);
    assert.equal(wu.lens[0], wu.lens[4], `Expected _vals.length to plateau across 2000 nested closures, got ${wu.lens}`);
    assert.ok(wu.lens[4] < 900, `Expected bounded _vals.length (<900), got ${wu.lens[4]}`);

    // 2. CLI bundle --expose-gc 20k closure soak test across .node and .wasm + abrupt worker.terminate()
    const soakSrc = path.join(dir, "soak.js");
    const soakOut = path.join(dir, "soak_out.js");
    fs.writeFileSync(
      soakSrc,
      `
      function outer(a) {
        var x = a * 2;
        return function(b) { return x + b; };
      }
      exports.runBatch = function(n) {
        var s = 0;
        for (var i = 0; i < n; i++) {
          var f = outer(i);
          s += f(1);
        }
        return s;
      };
      exports.makeLive = function(v) { return outer(v); };
      `,
      "utf8"
    );
    const bs = runNode([CLI, soakSrc, "-o", soakOut, "--vm-hardening", "standard", "-q"]);
    assert.equal(bs.status, 0, bs.stderr + bs.stdout);

    for (const [label, extraEnv] of [
      [".node", {}],
      [".wasm", { JSCLOAK_FORCE_WASM: "1" }],
    ]) {
      const soakRes = runNode(
        [
          "--expose-gc",
          "-e",
          `
          (async () => {
            const mod = require(${JSON.stringify(soakOut)});
            mod.runBatch(2000);
            global.gc();
            await new Promise((r) => setTimeout(r, 15));
            const baseHeap = process.memoryUsage().heapUsed;
            let sum = 0;
            for (let r = 0; r < 5; r++) {
              sum += mod.runBatch(4000);
              global.gc();
              await new Promise((r) => setTimeout(r, 15));
            }
            const deltaMB = (process.memoryUsage().heapUsed - baseHeap) / (1024 * 1024);
            console.log(JSON.stringify({ sum, deltaMB }));
          })();
          `,
        ],
        { env: { ...process.env, ...extraEnv } }
      );
      assert.equal(soakRes.status, 0, `${label} soak failed: ${soakRes.stderr}`);
      const sr = JSON.parse(soakRes.stdout);
      assert.ok(sr.deltaMB < 5, `${label} leaked heap across 20k closures: +${sr.deltaMB.toFixed(2)} MB`);

      // Abrupt worker.terminate() with live closures
      const termRes = runNode(
        [
          "-e",
          `
          const { Worker } = require("node:worker_threads");
          const w = new Worker(\`
            const { fileURLToPath } = require("node:url");
            const m = require(fileURLToPath(${JSON.stringify(pathToFileURL(soakOut).href)}));
            globalThis.__keep = Array.from({ length: 200 }, (_, i) => m.makeLive(i));
            require("node:worker_threads").parentPort.postMessage("ready");
            setInterval(() => {}, 1000);
          \`, { eval: true });
          w.once("message", async () => {
            const code = await w.terminate();
            console.log("TERMINATED:" + code);
          });
          w.on("error", (e) => { console.error(e); process.exit(1); });
          `,
        ],
        { env: { ...process.env, ...extraEnv } }
      );
      assert.equal(termRes.status, 0, `${label} worker.terminate() failed: ${termRes.stderr}`);
      assert.equal(termRes.stdout.trim(), "TERMINATED:1");
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-07] enforces strict-mode ReferenceError vs sloppy SET_GLOBAL and read-only global TypeError across .node, .wasm, and fallback", () => {
  const dir = makeTempDir();
  try {
    const strictMod = path.join(dir, "strict_mod.js");
    const sloppyMod = path.join(dir, "sloppy_mod.js");
    const entry = path.join(dir, "entry.js");

    fs.writeFileSync(
      strictMod,
      `"use strict";
function writeUndeclaredStrict() {
  undeclaredStrictVar = 123;
  return undeclaredStrictVar;
}
function writeInnerStrict() {
  var fn = function() {
    undeclaredInnerStrict = 456;
    return undeclaredInnerStrict;
  };
  return fn();
}
function writeReadOnlyStrict() {
  JSC_RO_AUDIT07 = 999;
  return JSC_RO_AUDIT07;
}
module.exports = { writeUndeclaredStrict, writeInnerStrict, writeReadOnlyStrict };
`,
      "utf8"
    );

    fs.writeFileSync(
      sloppyMod,
      `function writeUndeclaredSloppy() {
  undeclaredSloppyVar = 789;
  return undeclaredSloppyVar;
}
function writeFnLevelStrict() {
  "use strict";
  undeclaredFnStrictVar = 321;
  return undeclaredFnStrictVar;
}
function writeReadOnlySloppy() {
  JSC_RO_AUDIT07 = 888;
  return JSC_RO_AUDIT07;
}
module.exports = { writeUndeclaredSloppy, writeFnLevelStrict, writeReadOnlySloppy };
`,
      "utf8"
    );

    fs.writeFileSync(
      entry,
      `Object.defineProperty(globalThis, "JSC_RO_AUDIT07", {
  value: 7,
  writable: false,
  configurable: true,
});
var s = require("./strict_mod.js");
var l = require("./sloppy_mod.js");

function cap(fn) {
  try {
    return { ok: true, val: fn(), ro: globalThis.JSC_RO_AUDIT07 };
  } catch (e) {
    return { ok: false, name: e && e.name, msg: String(e && e.message), ro: globalThis.JSC_RO_AUDIT07 };
  }
}

console.log(JSON.stringify({
  strictMod: cap(s.writeUndeclaredStrict),
  innerStrict: cap(s.writeInnerStrict),
  roStrict: cap(s.writeReadOnlyStrict),
  fnStrict: cap(l.writeFnLevelStrict),
  sloppyOk: cap(l.writeUndeclaredSloppy),
  sloppyGlobalVal: globalThis.undeclaredSloppyVar,
  roSloppy: cap(l.writeReadOnlySloppy),
}));
`,
      "utf8"
    );

    for (const hardening of ["off", "standard"]) {
      const out = path.join(dir, `out_${hardening}.js`);
      const build = runNode([CLI, entry, "-r", dir, "--vm-hardening", hardening, "-o", out, "-q"]);
      assert.equal(build.status, 0, `build (${hardening}) failed: ${build.stderr}`);

      for (const [tier, extraEnv] of [
        [".node", {}],
        [".wasm", { JSCLOAK_FORCE_WASM: "1" }],
        ["fallback", { JSCLOAK_FALLBACK: "1" }],
      ]) {
        const res = runNode([out], { env: { ...process.env, ...extraEnv } });
        assert.equal(res.status, 0, `${hardening} ${tier} failed: ${res.stderr}`);
        const d = JSON.parse(res.stdout.trim());
        assert.equal(d.strictMod.ok, false, `${hardening} ${tier} strictMod`);
        assert.equal(d.strictMod.name, "ReferenceError", `${hardening} ${tier} strictMod name`);
        assert.equal(d.innerStrict.ok, false, `${hardening} ${tier} innerStrict`);
        assert.equal(d.innerStrict.name, "ReferenceError", `${hardening} ${tier} innerStrict name`);
        assert.equal(d.fnStrict.ok, false, `${hardening} ${tier} fnStrict`);
        assert.equal(d.fnStrict.name, "ReferenceError", `${hardening} ${tier} fnStrict name`);
        assert.equal(d.roStrict.ok, false, `${hardening} ${tier} roStrict`);
        assert.equal(d.roStrict.name, "TypeError", `${hardening} ${tier} roStrict name`);
        assert.equal(d.roStrict.ro, 7, `${hardening} ${tier} roStrict value unchanged`);
        assert.equal(d.sloppyOk.ok, true, `${hardening} ${tier} sloppyOk`);
        assert.equal(d.sloppyOk.val, 789, `${hardening} ${tier} sloppyOk val`);
        assert.equal(d.sloppyGlobalVal, 789, `${hardening} ${tier} globalThis set`);
        assert.equal(d.roSloppy.ok, true, `${hardening} ${tier} roSloppy silent fail`);
        assert.equal(d.roSloppy.ro, 7, `${hardening} ${tier} roSloppy value unchanged`);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-08] matches ECMAScript ** edge cases (1 ** ±Infinity === NaN, (-1) ** ±Infinity === NaN, BigInt negative exponent RangeError) across .node, .wasm, and fallback", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "pow.js");
    fs.writeFileSync(
      src,
      `function vmPow(a, b) {
  return a ** b;
}
function vmBigPow(a, b) {
  try {
    return { ok: true, val: String(a ** b) };
  } catch (e) {
    return { ok: false, name: e && e.name };
  }
}
const vals = [1, -1, 0, -0, Infinity, -Infinity, NaN, 2, -2, 0.5, -0.5];
const results = [];
for (let i = 0; i < vals.length; i++) {
  for (let j = 0; j < vals.length; j++) {
    const r = vmPow(vals[i], vals[j]);
    results.push(Number.isNaN(r) ? "NaN" : Object.is(r, -0) ? "-0" : String(r));
  }
}
console.log(JSON.stringify({
  results,
  bigPos: vmBigPow(2n, 5n),
  bigNeg: vmBigPow(2n, -1n),
}));
`,
      "utf8"
    );

    const vals = [1, -1, 0, -0, Infinity, -Infinity, NaN, 2, -2, 0.5, -0.5];
    const expected = [];
    for (const a of vals) {
      for (const b of vals) {
        const r = a ** b;
        expected.push(Number.isNaN(r) ? "NaN" : Object.is(r, -0) ? "-0" : String(r));
      }
    }

    function assertPowResults(actual, label) {
      assert.equal(actual.length, expected.length, `${label} result count`);
      for (let i = 0; i < expected.length; i++) {
        if (actual[i] === expected[i]) continue;

        const base = vals[Math.floor(i / vals.length)];
        const exponent = vals[i % vals.length];
        const actualNumber = Number(actual[i]);
        const expectedNumber = Number(expected[i]);
        const fractionalApproximation =
          Number.isFinite(base) &&
          base > 0 &&
          Number.isFinite(exponent) &&
          !Number.isInteger(exponent);

        // ECMAScript Number::exponentiate is implementation-approximated.
        // Keep exact checks for special values and integer powers; allow at
        // most one ULP for finite fractional powers across engine/libm pairs.
        if (
          fractionalApproximation &&
          Number.isFinite(actualNumber) &&
          Number.isFinite(expectedNumber) &&
          expectedNumber !== 0
        ) {
          const exponent2 = Math.floor(Math.log2(Math.abs(expectedNumber)));
          const oneUlp = 2 ** (exponent2 - 52);
          assert.ok(
            Math.abs(actualNumber - expectedNumber) <= oneUlp,
            `${label} fractional ** mismatch at [${base}, ${exponent}]: expected ${expectedNumber}, got ${actualNumber}`
          );
        } else {
          assert.equal(
            actual[i],
            expected[i],
            `${label} exact ** mismatch at [${base}, ${exponent}]`
          );
        }
      }
    }

    for (const hardening of ["off", "standard"]) {
      const out = path.join(dir, `pow_${hardening}.js`);
      const build = runNode([CLI, src, "--vm-hardening", hardening, "-o", out, "-q"]);
      assert.equal(build.status, 0, `pow build (${hardening}) failed: ${build.stderr}`);

      for (const [tier, extraEnv] of [
        [".node", {}],
        [".wasm", { JSCLOAK_FORCE_WASM: "1" }],
        ["fallback", { JSCLOAK_FALLBACK: "1" }],
      ]) {
        const res = runNode([out], { env: { ...process.env, ...extraEnv } });
        assert.equal(res.status, 0, `${hardening} ${tier} failed: ${res.stderr}`);
        const d = JSON.parse(res.stdout.trim());
        assertPowResults(d.results, `${hardening} ${tier}`);
        assert.deepEqual(d.bigPos, { ok: true, val: "32" });
        assert.deepEqual(d.bigNeg, { ok: false, name: "RangeError" });
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-06] full VM module entries preserve CommonJS bindings, filenames, and nested calls", () => {
  const dir = makeTempDir();
  try {
    const helper = path.join(dir, "helper.js");
    const entry = path.join(dir, "entry.js");
    const out = path.join(dir, "out_sel.js");

    fs.writeFileSync(helper, `module.exports = { tag: "HELPER_AUDIT06" };\n`, "utf8");
    fs.writeFileSync(
      entry,
      `/* @cloak-vm */
function runPartial(a, b) {
  var h = require("./helper.js");
  exports.sum = a + b;
  module.exports.mul = a * b;
  var getDir = function() { return __dirname; };
  return {
    tag: h.tag,
    filename: __filename,
    dirname: getDir(),
    argsLen: arguments.length,
    arg0: arguments[0],
    arg1: arguments[1],
  };
}

/* @cloak-vm */
function shadowedOnly(module, exports) {
  var __filename = "shadowed";
  return module + ":" + exports + ":" + __filename;
}

function hostDriver() {
  var info = runPartial(6, 7);
  var sh = shadowedOnly("M", "E");
  return {
    info,
    sh,
    sum: exports.sum,
    mul: module.exports.mul,
    hostFilename: __filename,
    hostDirname: __dirname,
  };
}

console.log(JSON.stringify(hostDriver()));
`,
      "utf8"
    );

    const build = runNode([CLI, entry, "-r", dir, "-o", out, "-q"]);
    assert.equal(build.status, 0, `full VM CJS build failed: ${build.stderr}`);

    for (const [tier, extraEnv] of [
      [".node", {}],
      [".wasm", { JSCLOAK_FORCE_WASM: "1" }],
      ["fallback", { JSCLOAK_FALLBACK: "1" }],
    ]) {
      const res = runNode([out], { env: { ...process.env, ...extraEnv } });
      assert.equal(res.status, 0, `${tier} failed: ${res.stderr}`);
      const d = JSON.parse(res.stdout.trim());
      assert.equal(d.info.tag, "HELPER_AUDIT06", `${tier} __jsc_req failed`);
      assert.equal(d.info.filename, d.hostFilename, `${tier} __filename mismatch`);
      assert.equal(d.info.dirname, d.hostDirname, `${tier} __dirname mismatch`);
      assert.equal(d.info.argsLen, 2, `${tier} arguments length polluted`);
      assert.equal(d.info.arg0, 6);
      assert.equal(d.info.arg1, 7);
      assert.equal(d.sum, 13, `${tier} exports.sum failed`);
      assert.equal(d.mul, 42, `${tier} module.exports.mul failed`);
      assert.equal(d.sh, "M:E:shadowed", `${tier} shadowed params failed`);
    }

    // Partial-VM selection is no longer a user-facing build mode.
    for (const selection of [
      ["--selective"],
      ["--vm-only", "runPartial"],
      ["--skip-vm", "runPartial"],
    ]) {
      const failOut = path.join(dir, "partial_" + selection[0].slice(2) + ".js");
      const badBuild = runNode([CLI, entry, "-r", dir, ...selection, "-o", failOut, "-q"]);
      assert.notEqual(badBuild.status, 0);
      assert.match(badBuild.stderr, /VM builds always require complete whole-module VM compilation/);
      assert.equal(fs.existsSync(failOut), false);
    }


    // Runtime fail-fast assertion when stripped/omitted _modCtx is passed to VM entry
    const stripProbe = runNode(
      [
        "-e",
        `
        const assert = require("node:assert/strict");
        const { collectBundle } = require(${JSON.stringify(path.join(ROOT, "src/bundler.js"))});
        const { lowerBundle } = require(${JSON.stringify(path.join(ROOT, "src/lowerer.js"))});
        const { renameModuleAST, createRng, NameFactory } = require(${JSON.stringify(path.join(ROOT, "src/ast_obf.js"))});
        const { compileBundleToVM } = require(${JSON.stringify(path.join(ROOT, "src/vm_compiler.js"))});
        const { buildJsVmSource } = require(${JSON.stringify(path.join(ROOT, "src/runtime/vm_fallback.js"))});
        const rng = createRng(123n);
        const factory = new NameFactory(rng);
        const b = collectBundle(${JSON.stringify(entry)}, { rootDir: ${JSON.stringify(dir)} });
        const lb = lowerBundle(b, {});
        for (const m of lb.modules) m.renamedSource = m.isJson ? m.loweredSource : renameModuleAST(m.loweredSource, m.filePath, rng, factory, null, m);
        const vm = compileBundleToVM(lb.modules, { rng, selective: true, targetContext: "cjs" });
        const vmFactory = new Function(buildJsVmSource(vm.opcodes, "__v") + "; return __v;")();
        const vmExec = vmFactory(vm.vmImage, {});
        const entryMod = vm.modules.find((m) => m.id === b.entryId);
        const fnIdx = Number(entryMod.patchedSource.split("__jsc_vm(")[1].split(",")[0]);
        assert.ok(Number.isInteger(fnIdx), "expected __jsc_vm call in patchedSource");
        assert.throws(() => vmExec(fnIdx, null, [1, 2]), (e) => e instanceof ReferenceError && /Missing partial VM context/.test(e.message));
        assert.throws(() => vmExec(fnIdx, null, [1, 2], { exports: {}, module: {}, __dirname: ${JSON.stringify(dir)}, __jsc_req: () => ({}) }), (e) => e instanceof ReferenceError && /__filename/.test(e.message));
        console.log("STRIPPED_OK");
        `,
      ]
    );
    assert.equal(stripProbe.status, 0, `stripProbe failed: ${stripProbe.stderr}`);
    assert.equal(stripProbe.stdout.trim(), "STRIPPED_OK");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-01] rejects direct, cross-realm, and getter-trap hooks on process.dlopen, WebAssembly.Instance, fs/crypto, and globalThis.Proxy before napi_run_script without false positives", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "app.js");
    const outNative = path.join(dir, "out_native.js");
    const outHybrid = path.join(dir, "out_hybrid.js");
    const outTelem = path.join(dir, "out_telem.js");

    fs.writeFileSync(
      src,
      `exports.ok = function(x) { return "AUDIT01_" + (x * 2); };\n`,
      "utf8"
    );

    assert.equal(runNode([CLI, src, "--profile", "native", "-o", outNative, "-q"]).status, 0);
    assert.equal(runNode([CLI, src, "-o", outHybrid, "-q"]).status, 0);
    assert.equal(runNode([CLI, src, "--profile", "native", "--debug-telemetry", "-o", outTelem, "-q"]).status, 0);

    // Release bundle must not ship telemetry hint strings
    const relSrc = fs.readFileSync(outNative, "utf8");
    assert.ok(!relSrc.includes("hook-reject"), "release bundle leaked telemetry string");

    // Clean run + legitimate vm context + worker_threads must succeed with zero false positives
    const cleanWorker = runNode([
      "-e",
      `
      const vm = require("node:vm");
      const { Worker } = require("node:worker_threads");
      const assert = require("node:assert/strict");
      const r = vm.runInNewContext("1 + 2");
      assert.equal(r, 3);
      const m = require(${JSON.stringify(outNative)});
      assert.equal(m.ok(21), "AUDIT01_42");
      const w = new Worker(\`
        const { parentPort } = require("node:worker_threads");
        const r = require(\${JSON.stringify(${JSON.stringify(outNative)})});
        parentPort.postMessage(r.ok(10));
      \`, { eval: true });
      w.on("message", (msg) => { assert.equal(msg, "AUDIT01_20"); console.log("CLEAN_OK"); });
      w.on("error", (e) => { console.error(e); process.exit(1); });
      `,
    ]);
    assert.equal(cleanWorker.status, 0, cleanWorker.stderr);
    assert.equal(cleanWorker.stdout.trim(), "CLEAN_OK");

    // Adversarial hook matrix: direct Proxy, cross-realm vm Proxy, and getter traps without triggering getters
    const hookVectors = [
      {
        name: "process.dlopen direct Proxy",
        target: outNative,
        setup: `process.dlopen = new Proxy(process.dlopen, { apply(t, th, a) { return Reflect.apply(t, th, a); } });`,
      },
      {
        name: "process.dlopen cross-realm Proxy",
        target: outNative,
        setup: `const mk = vm.runInNewContext("(t) => new Proxy(t, {})"); process.dlopen = mk(process.dlopen);`,
      },
      {
        name: "process.dlopen getter trap",
        target: outNative,
        setup: `const orig = process.dlopen; Object.defineProperty(process, "dlopen", { configurable: true, get() { globalThis.__trapFired = true; return orig; } });`,
      },
      {
        name: "WebAssembly.Instance cross-realm Proxy",
        target: outHybrid,
        env: { JSCLOAK_FORCE_WASM: "1" },
        setup: `const mk = vm.runInNewContext("(t) => new Proxy(t, {})"); WebAssembly.Instance = mk(WebAssembly.Instance);`,
      },
      {
        name: "WebAssembly.Instance getter trap",
        target: outHybrid,
        env: { JSCLOAK_FORCE_WASM: "1" },
        setup: `const orig = WebAssembly.Instance; Object.defineProperty(WebAssembly, "Instance", { configurable: true, get() { globalThis.__trapFired = true; return orig; } });`,
      },
      {
        name: "fs.writeFileSync direct Proxy",
        target: outNative,
        setup: `const fs = require("node:fs"); fs.writeFileSync = new Proxy(fs.writeFileSync, {});`,
      },
      {
        name: "fs.writeFileSync getter trap",
        target: outNative,
        setup: `const fs = require("node:fs"); const orig = fs.writeFileSync; Object.defineProperty(fs, "writeFileSync", { configurable: true, get() { globalThis.__trapFired = true; return orig; } });`,
      },
      {
        name: "crypto.createHash cross-realm Proxy",
        target: outNative,
        setup: `const cr = require("node:crypto"); const mk = vm.runInNewContext("(t) => new Proxy(t, {})"); cr.createHash = mk(cr.createHash);`,
      },
      {
        name: "globalThis.Proxy getter trap",
        target: outNative,
        setup: `const origP = globalThis.Proxy; Object.defineProperty(globalThis, "Proxy", { configurable: true, get() { globalThis.__trapFired = true; return origP; } });`,
      },
      {
        name: "globalThis.Proxy wrapper",
        target: outNative,
        setup: `const origP = globalThis.Proxy; globalThis.Proxy = function(t, h) { return new origP(t, h); };`,
      },
    ];

    for (const v of hookVectors) {
      const r = runNode(
        [
          "-e",
          `
          const vm = require("node:vm");
          globalThis.__trapFired = false;
          ${v.setup}
          try {
            require(${JSON.stringify(v.target)});
            console.log("UNEXPECTED_PASS");
            process.exit(2);
          } catch (e) {
            console.log(JSON.stringify({ msg: e && e.message, trapFired: globalThis.__trapFired }));
          }
          `,
        ],
        { env: { ...process.env, ...(v.env || {}) } }
      );
      assert.equal(r.status, 0, `${v.name} crashed unexpectedly: ${r.stderr}`);
      const parsed = JSON.parse(r.stdout.trim());
      assert.equal(parsed.msg, "E0", `${v.name} should fail with an opaque normalized error`);
      assert.equal(parsed.trapFired, false, `${v.name} getter trap should not be invoked`);
    }

    // Gated telemetry emits diagnostics only when built with --debug-telemetry and JSCLOAK_DEBUG=1
    const telemRun = runNode(
      [
        "-e",
        `
        const fs = require("node:fs");
        fs.writeFileSync = new Proxy(fs.writeFileSync, {});
        try { require(${JSON.stringify(outTelem)}); } catch (e) { console.log(e.message); }
        `,
      ],
      { env: { ...process.env, JSCLOAK_DEBUG: "1" } }
    );
    assert.equal(telemRun.status, 0, telemRun.stderr);
    assert.equal(telemRun.stdout.trim(), "E0");
    assert.ok(telemRun.stderr.includes("[jscloak:telemetry] hook-reject:writeFileSync"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-02] prevents -O2 constant folding of --anti-debug probe strings under GCC & Clang and detects post-init tracer attachment across repeated/worker dispatch", async () => {
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { buildNativeCSource } = await importFile(path.join(ROOT, "src", "runtime/vm_core_tpl.js"));
  const { compileNativeNodeAddon, whichSync, findNodeIncludeDir, findNodeImportLibrary, buildNativeLinkArgs } = await importFile(
    path.join(ROOT, "src", "native_compiler.js")
  );
  const ccBin = whichSync("gcc") || whichSync("clang") || "cc";

  const dir = makeTempDir();
  try {
    // 1. Inspect GCC and Clang -O2 compiled .node binaries for absence of folded probe strings
    const rng = createRng(777123n);
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "ad.js"),
          relPath: "ad.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `exports.spin = function(n) { var s = 0; for (var i = 0; i < n; i++) s += i; return s; };`,
        },
      ],
      { rng }
    );

    const availableCompilers = ["gcc", "clang"].filter((compiler) => whichSync(compiler));
    assert.ok(availableCompilers.length > 0, "AUDIT-02 requires GCC or Clang");
    for (const cc of availableCompilers) {
      const nat = compileNativeNodeAddon(vmRes.vmImage, vmRes.opcodes, createRng(777123n), {
        vmHardening: "intense",
        antiDebug: true,
        compiler: cc,
        sanitize: false,
      });
      const nf = path.join(dir, `ad_${cc}.node`);
      fs.writeFileSync(nf, nat.nodeBytes);
      const str = execFileSync("strings", ["-n", "4", nf], { encoding: "utf8" });
      for (const frag of ["TracerPid", "Tracer", "LD_PRELOAD", "PRELOAD", "/proc/self", "status"]) {
        assert.ok(!str.includes(frag), `${cc} -O2 leaked probe fragment '${frag}'`);
      }
    }

    // 2. Multi-worker execution with --anti-debug runs cleanly without crashes on clean hosts
    const cliSrc = path.join(dir, "worker_ad.js");
    const cliOut = path.join(dir, "worker_ad_out.js");
    fs.writeFileSync(cliSrc, `exports.work = function(x) { var a = 0; for (var i = 0; i < x; i++) a += i; return a; };\n`, "utf8");
    assert.equal(runNode([CLI, cliSrc, "--profile", "native", "--anti-debug", "-o", cliOut, "-q"]).status, 0);
    const wRun = runNode([
      "-e",
      `
      if (process.env.JSCLOAK_ASAN === "1") delete process.env.LD_PRELOAD;
      const assert = require("node:assert/strict");
      const { Worker } = require("node:worker_threads");
      Promise.all([0, 1].map(() => new Promise((res, rej) => {
        const w = new Worker(\`
          const { parentPort } = require("node:worker_threads");
          const mod = require(\${JSON.stringify(${JSON.stringify(cliOut)})});
          let sum = 0;
          for (let k = 0; k < 12; k++) sum = mod.work(100);
          parentPort.postMessage(sum);
        \`, { eval: true });
        w.on("message", res);
        w.on("error", rej);
      }))).then((vals) => {
        assert.deepEqual(vals, [4950, 4950]);
        console.log("WORKERS_AD_OK");
      });
      `,
    ]);
    assert.equal(wRun.status, 0, wRun.stderr);
    assert.equal(wRun.stdout.trim(), "WORKERS_AD_OK");

    // 3. Post-init tracer simulation: build emitted C with mockTracer helper toggling TracerPid after init
    const rawC = buildNativeCSource(vmRes.vmImage, vmRes.opcodes, createRng(777123n), {
      vmHardening: "standard",
      antiDebug: true,
    });
    const patchedC = rawC.replace(
      "static JSCEnvObservation jsc_runtime_tracer_check(void) {",
      "static volatile int jsc_mock_traced = 0;\n" +
        "static napi_value jsc_toggle_mock_tracer(napi_env env, napi_callback_info info) { jsc_mock_traced = 1; return NULL; }\n" +
        "static JSCEnvObservation jsc_runtime_tracer_check(void) {"
    ).replace(
      /uint32_t _ad_next = [^;]+;/g,
      "uint32_t _ad_next = 0u;"
    ).replace(
      "JSCEnvObservation observation = jsc_env_probe();",
      "JSCEnvObservation observation = jsc_env_probe(); if (jsc_mock_traced) observation.signals |= JSC_AD_SIGNAL_TRACER;"
    ).replace(
      "  napi_value init_fn = NULL;",
      "  napi_value tfn = NULL; napi_create_function(env, NULL, 0, jsc_toggle_mock_tracer, NULL, &tfn);\n  napi_value init_fn = NULL;"
    ).replace(
      "  return init_fn;",
      "  napi_set_named_property(env, init_fn, \"_dbgSim\", tfn);\n  return init_fn;"
    );

    const incDir = findNodeIncludeDir();
    const nodeLibFile = process.platform === "win32" ? findNodeImportLibrary() : null;
    const simC = path.join(dir, "sim.c");
    const simNode = path.join(dir, "sim.node");
    fs.writeFileSync(simC, patchedC, "utf8");
    const sanitize = process.env.JSCLOAK_ASAN === "1";
    const compileSimulationAddon = (inputC, outputNode) => {
      const objectFile = outputNode + ".o";
      const exportFile = outputNode + ".exports.ver";
      fs.writeFileSync(exportFile, [
        "{",
        "  global: napi_register_module_v1; node_api_module_get_api_version_v1;",
        "  local: *;",
        "};",
        "",
      ].join(String.fromCharCode(10)), "utf8");
      const windowsExtensionFlags = process.platform === "win32" ? ["-DBUILDING_NODE_EXTENSION"] : [];
      const compileFlags = sanitize
        ? [...windowsExtensionFlags, "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", ...(process.platform === "win32" ? [] : ["-fPIC"]), "-fvisibility=hidden", "-I" + incDir, "-c", inputC, "-o", objectFile]
        : [...windowsExtensionFlags, "-O2", "-g0", ...(process.platform === "win32" ? [] : ["-fPIC"]), "-fvisibility=hidden", "-I" + incDir, "-c", inputC, "-o", objectFile];
      execFileSync(ccBin, compileFlags);
      const linkArgs = (fallback) => buildNativeLinkArgs({
        platform: process.platform, sanitize, fallback,
        verFile: exportFile, oFile: objectFile, outFile: outputNode, nodeLibFile,
      });
      try { execFileSync(ccBin, linkArgs(false)); }
      catch (error) { execFileSync(ccBin, linkArgs(true)); }
    };
    compileSimulationAddon(simC, simNode);

    const entryId = vmRes.modules[0].vmEntryFnId;
    const simRun = runNode([
      "-e",
      `
      if (process.env.JSCLOAK_ASAN === "1") delete process.env.LD_PRELOAD;
      const assert = require("node:assert/strict");
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(simNode)});
      const runFn = m.exports({ console });
      const exp = {};
      runFn(${entryId}, exp, [exp, () => {}, { exports: exp }, "a", "."]);
      assert.equal(exp.spin(10), 45);
      // Toggle simulated post-init tracer attachment: within bounded repeated calls / ticks it rejects cleanly with the generic infrastructure error
      m.exports._dbgSim();
      let caught = null;
      for (let k = 0; k < 20; k++) {
        try {
          exp.spin(50);
        } catch (e) {
          caught = e;
          break;
        }
      }
      assert.ok(caught, "expected post-init tracer check to reject");
      assert.equal(caught.code, "E0");
      console.log("POST_INIT_AD_OK");
      `,
    ]);
    assert.equal(simRun.status, 0, simRun.stderr);
    assert.equal(simRun.stdout.trim(), "POST_INIT_AD_OK");

    // The identical periodic detector signal must remain non-blocking in observe mode.
    const patchedObserveC = patchedC.replace(
      "#define JSC_AD_POLICY_MODE 2u",
      "#define JSC_AD_POLICY_MODE 1u"
    );
    assert.notEqual(patchedObserveC, patchedC, "observe policy mode was not emitted");
    const observeCFile = path.join(dir, "sim_observe.c");
    const observeNode = path.join(dir, "sim_observe.node");
    fs.writeFileSync(observeCFile, patchedObserveC, "utf8");
    compileSimulationAddon(observeCFile, observeNode);
    const observeScript = [
      "if (process.env.JSCLOAK_ASAN === \"1\") delete process.env.LD_PRELOAD;",
      "const assert = require(\"node:assert/strict\");",
      "const m = { exports: {} };",
      "process.dlopen(m, " + JSON.stringify(observeNode) + ");",
      "const runFn = m.exports({ console });",
      "const exp = {};",
      "runFn(" + entryId + ", exp, [exp, () => {}, { exports: exp }, \"a\", \".\"]);",
      "assert.equal(exp.spin(10), 45);",
      "m.exports._dbgSim();",
      "for (let k = 0; k < 20; k++) assert.equal(exp.spin(50), 1225);",
      "console.log(\"POST_INIT_AD_OBSERVE_OK\");",
    ].join("\n");
    const observeRun = runNode(["-e", observeScript]);
    assert.equal(observeRun.status, 0, observeRun.stderr);
    assert.equal(observeRun.stdout.trim(), "POST_INIT_AD_OBSERVE_OK");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-04] uses KnownBits-resistant emitOpaquePred variants and non-elidable platform memory-zeroing across vm_init_call exits", async () => {
  const { emitOpaquePred } = await importFile(path.join(ROOT, "src", "runtime/vm_hardening.js"));
  const { compileBundleToVM } = await importFile(path.join(ROOT, "src", "vm_compiler.js"));
  const { createRng } = await importFile(path.join(ROOT, "src", "ast_obf.js"));
  const { buildNativeCSource } = await importFile(path.join(ROOT, "src", "runtime/vm_core_tpl.js"));
  const { findNodeIncludeDir, findNodeImportLibrary, whichSync, buildNativeLinkArgs } = await importFile(path.join(ROOT, "src", "native_compiler.js"));
  const ccBin = whichSync("gcc") || whichSync("clang") || "cc";

  const dir = makeTempDir();
  try {
    // 1. Verify none of the emitted predicates use trivial bit-0 OR patterns, evaluate cleanly across random states, and resist Clang -O2 IR folding
    const rng = createRng(515151n);
    const predsTrue = [];
    const predsFalse = [];
    for (let i = 0; i < 16; i++) {
      const pt = emitOpaquePred("(*va)", "(*vb)", true, rng);
      const pf = emitOpaquePred("(*va)", "(*vb)", false, rng);
      assert.ok(!pt.includes("| 1u") && !pf.includes("| 1u"), "bit-0 OR pattern leaked");
      predsTrue.push(pt);
      predsFalse.push(pf);
    }

    const irC = [
      "#include <stdint.h>",
      ...predsTrue.map((e, i) => `int pt_${i}(volatile uint32_t *va, volatile uint32_t *vb) { return (${e}) ? 1 : 0; }`),
      ...predsFalse.map((e, i) => `int pf_${i}(volatile uint32_t *va, volatile uint32_t *vb) { return (${e}) ? 1 : 0; }`),
    ].join("\n");
    const llvmIr = execFileSync("clang", [...clangTargetArgs, "-O2", "-S", "-emit-llvm", "-xc", "-", "-o", "-"], {
      input: irC,
      encoding: "utf8",
    });
    const fnBodies = llvmIr.split("define ");
    for (const body of fnBodies.slice(1)) {
      assert.ok(!/\bret i32 [01]\b/.test(body), `Clang -O2 folded opaque predicate to constant:\n${body}`);
    }

    // Also compile and execute all predicates over 500 random pairs to verify soundness
    const testPredBin = path.join(dir, process.platform === "win32" ? "pred_check.exe" : "pred_check");
    const evalC = `
#include <stdio.h>
#include <stdlib.h>
${irC}
int main(void) {
  uint32_t s = 0x12345678u;
  for (int i = 0; i < 500; i++) {
    s = s * 1664525u + 1013904223u;
    volatile uint32_t va = s;
    s = s * 1664525u + 1013904223u;
    volatile uint32_t vb = s;
    ${predsTrue.map((_, i) => `if (pt_${i}(&va, &vb) != 1) return ${i + 1};`).join("\n    ")}
    ${predsFalse.map((_, i) => `if (pf_${i}(&va, &vb) != 0) return ${i + 100};`).join("\n    ")}
  }
  puts("OP_SOUND");
  return 0;
}
`;
    execFileSync("clang", [...clangTargetArgs, "-O2", "-xc", "-", "-o", testPredBin], { input: evalC });
    assert.equal(execFileSync(testPredBin, { encoding: "utf8" }).trim(), "OP_SOUND");

    // 2. Verify explicit_bzero is preserved in Clang -O2 assembly and exercise all vm_init_call proof error/retry paths
    const vmRes = compileBundleToVM(
      [
        {
          id: 0,
          filePath: path.join(dir, "m.js"),
          relPath: "m.js",
          isJson: false,
          hasAsyncGenerator: false,
          astTagged: new Set(),
          vmTagged: new Set(),
          renamedSource: `exports.v = 99;`,
        },
      ],
      { rng: createRng(1234n) }
    );
    const proof = Buffer.alloc(32, 0xab);
    const cSrc = buildNativeCSource(vmRes.vmImage, vmRes.opcodes, createRng(1234n), {
      vmHardening: "standard",
      externalProof: proof,
    });
    if (process.platform === "linux") {
      assert.ok(cSrc.includes("explicit_bzero"), "Linux/glibc jsc_memzero must use explicit_bzero");
    } else if (process.platform === "win32") {
      assert.ok(cSrc.includes("SecureZeroMemory"), "Windows jsc_memzero must use SecureZeroMemory");
    } else {
      assert.ok(cSrc.includes("volatile uint8_t *v"), "macOS jsc_memzero must use the non-elidable volatile fallback");
    }
    assert.ok(cSrc.includes("JSC_INIT_RET"), "vm_init_call must route all returns through JSC_INIT_RET");

    const incDir = findNodeIncludeDir();
    const nodeLibFile = process.platform === "win32" ? findNodeImportLibrary() : null;
    // Apple Clang/arm64 can inline the static helper; preserve its symbol for the -O2 inspection.
    const asmOut = execFileSync(
      "clang",
      [
        ...clangTargetArgs,
        "-O2",
        ...(process.platform === "darwin" ? ["-fno-inline"] : []),
        "-S",
        `-I${incDir}`,
        "-xc",
        "-",
        "-o",
        "-",
      ],
      {
        input: cSrc,
        encoding: "utf8",
      }
    );
    if (process.platform === "linux") {
      assert.ok(asmOut.includes("explicit_bzero"), "Clang -O2 must not eliminate explicit_bzero");
    } else if (process.platform === "darwin") {
      assert.match(asmOut, /jsc_memzero/, "Clang -O2 must retain the macOS volatile zeroing routine");
    } else {
      assert.ok(cSrc.includes("SecureZeroMemory"), "Windows source must use the platform secure-zero API");
      assert.ok(asmOut.length > 0, "Clang must emit Windows runtime assembly");
    }

    const addonFile = path.join(dir, "memzero.node");
    const cFile = path.join(dir, "memzero.c");
    fs.writeFileSync(cFile, cSrc, "utf8");
    const sanitize = process.env.JSCLOAK_ASAN === "1";
    const addonObject = addonFile + ".o";
    const exportFile = addonFile + ".exports.ver";
    fs.writeFileSync(exportFile, [
      "{",
      "  global: napi_register_module_v1; node_api_module_get_api_version_v1;",
      "  local: *;",
      "};",
      "",
    ].join(String.fromCharCode(10)), "utf8");
    const windowsExtensionFlags = process.platform === "win32" ? ["-DBUILDING_NODE_EXTENSION"] : [];
    const compileFlags = sanitize
      ? [...windowsExtensionFlags, "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", ...(process.platform === "win32" ? [] : ["-fPIC"]), "-fvisibility=hidden", "-I" + incDir, "-c", cFile, "-o", addonObject]
      : [...windowsExtensionFlags, "-O2", "-g0", ...(process.platform === "win32" ? [] : ["-fPIC"]), "-fvisibility=hidden", "-I" + incDir, "-c", cFile, "-o", addonObject];
    execFileSync(ccBin, compileFlags);
    const addonLinkArgs = (fallback) => buildNativeLinkArgs({
      platform: process.platform, sanitize, fallback,
      verFile: exportFile, oFile: addonObject, outFile: addonFile, nodeLibFile,
    });
    try { execFileSync(ccBin, addonLinkArgs(false)); }
    catch (error) { execFileSync(ccBin, addonLinkArgs(true)); }

    const pCheck = runNode([
      "-e",
      `
      const assert = require("node:assert/strict");
      // Bad initial proof -> JSC_INIT_FAILED + wiped stack
      const m1 = { exports: {} };
      process.dlopen(m1, ${JSON.stringify(addonFile)});
      assert.throws(() => m1.exports({}, Buffer.alloc(32, 0x01)), (e) => e.code === "E0");
      assert.throws(() => m1.exports({}, Buffer.alloc(32, 0xab)), (e) => e.code === "E0");

      // Valid init + wrong READY proof + valid READY proof
      const m2 = { exports: {} };
      process.dlopen(m2, ${JSON.stringify(addonFile)});
      const runFn = m2.exports({}, Buffer.alloc(32, 0xab));
      assert.throws(() => m2.exports({}, Buffer.alloc(32, 0xcd)), (e) => e.code === "E0");
      const sameFn = m2.exports({}, Buffer.alloc(32, 0xab));
      assert.equal(sameFn, runFn);
      console.log("MEMZERO_PATHS_OK");
      `,
    ]);
    assert.equal(pCheck.status, 0, pCheck.stderr);
    assert.equal(pCheck.stdout.trim(), "MEMZERO_PATHS_OK");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Completed regression coverage for the remaining audit findings (Phase 4: #9-#11 linker)
// ---------------------------------------------------------------------------

test("[AUDIT-09] preserves numeric getter/setter names during AST constant encryption (--no-vm)", () => {
  const dir = makeTempDir();
  try {
    const src = path.join(dir, "numeric_accessors.js");
    const out = path.join(dir, "numeric_accessors_protected.js");
    fs.writeFileSync(
      src,
      `
const state = { value: 1 };
const label = "ACCESSOR_CONST";
const obj = {
  get 123() { return state.value; },
  set 456(next) { state.value = next; }
};
obj[456] = 9;
console.log(label + ":" + obj[123]);
`,
      "utf8"
    );

    const build = runNode([CLI, src, "-o", out, "--no-vm", "-q"]);
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const result = runNode([out]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "ACCESSOR_CONST:9");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-10] extracts default-export prechecks and rejects unsupported object-literal super under ES5 lowering", async () => {
  const dir = makeTempDir();
  try {
    const { lowerModuleToES5 } = await importFile(path.join(ROOT, "src", "lowerer.js"));
    const named = lowerModuleToES5({
      id: 0,
      filePath: path.join(dir, "named_default.ts"),
      relPath: "named_default.ts",
      isJson: false,
      resolvedDeps: {},
      source: "/* @cloak-precheck */\nexport default function check() { return 42; }",
    });
    assert.ok(named.inlinePrecheckSource, "Named default @cloak-precheck function should be extracted");

    const src = path.join(dir, "anonymous_default.ts");
    const out = path.join(dir, "anonymous_default_protected.js");
    fs.writeFileSync(
      src,
      `
/* @cloak-precheck */
export default function () {
  return process.env.JSCLOAK_DEFAULT_PRECHECK === "open" ? 42 : 0;
}
console.log("DEFAULT_PRECHECK_OK");
`,
      "utf8"
    );

    const build = runNode([
      CLI,
      src,
      "-o",
      out,
      "--profile", "native",
      "--precheck-expected",
      "42",
      "-q",
    ]);
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const accepted = runNode([out], {
      env: { ...process.env, JSCLOAK_DEFAULT_PRECHECK: "open" },
    });
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.equal(accepted.stdout.trim(), "DEFAULT_PRECHECK_OK");

    const rejected = runNode([out], {
      env: { ...process.env, JSCLOAK_DEFAULT_PRECHECK: "closed" },
    });
    assert.notEqual(rejected.status, 0, "Default-export precheck must reject a mismatched result");

    const superSrc = path.join(dir, "object_super.js");
    const superOut = path.join(dir, "object_super_protected.js");
    fs.writeFileSync(
      superSrc,
      `
const base = { value: 4, method() { return 5; } };
const obj = {
  __proto__: base,
  get value() { return super.value + 1; },
  method() { return super.method() + 2; }
};
console.log(obj.value, obj.method());
`,
      "utf8"
    );
    const unsupported = runNode([CLI, superSrc, "-o", superOut, "--no-vm", "-q"]);
    assert.notEqual(unsupported.status, 0, "Object-literal super must not silently emit broken ES5");
    assert.match(unsupported.stderr + unsupported.stdout, /Unsupported object-literal super access/);
    assert.match(unsupported.stderr + unsupported.stdout, /unresolved _super reference/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[AUDIT-11b] builds macOS native addons as bundles with dynamic symbol lookup", async () => {
  const { buildNativeLinkArgs } = await importFile(path.join(ROOT, "src", "native_compiler.js"));
  const common = {
    platform: "darwin",
    verFile: "/tmp/exports.ver",
    oFile: "/tmp/vm_core.o",
    outFile: "/tmp/vm_core.node",
  };

  const primary = buildNativeLinkArgs(common);
  assert.deepEqual(primary, [
    "-bundle",
    "-undefined",
    "dynamic_lookup",
    "-Wl,-dead_strip",
    "/tmp/vm_core.o",
    "-o",
    "/tmp/vm_core.node",
    "-lm",
  ]);

  const fallback = buildNativeLinkArgs({ ...common, fallback: true });
  assert.ok(fallback.includes("-bundle"));
  assert.ok(fallback.includes("-undefined"));
  assert.ok(fallback.includes("dynamic_lookup"));
  assert.ok(!fallback.includes("-shared"));
  assert.ok(!fallback.some((arg) => arg.includes("version-script")));

  const sanitized = buildNativeLinkArgs({ ...common, sanitize: true });
  assert.ok(sanitized.includes("-fsanitize=address,undefined"));

  const linux = buildNativeLinkArgs({
    ...common,
    platform: "linux",
  });
  assert.ok(linux.includes("-shared"));
  assert.ok(linux.some((arg) => arg.includes("--version-script=")));

  const windows = buildNativeLinkArgs({
    ...common,
    platform: "win32",
    nodeLibFile: "C:/node/node.lib",
  });
  assert.ok(windows.includes("-shared"));
  assert.ok(windows.includes("-Wl,--exclude-all-symbols"));
  assert.ok(windows.includes("C:/node/node.lib"), "Windows addon link must consume node.lib");
  assert.ok(!windows.some((arg) => arg.includes("--version-script=")));

  const windowsFallback = buildNativeLinkArgs({
    ...common,
    platform: "win32",
    fallback: true,
  });
  assert.ok(windowsFallback.includes("-shared"));
  assert.ok(!windowsFallback.includes("-Wl,--exclude-all-symbols"));
  assert.ok(!windowsFallback.some((arg) => arg.includes("--version-script=")));
});
