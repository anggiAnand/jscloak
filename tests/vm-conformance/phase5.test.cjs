"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync, execFileSync } = require("node:child_process");
const test = require("node:test");

const { createRng } = require("../../src/ast_obf");
const { compileBundleToVM } = require("../../src/vm_compiler");
const { parseVmImageRuntime } = require("../../src/vm_image");
const { decryptPayload, makeCipherParams } = require("../../src/packager");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");

const KEY = "PHASE5_RUNTIME_KEY_SYNTHETIC_92D71";
const GATE = "PHASE5_PRECHECK_ACCEPT_SYNTHETIC_71A2";
const KEY_ENV = "JSCLOAK_PHASE5_KEY";
const GATE_ENV = "JSCLOAK_PHASE5_GATE";

const MARKER_TEXT = "JSCLOAK_PHASE5_TEXT_SENTINEL_8C41A6";
const MARKER_NUMBER = 73194527;
const MARKER_PROPERTY = "jsc_phase5_property_sentinel_3F9A";
const MARKER_FUNCTION = "phase5DistinctiveFunctionName";

const SOURCE = [
  "const PHASE5_TEXT = " + JSON.stringify(MARKER_TEXT) + ";",
  "const PHASE5_NUMBER = " + MARKER_NUMBER + ";",
  "const PHASE5_PROPERTY = " + JSON.stringify(MARKER_PROPERTY) + ";",
  "function " + MARKER_FUNCTION + "(value) { return PHASE5_TEXT + ':' + value; }",
  "function makePhase5State(start) {",
  "  let state = start;",
  "  return function advance() { state += 1; return state; };",
  "}",
  "exports.inspect = function inspect() {",
  "  const advance = makePhase5State(PHASE5_NUMBER);",
  "  const first = advance();",
  "  const second = advance();",
  "  return {",
  "    [PHASE5_PROPERTY]: " + MARKER_FUNCTION + "(first),",
  "    text: PHASE5_TEXT,",
  "    number: PHASE5_NUMBER,",
  "    closure: [first, second]",
  "  };",
  "};",
  "exports.inspectKey = function inspectKey() { return process.env[" + JSON.stringify(KEY_ENV) + "]; };",
].join("\n");

function runNode(args, options = {}) {
  const { env: extraEnv, ...spawnOptions } = options;
  return spawnSync(process.execPath, args, {
    cwd: options.cwd || ROOT,
    encoding: "utf8",
    timeout: options.timeout || 30000,
    ...spawnOptions,
    env: {
      ...process.env,
      JSCLOAK_SUPPRESS_FALLBACK_WARNING: "1",
      ...(extraEnv || {}),
    },
  });
}

function instrumentBackendProbe(source) {
  return [
    "function __jsc_backend_probe_factory() {",
    "  return function __jsc_backend_probe() { return 7; };",
    "}",
    "const __jsc_backend_probe = __jsc_backend_probe_factory();",
    "const __jsc_original_console_log = console.log;",
    "console.log = function(value) {",
    "  const probeSource = __jsc_backend_probe.toString();",
    "  const backend = probeSource.indexOf('[native code]') >= 0",
    "    ? 'native'",
    "    : probeSource.indexOf('_jsc_fn') >= 0 ? 'fallback' : 'wasm';",
    "  __jsc_original_console_log(JSON.stringify({ __jsc_backend: backend, payload: JSON.parse(value) }));",
    "};",
    source,
  ].join("\n");
}

function buildBundle(dir, name, options = {}) {
  const input = path.join(dir, name + ".js");
  const output = path.join(dir, name + "_protected.js");
  fs.writeFileSync(input, instrumentBackendProbe(SOURCE), "utf8");

  const args = [
    CLI, input, "-o", output,
    "--profile", options.profile || (options.nativeOnly ? "native" : "portable"),
    "--vm-hardening", "standard",
    "--anti-debug-policy", options.nativeOnly ? "enforce" : "observe",
    // These tests inspect payload-key declarations directly; loader obfuscation
    // has dedicated coverage in tests/loader-obfuscator.test.cjs.
    "--loader-obfuscation", "off",
  ];
  if (options.noWasm) args.push("--no-wasm");
  if (options.keyed) {
    const precheck = path.join(dir, name + "_precheck.js");
    fs.writeFileSync(
      precheck,
      "module.exports = function() { return process.env[" + JSON.stringify(GATE_ENV) + "]; };",
      "utf8"
    );
    args.push(
      "--legacy-key-proof",
      "--legacy-key-env", KEY_ENV,
      "--precheck", precheck,
      "--precheck-expected", GATE
    );
  }
  args.push("-q");

  const result = runNode(args, {
    cwd: dir,
    timeout: 120000,
    env: options.keyed ? { JSCLOAK_BUILD_LEGACY_KEY: KEY } : {},
  });
  assert.equal(result.status, 0, name + " build failed:\n" + result.stderr + "\n" + result.stdout);
  assert.ok(fs.existsSync(output), name + " output was not created");
  return { name, input, output, source: fs.readFileSync(output, "utf8"), bytes: fs.statSync(output).size };
}

function extractPayloadExpression(bundle, name) {
  const declaration = new RegExp("\\bvar\\s+" + name + "\\s*=\\s*");
  const match = declaration.exec(bundle);
  assert.ok(match, "missing embedded payload declaration: " + name);
  const expressionStart = match.index + match[0].length;
  const end = bundle.indexOf(";", expressionStart);
  assert.notEqual(end, -1, "unterminated embedded payload declaration: " + name);
  return vm.runInNewContext(bundle.slice(expressionStart, end), Object.create(null), { timeout: 1000 });
}

function extractBase64(bundle, name) {
  const pattern = new RegExp("\\bvar\\s+" + name + "\\s*=\\s*Buffer\\.from\\(\"([A-Za-z0-9+/=]*)\"\\s*,\\s*\"base64\"\\s*\\);");
  const match = bundle.match(pattern);
  assert.ok(match, "missing embedded base64 declaration: " + name);
  return Buffer.from(match[1], "base64");
}

function decryptEmbedded(bundle, suffix) {
  const encoded = extractPayloadExpression(bundle, "_D_" + suffix);
  const key = extractBase64(bundle, "_K_" + suffix);
  const inverse = extractBase64(bundle, "_I_" + suffix);
  return decryptPayload(encoded, key, inverse);
}

function decryptKeyedFallback(bundle) {
  const encoded = extractPayloadExpression(bundle, "_D_F");
  const baseKey = extractBase64(bundle, "_K_F");
  const inverse = extractBase64(bundle, "_I_F");
  const userHash = crypto.createHash("sha256").update("jsc_uk:" + KEY, "utf8").digest();
  const precheckHash = crypto.createHash("sha256").update("jsc_pc:" + GATE, "utf8").digest();
  const derivedKey = crypto.createHash("sha256").update(baseKey).update(userHash).update(precheckHash).digest();
  return decryptPayload(encoded, derivedKey, inverse);
}

function extractOpcodeTable(bundle) {
  const match = bundle.match(/\bvar\s+_opcodeSchema\s*=\s*new Uint8Array\((\[[\s\S]*?\])\);/);
  assert.ok(match, "fallback interpreter numeric opcode schema was not found");
  return { schema: new Uint8Array(JSON.parse(match[1])) };
}

function runtimeEnv(overrides = {}) {
  const env = { ...process.env };
  env[KEY_ENV] = KEY;
  env[GATE_ENV] = GATE;
  for (const [name, value] of Object.entries(overrides)) {
    if (value === null) delete env[name];
    else env[name] = value;
  }
  return env;
}

function runBundle(bundle, selection = {}, overrides = {}) {
  const script = [
    "const mod = require(" + JSON.stringify(bundle) + ");",
    "const value = { result: mod.inspect() };",
    "if (typeof mod.inspectKey === 'function') value.runtimeKey = mod.inspectKey();",
    "console.log(JSON.stringify(value));",
  ].join("\n");
  return runNode(["-e", script], {
    cwd: path.dirname(bundle),
    env: runtimeEnv({ ...selection, ...overrides }),
    timeout: 30000,
  });
}

function parseBackendRun(result, label, expectedBackend) {
  assert.equal(result.status, 0, label + " failed:\n" + result.stderr + "\n" + result.stdout);
  const unexpectedStderr = result.stderr
    .split("\\n")
    .filter((line) => line && !line.startsWith("[jscloak] Notice: anti-debug observation is native-tier only"));
  assert.deepEqual(unexpectedStderr, [], label + " emitted unexpected stderr");
  let value;
  try {
    value = JSON.parse(result.stdout.trim());
  } catch (error) {
    assert.fail(label + " did not emit JSON: " + error.message + "\n" + result.stdout);
  }
  assert.equal(value.__jsc_backend, expectedBackend, label + " selected the wrong backend");
  return value.payload;
}

function compileVm(seed) {
  const rng = createRng(seed);
  const module = {
    id: 0,
    filePath: path.join(ROOT, "phase5-variation-fixture.js"),
    relPath: "phase5-variation-fixture.js",
    renamedSource: SOURCE,
    loweredSource: SOURCE,
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  return compileBundleToVM([module], { rng });
}

function commandExists(command) {
  const result = spawnSync("sh", ["-lc", "command -v " + command], { encoding: "utf8" });
  return result.status === 0;
}

const EXPECTED = {
  [MARKER_PROPERTY]: MARKER_TEXT + ":" + (MARKER_NUMBER + 1),
  text: MARKER_TEXT,
  number: MARKER_NUMBER,
  closure: [MARKER_NUMBER + 1, MARKER_NUMBER + 2],
};

test("[PHASE-5] protection-strength evidence assessment", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase5_"));
  try {
    const hybrid = buildBundle(dir, "phase5_hybrid");
    const noWasm = buildBundle(dir, "phase5_no_wasm", { noWasm: true });
    const nativeOnly = buildBundle(dir, "phase5_native_only", { nativeOnly: true });
    const keyedHybrid = buildBundle(dir, "phase5_keyed_hybrid", { keyed: true });

    if (process.env.JSCLOAK_PHASE5_METRICS === "1") {
      const metrics = {};
      for (const artifact of [hybrid, noWasm, nativeOnly, keyedHybrid]) {
        metrics[artifact.name] = {
          launcherBytes: artifact.bytes,
          nativePayloadBytes: decryptEmbedded(artifact.source, "N").length,
          wasmPayloadBytes: /\bvar\s+_D_W\s*=/.test(artifact.source)
            ? (extractPayloadExpression(artifact.source, "_D_W") ? decryptEmbedded(artifact.source, "W").length : 0)
            : 0,
          fallbackPayloadBytes: !artifact.name.includes("keyed") && /\bvar\s+_D_F\s*=/.test(artifact.source)
            ? (extractPayloadExpression(artifact.source, "_D_F") ? decryptEmbedded(artifact.source, "F").length : 0)
            : null,
        };
      }
      process.stdout.write("PHASE5_METRICS=" + JSON.stringify(metrics) + "\n");
    }

    await t.test("[PHASE-5][PROTECT-01] hybrid, no-WASM, and native-only artifacts contain only their declared payload tiers", () => {
      const hybridMeta = JSON.parse(decryptEmbedded(hybrid.source, "M").toString("utf8"));
      const noWasmMeta = JSON.parse(decryptEmbedded(noWasm.source, "M").toString("utf8"));
      const nativeMeta = JSON.parse(decryptEmbedded(nativeOnly.source, "M").toString("utf8"));

      assert.equal(hybridMeta.profile, "portable");
      assert.equal(hybridMeta.nativeOnly, false);
      assert.ok(extractPayloadExpression(hybrid.source, "_D_N").length > 0);
      assert.ok(extractPayloadExpression(hybrid.source, "_D_W").length > 0);
      assert.ok(extractPayloadExpression(hybrid.source, "_D_F").length > 0);

      assert.equal(noWasmMeta.profile, "portable");
      assert.equal(noWasmMeta.nativeOnly, false);
      assert.ok(extractPayloadExpression(noWasm.source, "_D_N").length > 0);
      assert.equal(extractPayloadExpression(noWasm.source, "_D_W"), "");
      assert.ok(extractPayloadExpression(noWasm.source, "_D_F").length > 0);

      assert.equal(nativeMeta.profile, "native");
      assert.equal(nativeMeta.nativeOnly, true);
      assert.ok(extractPayloadExpression(nativeOnly.source, "_D_N").length > 0);
      assert.doesNotMatch(nativeOnly.source, /\b_D_W\b|\b_D_F\b/);
      assert.doesNotMatch(nativeOnly.source, /new Function\s*\(/);
      assert.doesNotMatch(nativeOnly.source, /\bbuildJsVmSource\b/);

      const expected = EXPECTED;
      const hybridRuns = [
        [ {}, "native" ],
        [ { JSCLOAK_FORCE_WASM: "1" }, "wasm" ],
        [ { JSCLOAK_FALLBACK: "1" }, "fallback" ],
      ];
      for (const [selection, backend] of hybridRuns) {
        const observed = parseBackendRun(runBundle(hybrid.output, selection), "hybrid " + backend, backend);
        assert.deepEqual(observed.result, expected);
      }

      const noWasmNative = parseBackendRun(runBundle(noWasm.output), "no-WASM native", "native");
      assert.deepEqual(noWasmNative.result, expected);
      const noWasmFallback = parseBackendRun(
        runBundle(noWasm.output, { JSCLOAK_FORCE_WASM: "1" }),
        "no-WASM forced-WASM downgrade",
        "fallback"
      );
      assert.deepEqual(noWasmFallback.result, expected);

      const nativeResult = parseBackendRun(runBundle(nativeOnly.output), "native-only", "native");
      assert.deepEqual(nativeResult.result, expected);
      const forcedFallback = runBundle(nativeOnly.output, { JSCLOAK_FALLBACK: "1" });
      assert.notEqual(forcedFallback.status, 0, "native-only must fail when fallback is requested");
    });

    await t.test("[PHASE-5][PROTECT-02] plaintext scans and reversible fallback extraction distinguish obscured text from recoverable structure", () => {
      for (const artifact of [hybrid, noWasm, nativeOnly]) {
        for (const marker of [MARKER_TEXT, String(MARKER_NUMBER), MARKER_PROPERTY, MARKER_FUNCTION]) {
          assert.equal(artifact.source.includes(marker), false, artifact.name + " exposed plaintext marker " + marker);
        }
      }

      const fallbackObject = JSON.parse(decryptEmbedded(hybrid.source, "F").toString("utf8"));
      assert.equal(Object.hasOwn(fallbackObject, "astSources"), false);
      assert.ok(fallbackObject.vmImageB64.length > 0);
      assert.doesNotMatch(hybrid.source, /new Function\s*\(/);

      const opcodeTable = extractOpcodeTable(hybrid.source);
      assert.equal(opcodeTable.schema.length, 256);
      assert.ok(opcodeTable.schema.some((kind) => (kind & 0x0f) !== 0));
      assert.doesNotMatch(hybrid.source, /byteNames|GET_GLOBAL|SET_GLOBAL/);

      const vmImage = Buffer.from(fallbackObject.vmImageB64, "base64");
      const parsedImage = parseVmImageRuntime(vmImage, opcodeTable.schema);
      const constants = parsedImage.constantRecords.map((constant) => constant.value);
      assert.ok(constants.includes(MARKER_TEXT), "recovered VM constants omitted synthetic string marker");
      assert.ok(constants.includes(MARKER_NUMBER), "recovered VM constants omitted synthetic numeric marker");
      assert.ok(constants.includes(MARKER_PROPERTY), "recovered VM constants omitted property marker");

      const nativeBytes = decryptEmbedded(hybrid.source, "N");
      const nativeOnlyBytes = decryptEmbedded(nativeOnly.source, "N");
      const extractedNative = path.join(dir, "phase5_extracted.node");
      const extractedNativeOnly = path.join(dir, "phase5_native_only_extracted.node");
      fs.writeFileSync(extractedNative, nativeBytes);
      fs.writeFileSync(extractedNativeOnly, nativeOnlyBytes);

      if (process.platform === "linux") {
        assert.deepEqual(nativeBytes.subarray(0, 4), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
        assert.deepEqual(nativeOnlyBytes.subarray(0, 4), Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
      } else if (process.platform === "darwin") {
        assert.deepEqual(nativeBytes.subarray(0, 4), Buffer.from([0xcf, 0xfa, 0xed, 0xfe]));
        assert.deepEqual(nativeOnlyBytes.subarray(0, 4), Buffer.from([0xcf, 0xfa, 0xed, 0xfe]));
      } else if (process.platform === "win32") {
        assert.equal(nativeBytes.subarray(0, 2).toString("ascii"), "MZ");
        assert.equal(nativeOnlyBytes.subarray(0, 2).toString("ascii"), "MZ");
      }

      const strings = execFileSync("strings", ["-a", "-n", "6", extractedNative], { encoding: "utf8" });
      for (const marker of [MARKER_TEXT, MARKER_PROPERTY, MARKER_FUNCTION]) {
        assert.equal(strings.includes(marker), false, "raw native add-on exposed marker " + marker);
      }

      let exportedSymbols = [];
      if (process.platform === "linux" || process.platform === "darwin") {
        const nmArgs = process.platform === "darwin"
          ? ["-gU", extractedNative]
          : ["-D", "--defined-only", extractedNative];
        const dynamicSymbols = execFileSync("nm", nmArgs, { encoding: "utf8" });
        exportedSymbols = dynamicSymbols.trim().split("\n").filter(Boolean)
          .map((line) => line.trim().split(/\s+/).pop().replace(/^_/, "")).sort();
        assert.ok(exportedSymbols.length > 0, "native add-on has no externally visible module symbols");
        assert.ok(
          exportedSymbols.every((symbol) =>
            symbol.startsWith("napi_register_module") || symbol.startsWith("node_api_")
          ),
          "unexpected native add-on exports: " + exportedSymbols.join(", ")
        );
        if (process.env.JSCLOAK_PHASE5_METRICS === "1") {
          process.stdout.write("PHASE5_DYNSYM=" + JSON.stringify(exportedSymbols) + "\n");
        }
      } else if (process.platform === "win32") {
        const loaded = spawnSync(process.execPath, ["-e",
          "const m={exports:{}};process.dlopen(m," + JSON.stringify(extractedNative) + ");"
        ], { encoding: "utf8", timeout: 15000 });
        assert.equal(loaded.status, 0, "Windows PE addon failed to load: " + loaded.stderr);
      }

      if (process.platform === "linux") {
        const dynamic = execFileSync("readelf", ["-d", extractedNative], { encoding: "utf8" });
        const sections = execFileSync("readelf", ["-S", extractedNative], { encoding: "utf8" });
        assert.match(sections, /\.rodata/);
        assert.match(dynamic, /NEEDED/);
      }

      if (process.platform === "linux" || process.platform === "darwin") {
        const nativeOnlyArgs = process.platform === "darwin"
          ? ["-gU", extractedNativeOnly]
          : ["-D", "--defined-only", extractedNativeOnly];
        const nativeOnlyDynamicSymbols = execFileSync("nm", nativeOnlyArgs, { encoding: "utf8" });
        const nativeOnlyExports = nativeOnlyDynamicSymbols.trim().split("\n").filter(Boolean)
          .map((line) => line.trim().split(/\s+/).pop().replace(/^_/, "")).sort();
        assert.ok(nativeOnlyExports.length > 0, "native-only addon has no externally visible symbols");
        assert.ok(nativeOnlyExports.every((symbol) =>
          symbol.startsWith("napi_register_module") || symbol.startsWith("node_api_")
        ));
      }

      const nativeOnlyStrings = execFileSync("strings", ["-a", "-n", "6", extractedNativeOnly], { encoding: "utf8" });
      for (const marker of [MARKER_TEXT, MARKER_PROPERTY, MARKER_FUNCTION]) {
        assert.equal(nativeOnlyStrings.includes(marker), false, "native-only add-on exposed marker " + marker);
      }

      // The wrapper transform is reversible because its key and inverse substitution table
      // are distributed beside the corresponding payload. This is obfuscation at rest,
      // not an independent cryptographic secrecy boundary.
      assert.ok(extractBase64(hybrid.source, "_K_F").length === 32);
      assert.ok(extractBase64(hybrid.source, "_I_F").length === 256);
      assert.ok(extractBase64(hybrid.source, "_K_N").length === 32);
      assert.ok(extractBase64(hybrid.source, "_I_N").length === 256);
    });

    await t.test("[PHASE-5][PROTECT-03] runtime key and precheck inputs are bound, omitted from plaintext artifacts, and process-visible", () => {
      const meta = JSON.parse(decryptEmbedded(keyedHybrid.source, "M").toString("utf8"));
      assert.equal(meta.hasKeyCheck, true);
      assert.equal(meta.keyEnv, KEY_ENV);
      assert.equal(meta.hasPrecheck, true);
      assert.equal(keyedHybrid.source.includes(KEY), false);
      assert.equal(keyedHybrid.source.includes(GATE), false);
      assert.throws(() => decryptEmbedded(keyedHybrid.source, "F"), /E0/, "the colocated fallback key alone must not decode the keyed fallback");
      const keyedFallback = JSON.parse(decryptKeyedFallback(keyedHybrid.source).toString("utf8"));
      assert.ok(keyedFallback.vmImageB64.length > 0, "runtime key + precheck-derived transform should decode the keyed fallback");

      for (const [selection, backend] of [
        [ {}, "native" ],
        [ { JSCLOAK_FORCE_WASM: "1" }, "wasm" ],
        [ { JSCLOAK_FALLBACK: "1" }, "fallback" ],
      ]) {
        const valid = parseBackendRun(runBundle(keyedHybrid.output, selection), "keyed " + backend, backend);
        assert.deepEqual(valid.result, EXPECTED);
        assert.equal(valid.runtimeKey, KEY, "same-process code can read the runtime environment key");

        const missingKey = runBundle(keyedHybrid.output, selection, { [KEY_ENV]: null });
        assert.notEqual(missingKey.status, 0, backend + " accepted a missing runtime key");

        const wrongKey = runBundle(keyedHybrid.output, selection, { [KEY_ENV]: "WRONG_PHASE5_KEY" });
        assert.notEqual(wrongKey.status, 0, backend + " accepted an incorrect runtime key");

        const wrongGate = runBundle(keyedHybrid.output, selection, { [GATE_ENV]: "WRONG_PHASE5_GATE" });
        assert.notEqual(wrongGate.status, 0, backend + " accepted an incorrect precheck result");
      }
    });

    await t.test("[PHASE-5][PROTECT-04] opcode tables and wrapper parameters vary by seed and repeat under a fixed seed", () => {
      const a = compileVm(0x5a17n);
      const b = compileVm(0x5a17n);
      const c = compileVm(0x5a18n);

      assert.deepEqual(a.opcodes.nameToByte, b.opcodes.nameToByte);
      assert.deepEqual(a.vmImage, b.vmImage);
      assert.notDeepEqual(a.opcodes.nameToByte, c.opcodes.nameToByte);
      assert.notDeepEqual(a.vmImage, c.vmImage);

      const aParams = makeCipherParams(createRng(0x5a17n));
      const bParams = makeCipherParams(createRng(0x5a17n));
      const cParams = makeCipherParams(createRng(0x5a18n));
      assert.deepEqual(aParams.key, bParams.key);
      assert.deepEqual(aParams.sbox, bParams.sbox);
      assert.notDeepEqual(aParams.key, cParams.key);
      assert.notDeepEqual(aParams.sbox, cParams.sbox);
    });

    await t.test("[PHASE-5][PROTECT-05] anti-debug clean-host, benign-preload false-positive, and backend-scope matrix", (subtest) => {
      if (process.platform !== "linux") {
        subtest.skip("This integration exercises Linux LD_PRELOAD and ptrace semantics; other platform probe coverage is tracked separately.");
        return;
      }
      const gcc = spawnSync("gcc", [
        "-shared", "-fPIC", "-x", "c", "-o", path.join(dir, "libphase5_noop.so"), "-"
      ], {
        input: "void jsc_phase5_noop(void) {}\n",
        encoding: "utf8",
        timeout: 15000,
      });
      assert.equal(gcc.status, 0, "could not compile benign LD_PRELOAD control: " + gcc.stderr);
      const benignPreload = path.join(dir, "libphase5_noop.so");
      assert.ok(fs.existsSync(benignPreload));

      const nativeBlocked = runBundle(nativeOnly.output, {}, { LD_PRELOAD: benignPreload });
      assert.notEqual(nativeBlocked.status, 0, "native-only anti-debug accepted a benign LD_PRELOAD library");

      // Phase 8 gives portable builds observe-only semantics. The native tier
      // records the benign preload signal but does not reject or alter the VM key.
      const portableObserved = parseBackendRun(
        runBundle(hybrid.output, {}, { LD_PRELOAD: benignPreload }),
        "portable native observe with benign LD_PRELOAD",
        "native"
      );
      assert.deepEqual(portableObserved.result, EXPECTED);

      const wasmUnderPreloadRun = runBundle(
        hybrid.output,
        { JSCLOAK_FORCE_WASM: "1" },
        { LD_PRELOAD: benignPreload }
      );
      const wasmUnderPreload = parseBackendRun(
        wasmUnderPreloadRun,
        "WASM with benign LD_PRELOAD",
        "wasm"
      );
      assert.deepEqual(wasmUnderPreload.result, EXPECTED);
      assert.match(wasmUnderPreloadRun.stderr, /native-tier only/);

      const fallbackUnderPreloadRun = runBundle(
        hybrid.output,
        { JSCLOAK_FALLBACK: "1" },
        { LD_PRELOAD: benignPreload }
      );
      const fallbackUnderPreload = parseBackendRun(
        fallbackUnderPreloadRun,
        "fallback with benign LD_PRELOAD",
        "fallback"
      );
      assert.deepEqual(fallbackUnderPreload.result, EXPECTED);
      assert.match(fallbackUnderPreloadRun.stderr, /native-tier only/);

      if (commandExists("gdb")) {
        const traced = spawnSync("gdb", [
          "--batch", "--quiet", "--return-child-result",
          "-ex", "run",
          "--args", process.execPath, nativeOnly.output
        ], {
          cwd: dir,
          env: runtimeEnv(),
          encoding: "utf8",
          timeout: 30000,
        });
        const transcript = (traced.stdout || "") + "\n" + (traced.stderr || "");
        const ptraceUnavailable = /Operation not permitted|ptrace.*not permitted|Could not trace|not supported/i.test(transcript);
        if (process.env.JSCLOAK_PHASE5_METRICS === "1") {
          process.stdout.write("PHASE5_GDB=" + JSON.stringify({ status: traced.status, ptraceUnavailable, transcript: transcript.slice(-1200) }) + "\n");
        }
        if (!ptraceUnavailable) {
          assert.notEqual(traced.status, 0, "native-only anti-debug unexpectedly succeeded under GDB");
          assert.match(transcript, /E0|exited with code [1-9]/i, "GDB run did not show a detected traced execution");
        }
      }
    });

    await t.test("[PHASE-5][PROTECT-06] security claims are traceable and absolute protection language is removed", () => {
      const security = fs.readFileSync(path.join(ROOT, "docs", "SECURITY.md"), "utf8");
      const roadmap = fs.readFileSync(path.join(ROOT, "docs", "DEVELOPMENT_ROADMAP.md"), "utf8");
      assert.match(security, /client-side code protection is not a security boundary/i);
      assert.match(security, /src\/native_compiler\.js/);
      assert.match(security, /src\/runtime\/anti_debug\.js/);
      assert.match(security, /src\/runtime\/vm_hardening\.js/);
      assert.match(security, /src\/vm_image\.js/);
      assert.match(security, /tests\/vm-conformance\/phase5\.test\.cjs/);
      assert.match(security, /DEVELOPMENT_ROADMAP\.md/);
      for (const id of ["PROTECT-01", "PROTECT-02", "PROTECT-03", "PROTECT-04", "PROTECT-05"]) {
        assert.ok(roadmap.includes(id), `missing roadmap evidence for ${id}`);
      }
      assert.doesNotMatch(security, /PHASE5_PROTECTION_ASSESSMENT\.md/i);
      assert.doesNotMatch(security, /Zero plaintext user strings/i);
      assert.doesNotMatch(security, /Blocked on user code/i);
      assert.doesNotMatch(security, /portable integrity checks run across Node, Bun/i);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
