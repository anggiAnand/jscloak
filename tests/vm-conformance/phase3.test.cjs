"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { createRng } = require("../../src/ast_obf");
const { compileBundleToVM } = require("../../src/vm_compiler");
const {
  compileNativeNodeAddon,
  compileWasmModule,
} = require("../../src/native_compiler");
const {
  createWasmImportMap,
  buildWasmCSource,
  buildWasmBridgeSource,
} = require("../../src/runtime/vm_wasm_tpl");
const { buildNativeCSource } = require("../../src/runtime/vm_core_tpl");
const { buildJsVmSource } = require("../../src/runtime/vm_fallback");
const { finalizeJavaScriptArtifact } = require("../../src/runtime/finalizer");
const { encryptPayload, decryptPayload, makeCipherParams } = require("../../src/packager");
const {
  createVmOpcodeSchema,
  parseVmImage,
  parseVmImageRuntime,
  serializeVmImage,
} = require("../../src/vm_image");

const ROOT = path.resolve(__dirname, "../..");
const CLI = path.join(ROOT, "jscloak.js");
const PROOF = Buffer.alloc(32, 0x5a);

const SOURCE = `
const values = [void 0, null, false, true, 1.25, "﻿phase-three-string", 12n];
function add(x) {
  if (x > 1) return x + 2;
  return x - 1;
}
function make(x) {
  return function(y) { return x + y; };
}
exports.result = {
  values: values,
  add: add(4),
  closure: make(5)(2)
};
`;

function runNode(args, opts = {}) {
  return spawnSync(process.execPath, args, {
    cwd: opts.cwd || ROOT,
    encoding: "utf8",
    timeout: opts.timeout || 30000,
    ...opts,
  });
}

function compileFixture(seed = 12345) {
  const rng = createRng(seed);
  const module = {
    id: 0,
    filePath: path.join(ROOT, ".phase3-fixture.js"),
    relPath: "phase3-fixture.js",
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

function u16(value) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(value >>> 0, 0);
  return b;
}

function u32(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  return b;
}

function makeRawImage(constants, functions) {
  const parts = [u32(constants.length)];
  for (const c of constants) {
    parts.push(Buffer.from([c.tag]));
    if (c.tag === 4) {
      const n = Buffer.alloc(8);
      n.writeDoubleLE(c.value, 0);
      parts.push(n);
    } else if (c.tag === 5 || c.tag === 6) {
      const bytes = Buffer.from(String(c.value), "utf8");
      parts.push(u32(bytes.length), bytes);
    }
  }
  parts.push(u32(functions.length));
  for (const fn of functions) {
    const code = Buffer.from(fn.code);
    parts.push(u16(fn.numParams), u16(fn.numLocals), u32(fn.codeLength ?? code.length), code);
  }
  return Buffer.concat(parts);
}

function makeSingleFunctionImage(code, options = {}) {
  return makeRawImage(
    options.constants || [{ tag: 1, value: null }],
    [{
      numParams: options.numParams || 0,
      numLocals: options.numLocals || 0,
      code,
      codeLength: options.codeLength,
    }]
  );
}

function unusedOpcodeByte(opcodes) {
  const used = new Set(Object.values(opcodes.nameToByte));
  for (let i = 0; i < 256; i++) if (!used.has(i)) return i;
  throw new Error("No spare opcode byte");
}

function makeMalformedImages(opcodes) {
  const ret = Buffer.from([opcodes.nameToByte.RET]);
  const valid = makeSingleFunctionImage(ret);
  const unknown = unusedOpcodeByte(opcodes);
  const constOp = opcodes.nameToByte.CONST;
  const getLoc = opcodes.nameToByte.GET_LOC;
  const closure = opcodes.nameToByte.CLOSURE;
  const jmp = opcodes.nameToByte.JMP;
  const getUp = opcodes.nameToByte.GET_UP;

  return [
    ["short-header", Buffer.from([1, 2, 3])],
    ["huge-constant-count", u32(0xffffffff)],
    ["invalid-constant-tag", makeRawImage([{ tag: 0x7f }], [])],
    ["truncated-number", Buffer.concat([u32(1), Buffer.from([4]), Buffer.from([1, 2, 3])])],
    ["oversized-string-length", Buffer.concat([u32(1), Buffer.from([5]), u32(0xffffffff)])],
    ["huge-function-count", Buffer.concat([u32(0), u32(0xffffffff)])],
    ["params-exceed-locals", makeSingleFunctionImage(ret, { numParams: 2, numLocals: 1 })],
    ["truncated-function-code", makeSingleFunctionImage(ret, { codeLength: 32 })],
    ["trailing-data", Buffer.concat([valid, Buffer.from([0])])],
    ["unknown-opcode", makeSingleFunctionImage(Buffer.from([unknown]))],
    ["truncated-u16-operand", makeSingleFunctionImage(Buffer.from([constOp]))],
    ["constant-index-out-of-range", makeSingleFunctionImage(Buffer.from([constOp, 0xff, 0xff, opcodes.nameToByte.RET]))],
    ["local-slot-out-of-range", makeSingleFunctionImage(Buffer.from([getLoc, 0, 0, opcodes.nameToByte.RET]))],
    ["closure-function-out-of-range", makeSingleFunctionImage(Buffer.from([closure, 1, 0, opcodes.nameToByte.RET]))],
    ["jump-out-of-range", makeSingleFunctionImage(Buffer.from([jmp, 1, 0, 0, 0]))],
    ["jump-into-operand", makeSingleFunctionImage(Buffer.from([jmp, 0xfd, 0xff, 0xff, 0xff]))],
    ["zero-up-depth", makeSingleFunctionImage(Buffer.from([getUp, 0, 0, 0, 0, opcodes.nameToByte.RET]), { numLocals: 1 })],
  ];
}

function getFunctionEntry(vmResult) {
  const entry = vmResult.modules[0] && vmResult.modules[0].vmEntryFnId;
  assert.equal(Number.isInteger(entry), true, "fixture module must have a VM entry function");
  return entry;
}

function runModuleEntry(runFn, entryId, cwd) {
  const exports = {};
  const module = { exports };
  runFn(entryId, exports, [exports, () => {}, module, "phase3-fixture.js", cwd]);
  return exports.result;
}

test("[PHASE-3][IMAGE-01] VM image format parses, preserves all constant tags, and round-trips byte-for-byte", () => {
  const vm = compileFixture();
  const parsed = parseVmImage(vm.vmImage, vm.opcodes);
  const serialized = serializeVmImage(parsed);

  assert.equal(parsed.functionCount, vm.numFunctions);
  assert.equal(parsed.constantCount, vm.numConstants);
  assert.deepEqual(
    [...new Set(parsed.constants.map((constant) => constant.tag))].sort((a, b) => a - b),
    [0, 1, 2, 3, 4, 5, 6]
  );
  assert.equal(parsed.functions.every((fn) => fn.numParams <= fn.numLocals), true);
  assert.deepEqual(serialized, vm.vmImage);
  assert.equal(parsed.byteLength, vm.vmImage.length);
  assert.equal(parsed.version, vm.vmDiversification.formatVersion, "the image version matches the selected bytecode transformations");
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "magic"), false);
  assert.deepEqual(parseVmImage(vm.vmImage, vm.opcodes), parsed);

  // The smallest supported raw image has zero constants and zero functions.
  const minimalImage = makeRawImage([], []);
  const minimalParsed = parseVmImage(minimalImage, vm.opcodes);
  assert.equal(minimalParsed.version, 1, "legacy unversioned images are read as V1");
  assert.equal(minimalParsed.constantCount, 0);
  assert.equal(minimalParsed.functionCount, 0);
  assert.deepEqual(serializeVmImage(minimalParsed), minimalImage);

  // The compiler emits V2 with a format marker; legacy V1 images remain readable.
  const nativeC = buildNativeCSource(
    vm.vmImage,
    vm.opcodes,
    createRng(13001),
    { vmHardening: "standard", externalProof: PROOF }
  );
  assert.ok(nativeC.includes("magic != exp_magic || rlen != exp_raw_len"));
  assert.ok(nativeC.includes("crc != exp_crc || got_crc != exp_crc"));

  const wasmC = buildWasmCSource(
    vm.vmImage,
    vm.opcodes,
    createRng(13002),
    { externalProof: PROOF }
  );
  assert.ok(wasmC.includes("got_m != exp_mm || got_l != exp_ml"));
  assert.ok(wasmC.includes("got_c != exp_mc || jsc_crc32"));
});

test("[PHASE-3][IMAGE-02/03/04] malformed headers, records, tags, operands, opcodes, and branches reject with opaque errors", () => {
  const vm = compileFixture();
  const valid = parseVmImage(vm.vmImage, vm.opcodes);
  assert.equal(valid.functionCount > 1, true);
  assert.doesNotThrow(() => parseVmImage(vm.vmImage, vm.opcodes));

  for (const [name, image] of makeMalformedImages(vm.opcodes)) {
    assert.throws(
      () => parseVmImage(image, vm.opcodes),
      (error) => error instanceof Error && error.message === "E0",
      name
    );
  }

  // Corrupt a real compiler-emitted constant operand and a real function boundary.
  const badReference = Buffer.from(vm.vmImage);
  const codeStart = valid.functionsOffset + 8;
  const constantOpcode = vm.opcodes.nameToByte.CONST;
  const index = badReference.indexOf(Buffer.from([constantOpcode]), codeStart);
  assert.notEqual(index, -1);
  badReference.writeUInt16LE(0xffff, index + 1);
  assert.throws(() => parseVmImage(badReference, vm.opcodes), /E0/);

  const truncated = vm.vmImage.subarray(0, vm.vmImage.length - 1);
  assert.throws(() => parseVmImage(truncated, vm.opcodes), /E0/);
});

test("[PHASE-3][IMAGE-03/04] native, WASM, and fallback readers reject malformed images before dispatch", () => {
  const validVm = compileFixture();
  const entryId = getFunctionEntry(validVm);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase3_runtime_"));
  try {
    const validNative = compileNativeNodeAddon(
      validVm.vmImage,
      validVm.opcodes,
      createRng(3001),
      { vmHardening: "standard", externalProof: PROOF }
    );
    const nativeFile = path.join(dir, "valid.node");
    fs.writeFileSync(nativeFile, validNative.nodeBytes);
    const nativeScript = `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(nativeFile)});
      const run = m.exports({ console }, Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex"));
      const exports = {};
      run(${entryId}, exports, [exports, () => {}, { exports }, "phase3-fixture.js", "."]);
      console.log(JSON.stringify({
        ok: true,
        add: exports.result.add,
        closure: exports.result.closure,
        valuesLength: exports.result.values.length
      }));
    `;
    const nativeRun = runNode(["-e", nativeScript], { cwd: dir });
    assert.equal(nativeRun.status, 0, nativeRun.stderr);
    assert.deepEqual(JSON.parse(nativeRun.stdout), {
      ok: true,
      add: 6,
      closure: 7,
      valuesLength: 7,
    });

    const validWasm = compileWasmModule(
      validVm.vmImage,
      validVm.opcodes,
      createRng(3002),
      { externalProof: PROOF }
    );
    const bridgeName = "createPhase3Wasm";
    const bridge = buildWasmBridgeSource(bridgeName, validWasm.importMap);
    const makeWasm = new Function(bridge + "\nreturn " + bridgeName + ";")();
    const wasmRun = makeWasm(validWasm.wasmBytes, { console }, PROOF);
    assert.equal(typeof wasmRun, "function");
    const wasmResult = runModuleEntry(wasmRun, entryId, dir);
    assert.deepEqual(wasmResult.values, [undefined, null, false, true, 1.25, "﻿phase-three-string", 12n]);
    assert.equal(wasmResult.add, 6);
    assert.equal(wasmResult.closure, 7);

    const fallbackSource = buildJsVmSource(validVm.opcodes, "createPhase3Fallback");
    const makeFallback = new Function(fallbackSource + "\nreturn createPhase3Fallback;")();
    const fallbackRun = makeFallback(validVm.vmImage, { console });
    const fallbackResult = runModuleEntry(fallbackRun, entryId, dir);
    assert.equal(fallbackResult.add, 6);
    assert.equal(fallbackResult.closure, 7);

    const malformed = makeMalformedImages(validVm.opcodes).filter(([name]) =>
      [
        "huge-constant-count",
        "invalid-constant-tag",
        "truncated-number",
        "oversized-string-length",
        "params-exceed-locals",
        "truncated-function-code",
        "constant-index-out-of-range",
        "unknown-opcode",
        "jump-into-operand",
      ].includes(name)
    );
    for (let i = 0; i < malformed.length; i++) {
      const [name, image] = malformed[i];
      const native = compileNativeNodeAddon(
        image,
        validVm.opcodes,
        createRng(4000 + i),
        { vmHardening: "standard", externalProof: PROOF }
      );
      const nativePath = path.join(dir, "bad_" + i + ".node");
      fs.writeFileSync(nativePath, native.nodeBytes);
      const invalidNativeScript = `
        const m = { exports: {} };
        process.dlopen(m, ${JSON.stringify(nativePath)});
        try {
          m.exports({ console }, Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex"));
          console.log("UNEXPECTED_SUCCESS");
          process.exitCode = 2;
        } catch (e) {
          console.log(JSON.stringify({ code: e.code, message: e.message }));
        }
      `;
      const failedNative = runNode(["-e", invalidNativeScript], { cwd: dir });
      assert.equal(failedNative.status, 0, "[" + name + "] native did not reject cleanly: " + failedNative.stderr);
      assert.deepEqual(JSON.parse(failedNative.stdout.trim()), { code: "E0", message: "E0" });

      const badWasm = compileWasmModule(
        image,
        validVm.opcodes,
        createRng(5000 + i),
        { externalProof: PROOF }
      );
      const badWasmBridge = buildWasmBridgeSource("createBadWasm", badWasm.importMap);
      const createBadWasm = new Function(badWasmBridge + "\nreturn createBadWasm;")();
      assert.throws(
        () => createBadWasm(badWasm.wasmBytes, { console }, PROOF),
        (error) => error instanceof Error && error.message === "E0",
        "[" + name + "] WASM did not reject with an opaque error"
      );

      const badFallbackSource = buildJsVmSource(validVm.opcodes, "createBadFallback");
      const createBadFallback = new Function(badFallbackSource + "\nreturn createBadFallback;")();
      assert.throws(
        () => createBadFallback(image, { console }),
        (error) => error instanceof Error && error.message === "E0",
        "[" + name + "] fallback did not reject with an opaque error"
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-3][JS-VM-01] fallback parser uses numeric metadata and a deterministic per-build dispatcher", () => {
  const vm = compileFixture(0x13572468);
  const repeated = compileFixture(0x13572468);
  const other = compileFixture(0x24681357);
  const switchSource = buildJsVmSource(vm.opcodes, "createPhase3Switch");
  const repeatedSource = buildJsVmSource(repeated.opcodes, "createPhase3Switch");
  const otherSource = buildJsVmSource(other.opcodes, "createPhase3Switch");

  assert.equal(switchSource, repeatedSource, "same seed must produce identical JS VM dispatch source");
  assert.notEqual(switchSource, otherSource, "different seeds should diversify numeric dispatch output");
  assert.match(switchSource, /switch \(_op\)/);
  assert.doesNotMatch(switchSource, /byteNames|GET_GLOBAL|SET_GLOBAL|"CONST"/);

  const cases = [...switchSource.matchAll(/^\s*case (\d+): \{/gm)].map((match) => Number(match[1]));
  assert.equal(cases.length, Object.keys(vm.opcodes.nameToByte).length);
  assert.equal(new Set(cases).size, cases.length);
  const otherCases = [...otherSource.matchAll(/^\s*case (\d+): \{/gm)].map((match) => Number(match[1]));
  assert.notDeepEqual(cases, otherCases, "different seeds should change emitted handler ordering");

  const schema = createVmOpcodeSchema(vm.opcodes);
  assert.equal(schema.length, 256);
  assert.equal(schema.reduce((count, value) => count + ((value & 0x0f) !== 0 ? 1 : 0), 0),
    Object.keys(vm.opcodes.nameToByte).length);
  const malformedSchema = Uint8Array.from(schema);
  malformedSchema[vm.opcodes.nameToByte.RET] = 0x91;
  assert.throws(
    () => parseVmImageRuntime(vm.vmImage, malformedSchema),
    (error) => error && error.message === "E0"
  );
  assert.throws(
    () => parseVmImageRuntime(vm.vmImage, new Proxy(schema, {})),
    (error) => error && error.message === "E0"
  );
  assert.throws(
    () => createVmOpcodeSchema({ nameToByte: { RET: 7, THROW: 7 } }),
    (error) => error && error.message === "E0"
  );
  assert.throws(
    () => createVmOpcodeSchema({ nameToByte: { UNKNOWN: 7 } }),
    (error) => error && error.message === "E0"
  );

  const chainSource = buildJsVmSource(vm.opcodes, "createPhase3Chain", { dispatchMode: "chain" });
  assert.match(chainSource, /if \(_op ===/);
  assert.doesNotMatch(chainSource, /switch \(_op\)/);

  const switchFactory = new Function(switchSource + "\nreturn createPhase3Switch;")();
  const chainFactory = new Function(chainSource + "\nreturn createPhase3Chain;")();
  const entryId = getFunctionEntry(vm);
  const switchResult = runModuleEntry(switchFactory(vm.vmImage, { console }), entryId, ROOT);
  const chainResult = runModuleEntry(chainFactory(vm.vmImage, { console }), entryId, ROOT);
  assert.deepEqual(switchResult, chainResult);
  assert.deepEqual(switchResult.values, [undefined, null, false, true, 1.25, "﻿phase-three-string", 12n]);
  assert.equal(switchResult.add, 6);
  assert.equal(switchResult.closure, 7);
});

test("[PHASE-3][FINALIZER-01] complete launcher finalization preserves header, directives, interfaces, and runtime behavior", () => {
  const source = [
    "#!/usr/bin/env node",
    "/* Protected by JSCloak */",
    "/* Profile-specific comment is not part of the external contract. */",
    '"use strict";',
    "var longInternalIdentifier = 40;",
    "function namedInternalFunction(longParameterName) {",
    "  var localVariableName = longInternalIdentifier + longParameterName;",
    "  return localVariableName;",
    "}",
    "module.exports = { publicProtocolField: namedInternalFunction(2), requireType: typeof require };",
    "",
  ].join("\n");
  const finalized = finalizeJavaScriptArtifact(source);
  const readable = finalizeJavaScriptArtifact(source, { minify: false });
  const lines = finalized.split(/\r?\n/);

  assert.equal(readable, source, "diagnostic no-minify mode retains source formatting exactly");
  assert.match(readable, /longParameterName|localVariableName/,
    "diagnostic no-minify mode skips runtime-local mangling");

  assert.equal(lines[0], "#!/usr/bin/env node");
  assert.equal(lines[1], "/* Protected by JSCloak */");
  assert.match(finalized, /^#![^\r\n]*\r?\n\/\* Protected by JSCloak \*\/\r?\n"use strict";/);
  assert.ok(finalized.length < source.length, "finalized source should be compacted");
  assert.match(finalized, /longInternalIdentifier/,
    "top-level package bindings remain stable for payload inspection");
  assert.doesNotMatch(finalized, /longParameterName|localVariableName/,
    "function parameters and local bindings are mangled");
  assert.match(finalized, /publicProtocolField/);
  assert.match(finalized, /requireType/);
  assert.match(finalized, /typeof require/);

  const execution = spawnSync(process.execPath, ["-e", [
    "const vm = require('node:vm');",
    "const module = { exports: {} };",
    "vm.runInNewContext(" + JSON.stringify(finalized) + ", { module, require: function() {} });",
    "process.stdout.write(JSON.stringify(module.exports));",
  ].join("\n")], { cwd: ROOT, encoding: "utf8" });
  assert.equal(execution.status, 0, execution.stderr);
  assert.deepEqual(JSON.parse(execution.stdout), {
    publicProtocolField: 42,
    requireType: "function",
  });

  assert.throws(
    () => finalizeJavaScriptArtifact('"use strict"; module.exports = 1;'),
    /hashbang/
  );
  assert.throws(
    () => finalizeJavaScriptArtifact("#!/usr/bin/env node\nmodule.exports = 1;"),
    /marker/
  );
});

test("[PHASE-3][IMAGE-05] encrypted payload decoding applies bounded decompression and normalizes failures", () => {
  const params = makeCipherParams(createRng(7001));
  const small = Buffer.from("bounded-payload-check", "utf8");
  const encoded = encryptPayload(small, params.key, params.sbox);
  assert.deepEqual(decryptPayload(encoded, params.key, params.inv), small);

  const expanding = Buffer.alloc(128 * 1024, 0x41);
  const compressed = encryptPayload(expanding, params.key, params.sbox);
  assert.throws(
    () => decryptPayload(compressed, params.key, params.inv, 1024),
    (error) => error instanceof Error && error.message === "E0"
  );
  assert.throws(
    () => decryptPayload("not-a-valid-payload", params.key, params.inv),
    (error) => error instanceof Error && error.message === "E0"
  );

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase3_inflate_"));
  try {
    const input = path.join(dir, "inflate.js");
    const output = path.join(dir, "inflate_protected.js");
    fs.writeFileSync(input, SOURCE, "utf8");
    const build = runNode([CLI, input, "-o", output, "-q"], { cwd: dir, timeout: 60000 });
    assert.equal(build.status, 0, build.stderr + build.stdout);
    const launcher = fs.readFileSync(output, "utf8");
    assert.ok(launcher.includes("maxOutputLength"));
    assert.ok(launcher.includes("67108864"));
    assert.equal(launcher.includes("ERR_JSC_"), false);
    const nativeRun = runNode([output], { cwd: dir });
    assert.equal(nativeRun.status, 0, nativeRun.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[PHASE-3][IMAGE-06/DIAGNOSTICS] default protected output and runtime artifacts do not expose ERR_JSC identifiers", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase3_opacity_"));
  try {
    const input = path.join(dir, "app.js");
    const output = path.join(dir, "app_protected.js");
    fs.writeFileSync(input, SOURCE, "utf8");
    const build = runNode([CLI, input, "-o", output, "-q"], { cwd: dir, timeout: 60000 });
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const launcher = fs.readFileSync(output, "utf8");
    assert.equal(launcher.includes("ERR_JSC_"), false);
    assert.equal(launcher.includes("hook-reject:"), false);
    assert.equal(launcher.includes("proof invalid"), false);
    assert.equal(launcher.includes("This JSCloak bundle is native-only"), false);
    assert.equal(launcher.includes("Native-only JSCloak bundle targets"), false);
    assert.equal(launcher.includes("Missing bundled module #"), false);
    assert.equal(launcher.includes("VM opcode error"), false);

    const vm = compileFixture(6001);
    const native = compileNativeNodeAddon(
      vm.vmImage,
      vm.opcodes,
      createRng(6002),
      { vmHardening: "standard", externalProof: PROOF }
    );
    assert.equal(native.nodeBytes.includes(Buffer.from("ERR_JSC_")), false);
    assert.equal(native.nodeBytes.includes(Buffer.from("hook-reject:")), false);

    const wasm = compileWasmModule(
      vm.vmImage,
      vm.opcodes,
      createRng(6003),
      { externalProof: PROOF }
    );
    assert.equal(wasm.wasmBytes.includes(Buffer.from("ERR_JSC_")), false);
    assert.equal(wasm.wasmBytes.includes(Buffer.from("hook-reject:")), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
