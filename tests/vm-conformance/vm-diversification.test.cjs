"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { createRng } = require("../../src/ast_obf");
const { compileBundleToVM } = require("../../src/vm_compiler");
const { buildNativeCSource } = require("../../src/runtime/vm_core_tpl");
const { buildWasmCSource } = require("../../src/runtime/vm_wasm_tpl");
const { compileNativeNodeAddon, compileWasmModule } = require("../../src/native_compiler");
const { buildWasmBridgeSource } = require("../../src/runtime/vm_wasm_tpl");
const { buildJsVmSource } = require("../../src/runtime/vm_fallback");
const {
  createVmOpcodeSchema,
  parseVmImage,
  serializeVmImage,
  getVmFusedOpcodeNames,
  VM_FUSED_BINARY_OPCODE_NAMES,
} = require("../../src/vm_image");

const ROOT = path.resolve(__dirname, "../..");
const PROOF = Buffer.alloc(32, 0x5a);
const SOURCE = `
exports.run = function(flag) {
  var result = {
    add: 2 + 3,
    stringAdd: "x" + 2,
    sub: 9 - 4,
    mul: 3 * 4,
    div: 10 / 2,
    mod: 10 % 4,
    pow: 2 ** 3,
    bitAnd: 6 & 3,
    bitOr: 4 | 1,
    bitXor: 7 ^ 2,
    shl: 2 << 3,
    shr: 8 >> 1,
    ushr: 8 >>> 1,
    eq: 1 == "1",
    neq: 1 != "2",
    seq: 2 === 2,
    sneq: 2 !== "2",
    lt: 2 < 3,
    lte: 3 <= 3,
    gt: 4 > 3,
    gte: 4 >= 4,
    inThrows: false,
    instanceofThrows: false
  };
  try { result.inThrows = ("x" in "y"); } catch (error) { result.inThrows = true; }
  try { result.instanceofThrows = ("x" instanceof "y"); } catch (error) { result.instanceofThrows = true; }
  if (flag) {
    result.branch = 5 + 6;
  } else {
    result.branch = 9 - 3;
  }
  try {
    if (flag) throw "caught";
    result.caught = "not-thrown";
  } catch (error) {
    result.caught = error;
  }
  return result;
};
`;

function runNode(args, options = {}) {
  return spawnSync(process.execPath, args, {
    cwd: options.cwd || ROOT,
    encoding: "utf8",
    timeout: options.timeout || 60000,
    ...options,
  });
}

function compileFixture(seed = 0x45123456, vmDiversification = true, source = SOURCE) {
  const module = {
    id: 0,
    filePath: path.join(ROOT, ".vm-diversification-fixture.js"),
    relPath: "vm-diversification-fixture.js",
    renamedSource: source,
    loweredSource: source,
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  return compileBundleToVM([module], {
    rng: createRng(seed),
    vmDiversification,
  });
}

function runModuleEntry(runFn, entryId, cwd) {
  const exports = {};
  const module = { exports };
  runFn(entryId, exports, [exports, () => {}, module, "vm-diversification-fixture.js", cwd]);
  return exports.run;
}

function locateFusedInstruction(vm) {
  const parsed = parseVmImage(vm.vmImage, vm.opcodes);
  const schema = createVmOpcodeSchema(vm.opcodes);
  let recordOffset = parsed.functionsOffset;
  for (let index = 0; index < parsed.functionCount; index++) {
    const codeLength = vm.vmImage.readUInt32LE(recordOffset + 4);
    const codeOffset = recordOffset + 8;
    let ip = 0;
    while (ip < codeLength) {
      const start = ip;
      const kind = schema[vm.vmImage[codeOffset + ip++]] & 0x0f;
      if (kind === 9) return codeOffset + start;
      const sizes = { 1: 0, 2: 2, 3: 2, 4: 2, 5: 2, 6: 3, 7: 4, 8: 4, 9: 4 };
      const size = sizes[kind];
      assert.notEqual(size, undefined, "fixture should contain only known VM instruction forms");
      ip += size;
    }
    recordOffset = codeOffset + codeLength;
  }
  return -1;
}

function corruptBranchIntoFusedOperand(vm) {
  const parsed = parseVmImage(vm.vmImage, vm.opcodes);
  const schema = createVmOpcodeSchema(vm.opcodes);
  const operandLengths = { 1: 0, 2: 2, 3: 2, 4: 2, 5: 2, 6: 3, 7: 4, 8: 4, 9: 4 };
  let recordOffset = parsed.functionsOffset;

  for (let fnIndex = 0; fnIndex < parsed.functionCount; fnIndex++) {
    const codeLength = vm.vmImage.readUInt32LE(recordOffset + 4);
    const codeOffset = recordOffset + 8;
    const code = vm.vmImage.subarray(codeOffset, codeOffset + codeLength);
    const branches = [];
    const fused = [];
    let ip = 0;

    while (ip < code.length) {
      const start = ip;
      const opcode = code[ip++];
      const kind = schema[opcode] & 0x0f;
      if (kind === 8) {
        branches.push({ start, base: ip + 4, operandOffset: ip });
      } else if (kind === 9) {
        fused.push(start);
      }
      const operandLength = operandLengths[kind];
      assert.notEqual(operandLength, undefined, "fixture must contain only known instructions");
      ip += operandLength;
    }

    if (branches.length > 0 && fused.length > 0) {
      const branch = branches[0];
      const target = fused[0] + 1; // Deliberately points into the fused opcode's first u16 operand.
      const invalid = Buffer.from(vm.vmImage);
      invalid.writeInt32LE(target - (branch.start + 5), codeOffset + branch.operandOffset);
      return invalid;
    }
    recordOffset = codeOffset + codeLength;
  }
  throw new Error("Stage 4 fixture needs a function containing both a branch and a fused instruction.");
}

function expectedResult(flag) {
  return {
    add: 5,
    stringAdd: "x2",
    sub: 5,
    mul: 12,
    div: 5,
    mod: 2,
    pow: 8,
    bitAnd: 2,
    bitOr: 5,
    bitXor: 5,
    shl: 16,
    shr: 4,
    ushr: 4,
    eq: true,
    neq: true,
    seq: true,
    sneq: true,
    lt: true,
    lte: true,
    gt: true,
    gte: true,
    inThrows: true,
    instanceofThrows: true,
    branch: flag ? 11 : 6,
    caught: flag ? "caught" : "not-thrown",
  };
}

test("[STAGE-4][IMAGE-01] constant-pool permutation and fused-op selection are deterministic per build seed", () => {
  const first = compileFixture(0x45123456);
  const repeated = compileFixture(0x45123456);
  const other = compileFixture(0x98765432);
  const parsed = parseVmImage(first.vmImage, first.opcodes);
  const repeatedParsed = parseVmImage(repeated.vmImage, repeated.opcodes);
  const otherParsed = parseVmImage(other.vmImage, other.opcodes);

  assert.equal(parsed.version, 2);
  assert.equal(first.vmCapabilities.imageFormatVersion, 2);
  assert.equal(first.vmCapabilities.instructionSchema, "jsc-opcode-schema-v2");
  assert.deepEqual(first.vmImage, repeated.vmImage);
  assert.deepEqual(first.vmDiversification, repeated.vmDiversification);
  assert.notDeepEqual(first.vmImage, other.vmImage);
  assert.ok(first.vmDiversification.constantPoolEntriesMoved > 0);
  assert.ok(first.vmDiversification.fusionCandidates > 0);
  assert.ok(first.vmDiversification.fusedInstructions > 0);
  assert.ok(first.vmDiversification.instructionsAfter < first.vmDiversification.instructionsBefore);
  const activeFused = getVmFusedOpcodeNames(first.vmImage, first.opcodes);
  assert.ok(activeFused.length > 0);
  const specializedFallback = buildJsVmSource(first.opcodes, "createSpecializedFallback", {
    fusedOpcodeNames: activeFused,
  });
  for (const name of activeFused) {
    assert.match(specializedFallback, new RegExp("case " + first.opcodes.nameToByte[name] + ":"));
  }
  for (const name of VM_FUSED_BINARY_OPCODE_NAMES.filter((item) => !activeFused.includes(item))) {
    assert.doesNotMatch(specializedFallback, new RegExp("case " + first.opcodes.nameToByte[name] + ":"));
  }
  const activeNames = activeFused.map((name) => name.slice("CONST_PAIR_".length));
  const nativeSource = buildNativeCSource(first.vmImage, first.opcodes, createRng(0x4541), {
    vmHardening: "standard",
    externalProof: PROOF,
  });
  const wasmSource = buildWasmCSource(first.vmImage, first.opcodes, createRng(0x4542), {
    externalProof: PROOF,
  });
  for (const name of activeNames) {
    assert.match(nativeSource, new RegExp("static int h_CONST_PAIR_" + name + "\\("));
    assert.match(wasmSource, new RegExp("static int32_t wh_CONST_PAIR_" + name + "\\("));
  }
  for (const name of VM_FUSED_BINARY_OPCODE_NAMES.map((item) => item.slice("CONST_PAIR_".length)).filter((item) => !activeNames.includes(item))) {
    assert.doesNotMatch(nativeSource, new RegExp("static int h_CONST_PAIR_" + name + "\\("));
    assert.doesNotMatch(wasmSource, new RegExp("static int32_t wh_CONST_PAIR_" + name + "\\("));
  }
  assert.equal(parsed.functions.length, first.numFunctions);
  assert.deepEqual(serializeVmImage(parsed), first.vmImage);
  assert.notDeepEqual(parsed.constants, otherParsed.constants);

  // Pool-only diversification does not need a new bytecode-format header.
  const poolOnly = compileFixture(
    0x78123456,
    true,
    'exports.run = function(flag) { return flag ? "alpha" : "beta"; };'
  );
  const poolOnlyParsed = parseVmImage(poolOnly.vmImage, poolOnly.opcodes);
  assert.equal(poolOnly.vmDiversification.fusedInstructions, 0);
  assert.equal(poolOnly.vmDiversification.formatVersion, 1);
  assert.equal(poolOnlyParsed.version, 1);
  assert.equal(poolOnly.vmCapabilities.imageFormatVersion, 1);
  assert.equal(poolOnly.vmCapabilities.instructionSchema, "jsc-opcode-schema-v1");
  assert.ok(poolOnlyParsed.constantCount >= 2);
  assert.ok(poolOnly.vmDiversification.constantPoolEntriesMoved > 0);
  assert.deepEqual(getVmFusedOpcodeNames(poolOnly.vmImage, poolOnly.opcodes), []);
  const poolFallbackFactory = new Function(
    buildJsVmSource(poolOnly.opcodes, "createPoolOnlyFallback", { fusedOpcodeNames: [] }) +
      "\nreturn createPoolOnlyFallback;"
  )();
  const poolFallback = poolFallbackFactory(poolOnly.vmImage, { console });
  const poolRun = runModuleEntry(poolFallback, poolOnly.modules[0].vmEntryFnId, ROOT);
  assert.equal(poolRun(true), "alpha");
  assert.equal(poolRun(false), "beta");

  const poolDir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_stage4_v1_"));
  try {
    const native = compileNativeNodeAddon(poolOnly.vmImage, poolOnly.opcodes, createRng(0x7814), {
      vmHardening: "standard",
      externalProof: PROOF,
    });
    const nativePath = path.join(poolDir, "v1-pool-only.node");
    fs.writeFileSync(nativePath, native.nodeBytes);
    const nativeScript = `
      const addon = { exports: {} };
      process.dlopen(addon, ${JSON.stringify(nativePath)});
      const run = addon.exports({ console }, Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex"));
      const exports = {};
      const module = { exports };
      run(${poolOnly.modules[0].vmEntryFnId}, exports, [
        exports, () => {}, module, "vm-diversification-fixture.js", ${JSON.stringify(poolDir)}
      ]);
      console.log(JSON.stringify([exports.run(true), exports.run(false)]));
    `;
    const nativeRun = runNode(["-e", nativeScript], { cwd: poolDir });
    assert.equal(nativeRun.status, 0, nativeRun.stderr || nativeRun.stdout);
    assert.deepEqual(JSON.parse(nativeRun.stdout), ["alpha", "beta"]);

    const wasm = compileWasmModule(poolOnly.vmImage, poolOnly.opcodes, createRng(0x7815), {
      externalProof: PROOF,
    });
    const bridgeName = "createStage4V1Wasm";
    const bridge = new Function(
      buildWasmBridgeSource(bridgeName, wasm.importMap) + "\nreturn " + bridgeName + ";"
    )();
    const wasmRun = bridge(wasm.wasmBytes, { console }, PROOF);
    const wasmFn = runModuleEntry(wasmRun, poolOnly.modules[0].vmEntryFnId, poolDir);
    assert.deepEqual([wasmFn(true), wasmFn(false)], ["alpha", "beta"]);
  } finally {
    fs.rmSync(poolDir, { recursive: true, force: true });
  }

  const poolNativeSource = buildNativeCSource(poolOnly.vmImage, poolOnly.opcodes, createRng(0x7812), {
    vmHardening: "off",
    externalProof: PROOF,
  });
  const poolWasmSource = buildWasmCSource(poolOnly.vmImage, poolOnly.opcodes, createRng(0x7813), {
    externalProof: PROOF,
  });
  for (const source of [poolNativeSource, poolWasmSource]) {
    assert.doesNotMatch(source, /static int(?:32_t)? (?:w?h_)?CONST_PAIR_/);
  }

  // The disabled internal baseline remains V1 and proves backward reader support.
  const legacy = compileFixture(0x45123456, false);
  const legacyParsed = parseVmImage(legacy.vmImage, legacy.opcodes);
  assert.equal(legacyParsed.version, 1);
  assert.equal(legacy.vmDiversification.fusedInstructions, 0);
  assert.deepEqual(serializeVmImage(legacyParsed), legacy.vmImage);
});

test("[STAGE-4][BACKEND-01] fused constant/binary operations preserve behavior across native, WASM, and JS VM backends", () => {
  const vm = compileFixture(0x45123456);
  assert.ok(vm.vmDiversification.fusedInstructions > 0);
  const entryId = vm.modules[0] && vm.modules[0].vmEntryFnId;
  assert.equal(Number.isInteger(entryId), true);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_stage4_parity_"));

  try {
    const native = compileNativeNodeAddon(vm.vmImage, vm.opcodes, createRng(0x4501), {
      vmHardening: "standard",
      externalProof: PROOF,
    });
    const nativePath = path.join(dir, "stage4.node");
    fs.writeFileSync(nativePath, native.nodeBytes);
    const nativeScript = `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(nativePath)});
      const proof = Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex");
      const run = m.exports({ console }, proof);
      const exports = {};
      const module = { exports };
      run(${entryId}, exports, [exports, () => {}, module, "vm-diversification-fixture.js", ${JSON.stringify(dir)}]);
      console.log(JSON.stringify([exports.run(true), exports.run(false)]));
    `;
    const nativeRun = runNode(["-e", nativeScript], { cwd: dir });
    assert.equal(nativeRun.status, 0, nativeRun.stderr || nativeRun.stdout);
    const nativeResults = JSON.parse(nativeRun.stdout);

    for (const [level, seed] of [["intense", 0x4511], ["off", 0x4512]]) {
      const built = compileNativeNodeAddon(vm.vmImage, vm.opcodes, createRng(seed), {
        vmHardening: level,
        externalProof: PROOF,
      });
      const file = path.join(dir, "stage4-" + level + ".node");
      fs.writeFileSync(file, built.nodeBytes);
      const nativeScript = `
        const addon = { exports: {} };
        process.dlopen(addon, ${JSON.stringify(file)});
        const proof = Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex");
        const run = addon.exports({ console }, proof);
        const exports = {};
        const module = { exports };
        run(${entryId}, exports, [
          exports, () => {}, module, "vm-diversification-fixture.js", ${JSON.stringify(dir)}
        ]);
        console.log(JSON.stringify([exports.run(true), exports.run(false)]));
      `;
      const nativeRun = runNode(["-e", nativeScript], { cwd: dir });
      assert.equal(nativeRun.status, 0, nativeRun.stderr || nativeRun.stdout);
      assert.deepEqual(JSON.parse(nativeRun.stdout), [expectedResult(true), expectedResult(false)]);
    }

    const wasm = compileWasmModule(vm.vmImage, vm.opcodes, createRng(0x4502), {
      externalProof: PROOF,
    });
    const createWasm = new Function(
      buildWasmBridgeSource("createStage4Wasm", wasm.importMap) + "\nreturn createStage4Wasm;"
    )();
    const wasmRun = createWasm(wasm.wasmBytes, { console }, PROOF);
    const wasmExports = {};
    const wasmModule = { exports: wasmExports };
    wasmRun(entryId, wasmExports, [wasmExports, () => {}, wasmModule, "vm-diversification-fixture.js", dir]);
    const wasmResults = [wasmExports.run(true), wasmExports.run(false)];

    const fallbackFactory = new Function(
      buildJsVmSource(vm.opcodes, "createStage4Fallback", {
        fusedOpcodeNames: getVmFusedOpcodeNames(vm.vmImage, vm.opcodes),
      }) + "\nreturn createStage4Fallback;"
    )();
    const fallbackRun = fallbackFactory(vm.vmImage, { console });
    const fallbackExports = {};
    const fallbackModule = { exports: fallbackExports };
    fallbackRun(entryId, fallbackExports, [fallbackExports, () => {}, fallbackModule, "vm-diversification-fixture.js", dir]);
    const fallbackResults = [fallbackExports.run(true), fallbackExports.run(false)];

    assert.deepEqual(nativeResults, [expectedResult(true), expectedResult(false)]);
    assert.deepEqual(wasmResults, nativeResults);
    assert.deepEqual(fallbackResults, nativeResults);

    for (const [level, seed] of [["intense", 0x4521], ["off", 0x4522]]) {
      const built = compileWasmModule(vm.vmImage, vm.opcodes, createRng(seed), {
        vmHardening: level,
        externalProof: PROOF,
      });
      const bridgeName = "createStage4Wasm" + level;
      const bridge = buildWasmBridgeSource(bridgeName, built.importMap);
      const factory = new Function(bridge + "\nreturn " + bridgeName + ";")();
      const run = factory(built.wasmBytes, { console }, PROOF);
      const fn = runModuleEntry(run, entryId, dir);
      assert.deepEqual([fn(true), fn(false)], [expectedResult(true), expectedResult(false)]);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("[STAGE-4][VALIDATION-01] V1 compatibility and malformed V2 fused operands fail closed in all readers", () => {
  const vm = compileFixture(0x45123456);
  const fusedOffset = locateFusedInstruction(vm);
  assert.notEqual(fusedOffset, -1, "fixture must contain a fused instruction");

  const invalidOpcodeOperand = Buffer.from(vm.vmImage);
  const usedOpcodes = new Set(Object.values(vm.opcodes.nameToByte));
  const unusedOpcode = Array.from({ length: 256 }, (_, index) => index).find((value) => !usedOpcodes.has(value));
  assert.notEqual(unusedOpcode, undefined);
  invalidOpcodeOperand[fusedOffset] = unusedOpcode;
  assert.throws(() => parseVmImage(invalidOpcodeOperand, vm.opcodes), (error) => error.message === "E0");

  const invalidConstantReference = Buffer.from(vm.vmImage);
  invalidConstantReference.writeUInt16LE(0xffff, fusedOffset + 1);
  assert.throws(() => parseVmImage(invalidConstantReference, vm.opcodes), (error) => error.message === "E0");

  const branchIntoOperand = corruptBranchIntoFusedOperand(vm);
  assert.throws(() => parseVmImage(branchIntoOperand, vm.opcodes), (error) => error.message === "E0");

  // Removing only the V2 header must not make a V2-only opcode valid in V1.
  const fusedInV1 = Buffer.from(vm.vmImage.subarray(8));
  assert.throws(() => parseVmImage(fusedInV1, vm.opcodes), (error) => error.message === "E0");

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_stage4_invalid_"));
  try {
    const badNative = compileNativeNodeAddon(invalidOpcodeOperand, vm.opcodes, createRng(0x4601), {
      vmHardening: "standard",
      externalProof: PROOF,
    });
    const badNativePath = path.join(dir, "bad-stage4.node");
    fs.writeFileSync(badNativePath, badNative.nodeBytes);
    const badNativeScript = `
      const m = { exports: {} };
      process.dlopen(m, ${JSON.stringify(badNativePath)});
      try {
        m.exports({ console }, Buffer.from(${JSON.stringify(PROOF.toString("hex"))}, "hex"));
        console.log("UNEXPECTED_SUCCESS");
        process.exitCode = 2;
      } catch (error) {
        console.log(JSON.stringify({ code: error.code, message: error.message }));
      }
    `;
    const nativeRun = runNode(["-e", badNativeScript], { cwd: dir });
    assert.equal(nativeRun.status, 0, nativeRun.stderr);
    assert.deepEqual(JSON.parse(nativeRun.stdout.trim()), { code: "E0", message: "E0" });

    const badWasm = compileWasmModule(invalidOpcodeOperand, vm.opcodes, createRng(0x4602), {
      externalProof: PROOF,
    });
    const createBadWasm = new Function(
      buildWasmBridgeSource("createBadStage4Wasm", badWasm.importMap) + "\nreturn createBadStage4Wasm;"
    )();
    assert.throws(
      () => createBadWasm(badWasm.wasmBytes, { console }, PROOF),
      (error) => error instanceof Error && error.message === "E0"
    );

    const createBadFallback = new Function(
      buildJsVmSource(vm.opcodes, "createBadStage4Fallback", {
        fusedOpcodeNames: getVmFusedOpcodeNames(invalidOpcodeOperand, vm.opcodes),
      }) + "\nreturn createBadStage4Fallback;"
    )();
    assert.throws(
      () => createBadFallback(invalidOpcodeOperand, { console }),
      (error) => error instanceof Error && error.message === "E0"
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
