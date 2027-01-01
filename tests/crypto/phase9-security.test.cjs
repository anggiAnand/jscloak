"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { runInNewContext } = require("node:vm");
const test = require("node:test");

const { protectProject } = require("../../jscloak");
const { buildCryptoProvider, OUTPUT: PROVIDER_PATH } = require("../../scripts/build-crypto-provider");
const { loadNativeProvider } = require("../../src/crypto/native_provider");
const { createWasmProvider } = require("../../src/crypto/wasm_provider");
const { buildCryptoWasmProvider, OUTPUT: WASM_PROVIDER_PATH } = require("../../scripts/build-crypto-wasm-provider");
const { sealPayload, openPayload, UNLOCK_FAILED_MESSAGE } = require("../../src/crypto/crypto");
const envelope = require("../../src/crypto/envelope");
const lockedPayload = require("../../src/crypto/locked_payload");
const { createVmOpcodeSchema, parseVmImage, parseVmImageRuntime, serializeVmImage } = require("../../src/vm_image");
const { createRng, NameFactory, encryptModuleConstants } = require("../../src/ast_obf");
const { compileBundleToVM } = require("../../src/vm_compiler");
const { buildJsVmSource } = require("../../src/runtime/vm_fallback");
const { compileNativeNodeAddon, compileWasmModule } = require("../../src/native_compiler");
const { buildWasmBridgeSource } = require("../../src/runtime/vm_wasm_tpl");

if (!fs.existsSync(PROVIDER_PATH)) buildCryptoProvider();
if (!fs.existsSync(WASM_PROVIDER_PATH)) buildCryptoWasmProvider();
const provider = loadNativeProvider();
const wasmProvider = createWasmProvider(fs.readFileSync(WASM_PROVIDER_PATH));

function u16(value) {
  const result = Buffer.alloc(2);
  result.writeUInt16LE(value, 0);
  return result;
}

function u32(value) {
  const result = Buffer.alloc(4);
  result.writeUInt32LE(value, 0);
  return result;
}

function makeMinimalVmImage(retOpcode = 0x7f) {
  return Buffer.concat([
    u32(0),
    u32(1),
    u16(0),
    u16(0),
    u32(1),
    Buffer.from([retOpcode]),
  ]);
}

test("[AUDIT-M3] negative PRNG seeds are normalized to bounded 64-bit state", () => {
  const first = createRng(-1n);
  const second = createRng(-1n);
  const values = Array.from({ length: 32 }, () => first.nextU32());
  const repeated = Array.from({ length: 32 }, () => second.nextU32());
  assert.deepEqual(values, repeated);
  assert.ok(values.some((value) => value !== 0), "negative seeds must not collapse the xorshift state to zero");
});

test("[AUDIT-H3] break and return pop plain try/catch handlers before leaving their scope", () => {
  const source = `
function breakOut() {
  while (true) { try { break; } catch (ignored) {} }
  try { throw new Error("outer-break"); } catch (error) { return error.message; }
}
function returnOut() {
  try { try { return 17; } catch (ignored) {} } finally { throw new Error("outer-return"); }
}
console.log([breakOut(), (function() { try { return returnOut(); } catch (error) { return error.message; } })()]);
`;
  const moduleRecord = {
    id: 0,
    filePath: path.join(process.cwd(), ".audit-h3-seed.js"),
    relPath: "audit-h3-seed.js",
    renamedSource: source,
    loweredSource: source,
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  const compiled = compileBundleToVM([moduleRecord], { rng: createRng(991n) });
  const makeFallback = new Function(
    buildJsVmSource(compiled.opcodes, "createAuditH3Fallback") + "\nreturn createAuditH3Fallback;"
  )();
  const observed = [];
  const run = makeFallback(compiled.vmImage, { console: { log: (value) => observed.push(value) } });
  run(compiled.modules[0].vmEntryFnId, undefined, [{ exports: {} }, () => {}, { exports: {} }, "audit-h3.js", "."]);
  assert.deepEqual(observed, [["outer-break", "outer-return"]]);
});

function createDeterministicRandom(seed = 0x6d2b79f5) {
  let state = seed >>> 0;
  function next() {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    return state;
  }
  function bytes(length) {
    const output = Buffer.alloc(length);
    for (let i = 0; i < length; i++) output[i] = next() & 0xff;
    return output;
  }
  return { next, bytes, state: () => state };
}

function mutateBuffer(seed, random) {
  let output = Buffer.from(seed);
  const changes = 1 + (random.next() % 6);
  for (let i = 0; i < changes; i++) {
    const operation = random.next() % 5;
    if (operation === 0 && output.length > 0) {
      output = output.subarray(0, random.next() % output.length);
    } else if (operation === 1 && output.length < 8192) {
      output = Buffer.concat([output, random.bytes(random.next() % 24)]);
    } else if (operation === 2 && output.length > 0) {
      output[random.next() % output.length] ^= 1 + (random.next() & 0xff);
    } else if (operation === 3 && output.length > 0) {
      output[random.next() % output.length] = random.next() & 0xff;
    } else {
      output = random.bytes(random.next() % 4097);
    }
  }
  return output;
}

function assertExpectedEnvelopeRejection(error) {
  assert.ok(error instanceof envelope.EnvelopeFormatError,
    "malformed byte views must fail as EnvelopeFormatError, not leak parser RangeErrors");
}

function assertExpectedLockedPayloadRejection(error) {
  assert.ok(error instanceof TypeError || error instanceof RangeError,
    "malformed locked payloads must fail with a normalized format error");
}

test("[PHASE-9][FUZZ-01] deterministic envelope mutation corpus preserves parser invariants", () => {
  const random = createDeterministicRandom();
  const key = Buffer.alloc(32, 0x6d);
  const seed = sealPayload(Buffer.from("phase-nine-envelope-fuzz-seed"), { mode: "key", key }, provider);
  let accepted = 0;
  let rejected = 0;

  try {
    for (let i = 0; i < 8000; i++) {
      const candidate = (i % 3 === 0)
        ? random.bytes(random.next() % 4097)
        : mutateBuffer(seed, random);
      try {
        const parsed = envelope.parseEnvelope(candidate);
        accepted++;
        assert.equal(parsed.header.length, parsed.headerLength);
        assert.equal(parsed.header.length + parsed.ciphertextAndTag.length, candidate.length);
        assert.equal(parsed.plaintextLength, parsed.ciphertextLength);
        assert.ok(parsed.headerLength >= envelope.FIXED_HEADER_BYTES);
        assert.ok(parsed.headerLength <= envelope.MAX_HEADER_BYTES);
        assert.ok(parsed.ciphertextLength <= envelope.MAX_PAYLOAD_BYTES);
        assert.equal(parsed.ciphertextAndTag.length, parsed.ciphertextLength + envelope.AEAD_TAG_BYTES);
        assert.ok(parsed.bundleId.length === envelope.BUNDLE_ID_BYTES);
        assert.ok(parsed.payloadNonce.length === envelope.NONCE_BYTES);
      } catch (error) {
        assertExpectedEnvelopeRejection(error);
        rejected++;
      } finally {
        candidate.fill(0);
      }
    }
    assert.ok(accepted > 0, "mutated corpus should retain structurally valid cases");
    assert.ok(rejected > 0, "mutated corpus should exercise rejection paths");
  } finally {
    seed.fill(0);
    key.fill(0);
  }
});

test("[PHASE-9][FUZZ-02] deterministic locked-payload corpus rejects malformed lengths and manifests", () => {
  const random = createDeterministicRandom(0x243f6a88);
  const modules = [{ id: 0, vmEntryFnId: 0 }];
  const nativeSeed = lockedPayload.serializeLockedPayload({
    entryId: 0,
    modules,
    target: { platform: process.platform, arch: process.arch },
    nativeBytes: Buffer.from([0x4e, 0x41, 0x54, 0x49, 0x56, 0x45]),
  });
  const portableSeed = lockedPayload.serializePortableLockedPayload({
    entryId: 0,
    modules,
    nativeTarget: null,
    nativeBytes: null,
    wasmBytes: null,
    vmImage: makeMinimalVmImage(),
  });
  const seeds = [nativeSeed, portableSeed];
  let accepted = 0;
  let rejected = 0;

  try {
    for (let i = 0; i < 8000; i++) {
      const seed = seeds[i & 1];
      const candidate = (i % 4 === 0)
        ? random.bytes(random.next() % 4097)
        : mutateBuffer(seed, random);
      try {
        const parsed = lockedPayload.parseLockedPayload(candidate);
        accepted++;
        assert.ok(Array.isArray(parsed.modules) && parsed.modules.length > 0);
        assert.ok(parsed.modules.some((record) => record.id === parsed.entryId));
        assert.ok(parsed.modules.every((record) =>
          Number.isSafeInteger(record.id) &&
          Number.isSafeInteger(record.vmEntryFnId) &&
          record.id >= 0 &&
          record.vmEntryFnId >= 0
        ));
        assert.ok(Buffer.isBuffer(parsed.nativeBytes));
        assert.ok(Buffer.isBuffer(parsed.wasmBytes));
        assert.ok(Buffer.isBuffer(parsed.vmImage));
        if (parsed.version === 1) assert.ok(parsed.nativeBytes.length > 0);
        if (parsed.version === 2) assert.ok(parsed.vmImage.length > 0);
        parsed.nativeBytes.fill(0);
        parsed.wasmBytes.fill(0);
        parsed.vmImage.fill(0);
      } catch (error) {
        assertExpectedLockedPayloadRejection(error);
        rejected++;
      } finally {
        candidate.fill(0);
      }
    }
    assert.ok(accepted > 0, "mutated corpus should retain valid locked payload cases");
    assert.ok(rejected > 0, "mutated corpus should exercise malformed locked payload paths");
  } finally {
    nativeSeed.fill(0);
    portableSeed.fill(0);
  }
});

test("[PHASE-9][FUZZ-03] VM image mutation corpus only accepts complete, bounded bytecode records", () => {
  const random = createDeterministicRandom(0xb7e15162);
  const opcodeSchema = createVmOpcodeSchema({ nameToByte: { RET: 0x7f } });
  const seed = makeMinimalVmImage();
  let accepted = 0;
  let rejected = 0;

  try {
    for (let i = 0; i < 5000; i++) {
      const candidate = (i % 3 === 0)
        ? random.bytes(random.next() % 1025)
        : mutateBuffer(seed, random);
      try {
        const parsed = parseVmImageRuntime(candidate, opcodeSchema);
        accepted++;
        assert.ok(parsed.constantCount <= 0x10000);
        assert.ok(parsed.functionCount <= 0x10000);
        assert.equal(parsed.funcs.length, parsed.functionCount);
        for (const fn of parsed.funcs) {
          assert.ok(fn.np <= fn.nl);
          assert.ok(ArrayBuffer.isView(fn.code));
          assert.ok(fn.code.length <= candidate.length);
        }
      } catch (error) {
        assert.equal(error && error.message, "E0",
          "malformed VM images must not leak native/DataView range exceptions");
        rejected++;
      } finally {
        candidate.fill(0);
      }
    }
    assert.ok(accepted > 0);
    assert.ok(rejected > 0);
    const oversized = new Uint8Array(64 * 1024 * 1024 + 1);
    const originalUint8Array = global.Uint8Array;
    let attemptedStableCopy = false;
    global.Uint8Array = new Proxy(originalUint8Array, {
      construct(target, args, newTarget) {
        if (typeof args[0] === "number" && args[0] > 1024) attemptedStableCopy = true;
        return Reflect.construct(target, args, newTarget);
      },
    });
    try {
      assert.throws(
        () => parseVmImageRuntime(oversized, opcodeSchema),
        (error) => error && error.message === "E0"
      );
      assert.throws(
        () => parseVmImage(oversized, { byteToName: {} }),
        (error) => error && error.message === "E0"
      );
      assert.equal(attemptedStableCopy, false,
        "oversized VM input must be rejected before allocating a parser snapshot");
    } finally {
      global.Uint8Array = originalUint8Array;
      oversized.fill(0);
    }
  } finally {
    seed.fill(0);
  }
});

test("[PHASE-9][FORMAT-01] VM serializer and locked manifest reject values outside encoded index widths", () => {
  const validImage = serializeVmImage({
    constants: [{ tag: 5, value: "phase-nine-format" }],
    functions: [{ numParams: 0, numLocals: 0, code: Buffer.from([0x7f]) }],
  });
  assert.equal(validImage.readUInt32LE(0), 1);

  const invalidImages = [
    { constants: [], functions: [{ numParams: 65536, numLocals: 65536, code: Buffer.from([0x7f]) }] },
    { constants: [], functions: [{ numParams: 2, numLocals: 1, code: Buffer.from([0x7f]) }] },
    { constants: [{ tag: 7, value: "invalid" }], functions: [] },
    { constants: [{ tag: 0, value: null }], functions: [] },
    { constants: [], functions: [{ numParams: 0, numLocals: 0, code: new Uint16Array([0x7f]) }] },
  ];
  for (const parsed of invalidImages) {
    assert.throws(() => serializeVmImage(parsed), (error) => error && error.message === "E0");
  }

  const validPayload = {
    entryId: 0,
    target: { platform: process.platform, arch: process.arch },
    nativeBytes: Buffer.from("native"),
  };
  assert.throws(
    () => lockedPayload.serializeLockedPayload({
      ...validPayload, modules: [{ id: 0, vmEntryFnId: 65536 }],
    }),
    TypeError
  );
  assert.throws(
    () => lockedPayload.serializeLockedPayload({
      ...validPayload, entryId: 65535, modules: [{ id: 65535, vmEntryFnId: 0 }],
    }),
    TypeError
  );
  assert.throws(
    () => lockedPayload.serializePortableLockedPayload({
      entryId: 0,
      modules: [{ id: 0, vmEntryFnId: 0 }, { id: 1, vmEntryFnId: 65536 }],
      nativeTarget: null,
      nativeBytes: null,
      wasmBytes: null,
      vmImage: makeMinimalVmImage(),
    }),
    TypeError
  );
  validImage.fill(0);
});

test("[PHASE-9][VM-00] UTF-8 BOM code points are preserved in VM and AST-obfuscated string constants", () => {
  const expected = "\uFEFFphase-nine-bom";
  const bytes = Buffer.from(expected, "utf8");
  const image = Buffer.concat([
    u32(1),
    Buffer.from([5]),
    u32(bytes.length),
    bytes,
    u32(0),
  ]);
  const parsed = parseVmImageRuntime(image, new Uint8Array(256));
  assert.equal(parsed.consts[0], expected);

  const rng = createRng(0x6a09e667);
  const astValue = String.fromCharCode(0xfeff) + "phase-nine-ast";
  const source = "module.exports = " + JSON.stringify(astValue) + ";";
  const transformed = encryptModuleConstants(
    source,
    path.join(process.cwd(), ".phase9-bom-constant.js"),
    rng,
    new NameFactory(rng)
  );
  const targetModule = { exports: {} };
  runInNewContext(transformed.source, {
    module: targetModule,
    exports: targetModule.exports,
    TextDecoder,
    Uint8Array,
    DataView,
  });
  assert.equal(targetModule.exports, expected.replace("phase-nine-bom", "phase-nine-ast"));

  const wasmTemplate = fs.readFileSync(
    path.join(__dirname, "../../src/runtime/vm_wasm_tpl.js"), "utf8"
  );
  assert.match(wasmTemplate, /new TextDecoder\("utf-8", \{ ignoreBOM: true \}\)/);
  image.fill(0);
  bytes.fill(0);
});

test("[PHASE-9][VM-01] fallback and WASM up-level access fail closed when a parent frame is missing", () => {
  const seedModule = {
    id: 0,
    filePath: path.join(process.cwd(), ".phase9-vm-seed.js"),
    relPath: "phase9-vm-seed.js",
    renamedSource: "module.exports = 1;",
    loweredSource: "module.exports = 1;",
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  const compiled = compileBundleToVM([seedModule], { rng: createRng(0x9e3779b9) });
  const op = compiled.opcodes.nameToByte;
  const getUp = Buffer.concat([
    Buffer.from([op.GET_UP]),
    u16(1),
    u16(0),
    Buffer.from([op.RET]),
  ]);
  const setUp = Buffer.concat([
    Buffer.from([op.NEW_OBJ, op.SET_UP]),
    u16(1),
    u16(0),
    Buffer.from([op.RET]),
  ]);
  const malformed = Buffer.concat([
    u32(0),
    u32(2),
    u16(0), u16(1), u32(1), Buffer.from([op.RET]),
    u16(0), u16(0), u32(getUp.length), getUp,
  ]);

  // The structural validator cannot infer the dynamic closure ancestry, but it
  // must not allow a missing parent to escape as a raw TypeError at execution.
  const opcodeSchema = createVmOpcodeSchema({ nameToByte: op });
  assert.equal(parseVmImageRuntime(malformed, opcodeSchema).functionCount, 2);

  const fallbackSource = buildJsVmSource(compiled.opcodes, "phase9VmExec");
  const fallbackFactory = new Function(fallbackSource + "\nreturn phase9VmExec;")();
  const fallbackGetExec = fallbackFactory(malformed, null);
  assert.throws(
    () => fallbackGetExec(1, undefined, [], null),
    (error) => error && error.message === "E0"
  );

  const malformedSet = Buffer.concat([
    u32(0),
    u32(2),
    u16(0), u16(1), u32(1), Buffer.from([op.RET]),
    u16(0), u16(0), u32(setUp.length), setUp,
  ]);
  assert.equal(parseVmImageRuntime(malformedSet, opcodeSchema).functionCount, 2);
  const fallbackSetExec = fallbackFactory(malformedSet, null);
  assert.throws(
    () => fallbackSetExec(1, undefined, [], null),
    (error) => error && error.message === "E0"
  );

  const wasmTemplate = fs.readFileSync(
    path.join(__dirname, "../../src/runtime/vm_wasm_tpl.js"), "utf8"
  );
  assert.match(wasmTemplate, /while \(d-- > 0 && e\) e = e\.p;/);
  assert.match(wasmTemplate, /if \(!e \|\| !e\.sl \|\| s >= e\.sl\.length\) throw new Error\("E0"\);/);
  assert.match(wasmTemplate, /W_TRY_END_PUSH\(h_get_slot\(ctx->env_h, d, s\)\);/);
  assert.match(wasmTemplate, /int32_t r = h_get_slot\(env_h, d, s\);\r?\n      CHECK_WERR\(\);/);
  malformed.fill(0);
  malformedSet.fill(0);
  getUp.fill(0);
  setUp.fill(0);
});

test("[PHASE-9][VM-02] native, WASM, and fallback runtimes reject missing lexical parents as E0", (t) => {
  const seedModule = {
    id: 0,
    filePath: path.join(process.cwd(), ".phase9-vm-runtime-seed.js"),
    relPath: "phase9-vm-runtime-seed.js",
    renamedSource: "module.exports = 1;",
    loweredSource: "module.exports = 1;",
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  const compiled = compileBundleToVM([seedModule], { rng: createRng(0x85ebca6b) });
  const op = compiled.opcodes.nameToByte;
  const getUp = Buffer.concat([
    Buffer.from([op.GET_UP]), u16(1), u16(0), Buffer.from([op.RET]),
  ]);
  const setUp = Buffer.concat([
    Buffer.from([op.NEW_OBJ, op.SET_UP]), u16(1), u16(0), Buffer.from([op.RET]),
  ]);
  const malformed = Buffer.concat([
    u32(0),
    u32(3),
    u16(0), u16(1), u32(1), Buffer.from([op.RET]),
    u16(0), u16(0), u32(getUp.length), getUp,
    u16(0), u16(0), u32(setUp.length), setUp,
  ]);
  const proof = Buffer.alloc(32, 0x5a);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase9_vm_runtime_"));

  try {
    const native = compileNativeNodeAddon(malformed, compiled.opcodes, createRng(0x517cc1b7), {
      vmHardening: "standard",
      externalProof: proof,
    });
    const nativePath = path.join(directory, "malformed.node");
    fs.writeFileSync(nativePath, native.nodeBytes);
    const script = [
      "const m = { exports: {} };",
      "process.dlopen(m, " + JSON.stringify(nativePath) + ");",
      "const run = m.exports({ console }, Buffer.from(" + JSON.stringify(proof.toString("hex")) + ", 'hex'));",
      "const results = [];",
      "for (const id of [1, 2]) {",
      "  try { run(id, {}, [{}, () => {}, { exports: {} }, 'forged.js', '.']); results.push('unexpected'); }",
      "  catch (error) { results.push({ code: error.code, message: error.message }); }",
      "}",
      "process.stdout.write(JSON.stringify(results));",
    ].join("\n");
    const nativeResult = spawnSync(process.execPath, ["-e", script], {
      cwd: directory,
      encoding: "utf8",
      timeout: 60000,
      detached: true,
    });
    assert.equal(nativeResult.status, 0, nativeResult.stderr);
    assert.deepEqual(JSON.parse(nativeResult.stdout), [
      { code: "E0", message: "E0" },
      { code: "E0", message: "E0" },
    ]);

    const wasm = compileWasmModule(malformed, compiled.opcodes, createRng(0x27220a95), {
      externalProof: proof,
    });
    const bridgeName = "createPhase9MalformedWasm";
    const bridge = buildWasmBridgeSource(bridgeName, wasm.importMap);
      const makeWasm = new Function(bridge + "\nreturn " + bridgeName + ";")();
    const wasmRun = makeWasm(wasm.wasmBytes, { console }, proof);
    for (const id of [1, 2]) {
      assert.throws(
        () => wasmRun(id, {}, [{}, () => {}, { exports: {} }, "forged.js", directory]),
        (error) => error && error.message === "E0"
      );
    }

    const fallbackSource = buildJsVmSource(compiled.opcodes, "createPhase9MalformedFallback");
    const makeFallback = new Function(fallbackSource + "\nreturn createPhase9MalformedFallback;")();
    const fallbackRun = makeFallback(malformed, { console });
    for (const id of [1, 2]) {
      assert.throws(
        () => fallbackRun(id, {}, [{}, () => {}, { exports: {} }, "forged.js", directory]),
        (error) => error && error.message === "E0"
      );
    }
  } finally {
    proof.fill(0);
    malformed.fill(0);
    getUp.fill(0);
    setUp.fill(0);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("[PHASE-9][VM-03] native, WASM, and fallback runtimes reject parent slots beyond the captured frame", (t) => {
  const seedModule = {
    id: 0,
    filePath: path.join(process.cwd(), ".phase9-vm-slot-seed.js"),
    relPath: "phase9-vm-slot-seed.js",
    renamedSource: "module.exports = 1;",
    loweredSource: "module.exports = 1;",
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  const compiled = compileBundleToVM([seedModule], { rng: createRng(0xc0ac29b7) });
  const op = compiled.opcodes.nameToByte;
  const getUp = Buffer.concat([
    Buffer.from([op.GET_UP]), u16(1), u16(1), Buffer.from([op.RET]),
  ]);
  const setUp = Buffer.concat([
    Buffer.from([op.NEW_OBJ, op.SET_UP]), u16(1), u16(1), Buffer.from([op.RET]),
  ]);
  const proof = Buffer.alloc(32, 0x5c);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase9_vm_slot_"));

  function makeImage(childCode) {
    const parentCode = Buffer.from([op.CLOSURE, 1, 0, op.RET]);
    return Buffer.concat([
      u32(0),
      u32(3),
      u16(0), u16(1), u32(parentCode.length), parentCode,
      u16(0), u16(0), u32(childCode.length), childCode,
      // Expand the image-wide maximum to 2 while the captured parent frame
      // itself still has only one slot (indices 0..0).
      u16(0), u16(2), u32(1), Buffer.from([op.RET]),
    ]);
  }

  try {
    for (const [label, childCode] of [["GET_UP", getUp], ["SET_UP", setUp]]) {
      const malformed = makeImage(childCode);
      try {
        const native = compileNativeNodeAddon(malformed, compiled.opcodes,
          createRng(label === "GET_UP" ? 0x3c6ef372 : 0xa54ff53a), {
            vmHardening: "standard",
            externalProof: proof,
          });
        const nativePath = path.join(directory, label + ".node");
        fs.writeFileSync(nativePath, native.nodeBytes);
        const script = [
          "const m = { exports: {} };",
          "process.dlopen(m, " + JSON.stringify(nativePath) + ");",
          "const run = m.exports({ console }, Buffer.from(" + JSON.stringify(proof.toString("hex")) + ", 'hex'));",
          "const closure = run(0, {}, [{}, () => {}, { exports: {} }, 'forged.js', '.']);",
          "try { closure(); process.stdout.write('UNEXPECTED'); process.exitCode = 2; }",
          "catch (error) { process.stdout.write(JSON.stringify({ code: error.code, message: error.message })); }",
        ].join("\n");
        const nativeResult = spawnSync(process.execPath, ["-e", script], {
          cwd: directory, encoding: "utf8", timeout: 60000, detached: true,
        });
        assert.equal(nativeResult.status, 0, nativeResult.stderr);
        assert.deepEqual(JSON.parse(nativeResult.stdout), { code: "E0", message: "E0" });

        const wasm = compileWasmModule(malformed, compiled.opcodes,
          createRng(label === "GET_UP" ? 0x510e527f : 0x9b05688c), {
            externalProof: proof,
          });
        const bridgeName = "createPhase9SlotWasm";
        const bridge = buildWasmBridgeSource(bridgeName, wasm.importMap);
      const makeWasm = new Function(bridge + "\nreturn " + bridgeName + ";")();
        const wasmRun = makeWasm(wasm.wasmBytes, { console }, proof);
        const wasmClosure = wasmRun(0, {}, [{}, () => {}, { exports: {} }, "forged.js", directory]);
        assert.throws(() => wasmClosure(), (error) => error && error.message === "E0");

        const fallbackSource = buildJsVmSource(compiled.opcodes, "createPhase9SlotFallback");
        const makeFallback = new Function(fallbackSource + "\nreturn createPhase9SlotFallback;")();
        const fallbackRun = makeFallback(malformed, { console });
        const fallbackClosure = fallbackRun(0, {}, [{}, () => {}, { exports: {} }, "forged.js", directory]);
        assert.throws(() => fallbackClosure(), (error) => error && error.message === "E0");
      } finally {
        malformed.fill(0);
      }
    }
  } finally {
    proof.fill(0);
    getUp.fill(0);
    setUp.fill(0);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("[PHASE-9][VM-04] every operand-consuming opcode rejects stack underflow across native/WASM baseline and hardened tiers", (t) => {
  const seedModule = {
    id: 0,
    filePath: path.join(process.cwd(), ".phase9-vm-underflow-seed.js"),
    relPath: "phase9-vm-underflow-seed.js",
    renamedSource: "module.exports = 1;",
    loweredSource: "module.exports = 1;",
    isJson: false,
    hasAsyncGenerator: false,
    astTagged: new Set(),
    vmTagged: new Set(),
    origNameMap: new Map(),
  };
  const compiled = compileBundleToVM([seedModule], { rng: createRng(0x243f6a88) });
  const op = compiled.opcodes.nameToByte;
  const code = (opcode, ...operands) => Buffer.concat([
    Buffer.from([opcode]),
    ...operands,
  ]);
  const cases = [
    ["SET_LOC", code(op.SET_LOC, u16(0))],
    ["SET_UP", code(op.SET_UP, u16(1), u16(0))],
    ["SET_GLOBAL", code(op.SET_GLOBAL, u16(0), Buffer.from([0]))],
    ["POP", code(op.POP)],
    ["DUP", code(op.DUP)],
    ["DUP2", code(op.DUP2)],
    ["SWAP", code(op.SWAP)],
    ["NEW_ARR", code(op.NEW_ARR, u16(1))],
    ["GET_PROP", code(op.GET_PROP)],
    ["SET_PROP", code(op.SET_PROP)],
    ["DEL_PROP", code(op.DEL_PROP)],
    ["NEW_REGEX", code(op.NEW_REGEX)],
    ["NEG", code(op.NEG)],
    ["POS", code(op.POS)],
    ["NOT", code(op.NOT)],
    ["BIT_NOT", code(op.BIT_NOT)],
    ["TYPEOF", code(op.TYPEOF)],
    ["VOID", code(op.VOID)],
    ["ADD", code(op.ADD)],
    ["SUB", code(op.SUB)],
    ["MUL", code(op.MUL)],
    ["DIV", code(op.DIV)],
    ["MOD", code(op.MOD)],
    ["POW", code(op.POW)],
    ["BIT_AND", code(op.BIT_AND)],
    ["BIT_OR", code(op.BIT_OR)],
    ["BIT_XOR", code(op.BIT_XOR)],
    ["SHL", code(op.SHL)],
    ["SHR", code(op.SHR)],
    ["USHR", code(op.USHR)],
    ["EQ", code(op.EQ)],
    ["NEQ", code(op.NEQ)],
    ["SEQ", code(op.SEQ)],
    ["SNEQ", code(op.SNEQ)],
    ["LT", code(op.LT)],
    ["LTE", code(op.LTE)],
    ["GT", code(op.GT)],
    ["GTE", code(op.GTE)],
    ["IN", code(op.IN)],
    ["INSTANCEOF", code(op.INSTANCEOF)],
    ["JMP_FALSE", code(op.JMP_FALSE, u32(0))],
    ["JMP_TRUE", code(op.JMP_TRUE, u32(0))],
    ["THROW", code(op.THROW)],
    ["RET", code(op.RET)],
    ["CALL", code(op.CALL, u16(0))],
    ["CALL_METHOD", code(op.CALL_METHOD, u16(0))],
    ["NEW", code(op.NEW, u16(0))],
    ["FOR_IN_KEYS", code(op.FOR_IN_KEYS)],
  ];
  const image = serializeVmImage({
    constants: [{ tag: 5, value: "phase9UnderflowGlobal" }],
    functions: cases.map(([, bytecode]) => ({
      numParams: 0,
      numLocals: 1,
      code: bytecode,
    })),
  });
  const proof = Buffer.alloc(32, 0x63);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase9_vm_underflow_"));
  const runtimeArgs = "[{}, () => {}, { exports: {} }, 'underflow.js', '.']";

  function assertErrorList(results, tier) {
    assert.equal(results.length, cases.length, tier + " result count");
    for (let i = 0; i < results.length; i++) {
      assert.deepEqual(results[i], { code: "E0", message: "E0" },
        tier + " " + cases[i][0] + " must fail closed before reading outside its stack");
    }
  }

  try {
    for (const level of ["off", "standard"]) {
      const native = compileNativeNodeAddon(image, compiled.opcodes,
        createRng(level === "off" ? 0x13198a2e : 0x03707344), {
          vmHardening: level,
          externalProof: proof,
        });
      const nativePath = path.join(directory, "underflow-" + level + ".node");
      fs.writeFileSync(nativePath, native.nodeBytes);
      const nativeScript = [
        "const m = { exports: {} };",
        "process.dlopen(m, " + JSON.stringify(nativePath) + ");",
        "const run = m.exports({ console }, Buffer.from(" + JSON.stringify(proof.toString("hex")) + ", 'hex'));",
        "const results = [];",
        "for (let id = 0; id < " + cases.length + "; id++) {",
        "  try { run(id, {}, " + runtimeArgs + "); results.push({ code: 'UNEXPECTED', message: 'returned' }); }",
        "  catch (error) { results.push({ code: error.code, message: error.message }); }",
        "}",
        "process.stdout.write(JSON.stringify(results));",
      ].join("\n");

      const nativeResult = spawnSync(process.execPath, ["-e", nativeScript], {
        cwd: directory, encoding: "utf8", timeout: 120000, detached: true,
      });
      assert.equal(nativeResult.status, 0, level + " native: " + nativeResult.stderr);
      assertErrorList(JSON.parse(nativeResult.stdout), "native/" + level);

      const wasm = compileWasmModule(image, compiled.opcodes,
        createRng(level === "off" ? 0xa4093822 : 0x299f31d0), {
          vmHardening: level,
          externalProof: proof,
        });
      const bridgeName = "createPhase9UnderflowWasm" + (level === "off" ? "Base" : "Hardened");
      const bridge = buildWasmBridgeSource(bridgeName, wasm.importMap);
      const makeWasm = new Function(bridge + "\nreturn " + bridgeName + ";")();

      const wasmRun = makeWasm(wasm.wasmBytes, { console }, proof);
      for (let id = 0; id < cases.length; id++) {
        assert.throws(
          () => wasmRun(id, {}, [{}, () => {}, { exports: {} }, "underflow.js", directory]),
          (error) => error && error.message === "E0",
          "wasm/" + level + " " + cases[id][0]
        );
      }
    }

    const fallbackSource = buildJsVmSource(compiled.opcodes, "createPhase9UnderflowFallback");
    const makeFallback = new Function(fallbackSource + "\nreturn createPhase9UnderflowFallback;")();

    const fallbackRun = makeFallback(image, { console });
    for (let id = 0; id < cases.length; id++) {
      assert.throws(
        () => fallbackRun(id, undefined, [], null, null, null),
        (error) => error && error.message === "E0",
        "fallback " + cases[id][0]
      );
    }
  } finally {
    proof.fill(0);
    image.fill(0);
    for (const [, bytecode] of cases) bytecode.fill(0);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("[PHASE-9][CRYPTO-01] deterministic AEAD and HPKE differential corpus matches native and WASM providers", () => {
  const random = createDeterministicRandom(0x3c6ef372);
  for (let i = 0; i < 128; i++) {
    const key = random.bytes(32);
    const nonce = random.bytes(12);
    const aad = random.bytes(random.next() % 129);
    const plaintext = random.bytes(1 + (random.next() % 513));
    let nativeCiphertext;
    let wasmCiphertext;
    let nativePlaintext;
    let wasmPlaintext;
    let badTag;
    try {
      nativeCiphertext = provider.aeadEncrypt(key, nonce, aad, plaintext);
      wasmCiphertext = wasmProvider.aeadEncrypt(key, nonce, aad, plaintext);
      assert.deepEqual(wasmCiphertext, nativeCiphertext);
      nativePlaintext = provider.aeadDecrypt(key, nonce, aad, nativeCiphertext);
      wasmPlaintext = wasmProvider.aeadDecrypt(key, nonce, aad, wasmCiphertext);
      assert.deepEqual(nativePlaintext, plaintext);
      assert.deepEqual(wasmPlaintext, plaintext);
      badTag = Buffer.from(wasmCiphertext);
      badTag[badTag.length - 1] ^= 1;
      assert.throws(() => provider.aeadDecrypt(key, nonce, aad, badTag));
      assert.throws(() => wasmProvider.aeadDecrypt(key, nonce, aad, badTag));
    } finally {
      key.fill(0); nonce.fill(0); aad.fill(0); plaintext.fill(0);
      if (nativeCiphertext) nativeCiphertext.fill(0);
      if (wasmCiphertext) wasmCiphertext.fill(0);
      if (nativePlaintext) nativePlaintext.fill(0);
      if (wasmPlaintext) wasmPlaintext.fill(0);
      if (badTag) badTag.fill(0);
    }
  }

  for (let i = 0; i < 32; i++) {
    const ephemeralPrivateKey = random.bytes(32);
    const recipientPrivateKey = random.bytes(32);
    const info = random.bytes(random.next() % 65);
    const aad = random.bytes(random.next() % 33);
    const plaintext = random.bytes(1 + (random.next() % 257));
    let recipientPublicKey;
    let nativeSeal;
    let wasmSeal;
    let nativeOpened;
    let wasmOpened;
    try {
      recipientPublicKey = provider.x25519Public(recipientPrivateKey);
      nativeSeal = provider.hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext);
      wasmSeal = wasmProvider.hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext);
      assert.deepEqual(wasmSeal.enc, nativeSeal.enc);
      assert.deepEqual(wasmSeal.ciphertext, nativeSeal.ciphertext);
      nativeOpened = provider.hpkeOpen(nativeSeal.enc, recipientPrivateKey, info, aad, nativeSeal.ciphertext);
      wasmOpened = wasmProvider.hpkeOpen(wasmSeal.enc, recipientPrivateKey, info, aad, wasmSeal.ciphertext);
      assert.deepEqual(nativeOpened, plaintext);
      assert.deepEqual(wasmOpened, plaintext);
    } finally {
      ephemeralPrivateKey.fill(0); recipientPrivateKey.fill(0);
      info.fill(0); aad.fill(0); plaintext.fill(0);
      if (recipientPublicKey) recipientPublicKey.fill(0);
      if (nativeSeal) { nativeSeal.enc.fill(0); nativeSeal.ciphertext.fill(0); }
      if (wasmSeal) { wasmSeal.enc.fill(0); wasmSeal.ciphertext.fill(0); }
      if (nativeOpened) nativeOpened.fill(0);
      if (wasmOpened) wasmOpened.fill(0);
    }
  }
});

test("[PHASE-9][CRYPTO-02] plaintext outputs are length-checked and wiped if post-authentication result construction fails", () => {
  const key = Buffer.alloc(32, 0x37);
  const payload = Buffer.from("phase-nine-provider-output-validation");
  const sealed = sealPayload(payload, { mode: "key", key }, provider);
  let exported = null;
  let dataEncryptionKey = null;
  let recipientPrivateKey = null;
  let recipientPublicKey = null;
  let recipientEnvelope = null;
  try {
    exported = openPayload(sealed, { mode: "key", key }, provider, { includeDek: true });
    dataEncryptionKey = Buffer.from(exported.dataEncryptionKey);

    for (const useDek of [false, true]) {
      let plaintextOutput = null;
      let decryptCount = 0;
      const spyProvider = {
        aeadEncrypt: provider.aeadEncrypt,
        aeadDecrypt(...args) {
          decryptCount++;
          const result = provider.aeadDecrypt(...args);
          if (!useDek && decryptCount === 1) return result;
          plaintextOutput = result;
          Buffer.from = function (value, ...rest) {
            if (Buffer.isBuffer(value) && value.length === 16) {
              throw new Error("simulated metadata-copy failure");
            }
            return Reflect.apply(originalFrom, Buffer, [value, ...rest]);
          };
          return result;
        },
        argon2id: provider.argon2id,
        hpkeSeal: provider.hpkeSeal,
        hpkeOpen: provider.hpkeOpen,
        x25519Public: provider.x25519Public,
        wipe: provider.wipe,
      };
      const originalFrom = Buffer.from;
      try {
        assert.throws(() => {
          if (useDek) {
            return require("../../src/crypto/crypto").openPayloadWithDek(sealed, dataEncryptionKey, spyProvider);
          }
          return openPayload(sealed, { mode: "key", key }, spyProvider);
        }, (error) => error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED");
        assert.ok(Buffer.isBuffer(plaintextOutput));
        assert.ok(plaintextOutput.every((byte) => byte === 0),
          "a plaintext Buffer must be wiped if the final result cannot be constructed");
      } finally {
        Buffer.from = originalFrom;
      }
    }

    let invalidOutput = Buffer.alloc(payload.length - 1, 0x41);
    let callCount = 0;
    const invalidProvider = {
      aeadEncrypt: provider.aeadEncrypt,
      aeadDecrypt(...args) {
        callCount++;
        if (callCount === 1) return provider.aeadDecrypt(...args);
        return invalidOutput;
      },
      argon2id: provider.argon2id,
      hpkeSeal: provider.hpkeSeal,
      hpkeOpen: provider.hpkeOpen,
      x25519Public: provider.x25519Public,
      wipe: provider.wipe,
    };
    assert.throws(
      () => openPayload(sealed, { mode: "key", key }, invalidProvider),
      (error) => error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED"
    );
    assert.ok(invalidOutput.every((byte) => byte === 0),
      "wrong-sized plaintext from a provider must be wiped before rejection");
    invalidOutput = null;

    let invalidDekOutput = Buffer.alloc(payload.length - 1, 0x42);
    const invalidDekProvider = {
      aeadEncrypt: provider.aeadEncrypt,
      aeadDecrypt() { return invalidDekOutput; },
      argon2id: provider.argon2id,
      hpkeSeal: provider.hpkeSeal,
      hpkeOpen: provider.hpkeOpen,
      x25519Public: provider.x25519Public,
      wipe: provider.wipe,
    };
    assert.throws(
      () => require("../../src/crypto/crypto").openPayloadWithDek(sealed, dataEncryptionKey, invalidDekProvider),
      (error) => error && error.code === "ERR_JSCLOAK_UNLOCK_FAILED"
    );
    assert.ok(invalidDekOutput.every((byte) => byte === 0));
    invalidDekOutput = null;

    // A caller cannot turn the 16-recipient envelope bound into unbounded work
    // by supplying an arbitrarily large private-key array to the public API.
    recipientPrivateKey = Buffer.alloc(32, 0x11);
    recipientPublicKey = provider.x25519Public(recipientPrivateKey);
    recipientEnvelope = sealPayload(payload, {
      mode: "recipients",
      publicKeys: [recipientPublicKey],
    }, provider);
    let x25519Calls = 0;
    const recipientSpy = {
      aeadEncrypt: provider.aeadEncrypt,
      aeadDecrypt: provider.aeadDecrypt,
      argon2id: provider.argon2id,
      hpkeSeal: provider.hpkeSeal,
      hpkeOpen: provider.hpkeOpen,
      x25519Public(...args) {
        x25519Calls++;
        return provider.x25519Public(...args);
      },
      wipe: provider.wipe,
    };
    const tooManyKeys = Array.from({ length: 17 }, () => Buffer.alloc(32, 0x22));
    try {
      assert.throws(
        () => openPayload(recipientEnvelope, { mode: "recipients", privateKeys: tooManyKeys }, recipientSpy),
        TypeError
      );
      assert.equal(x25519Calls, 0);
    } finally {
      for (const privateKey of tooManyKeys) privateKey.fill(0);
    }
  } finally {
    key.fill(0);
    payload.fill(0);
    sealed.fill(0);
    if (dataEncryptionKey) dataEncryptionKey.fill(0);
    if (exported) {
      exported.plaintext.fill(0);
      exported.dataEncryptionKey.fill(0);
    }
    if (recipientPrivateKey) recipientPrivateKey.fill(0);
    if (recipientPublicKey) recipientPublicKey.fill(0);
    if (recipientEnvelope) recipientEnvelope.fill(0);
  }
});

test("[PHASE-9][WASM-01] copied cryptographic outputs are wiped if arena reset traps", () => {
  const wasmBytes = fs.readFileSync(WASM_PROVIDER_PATH);
  const originalInstance = WebAssembly.Instance;
  const originalFrom = Buffer.from;
  const copiedOutputs = [];
  try {
    WebAssembly.Instance = function (module, imports) {
      const instance = new originalInstance(module, imports);
      const exports = {};
      for (const name of Object.keys(instance.exports)) {
        exports[name] = name === "w_reset"
          ? () => { throw new Error("simulated WASM reset trap"); }
          : instance.exports[name];
      }
      return { exports };
    };
    Buffer.from = function (value, ...args) {
      const result = Reflect.apply(originalFrom, Buffer, [value, ...args]);
      if (ArrayBuffer.isView(value) && !Buffer.isBuffer(value) && Buffer.isBuffer(result)) {
        copiedOutputs.push(result);
      }
      return result;
    };
    const faultProvider = createWasmProvider(wasmBytes);
    assert.throws(
      () => faultProvider.aeadEncrypt(
        Buffer.alloc(32, 0x11),
        Buffer.alloc(12, 0x22),
        Buffer.from("phase9-wasm-reset"),
        Buffer.from("output that must be wiped")
      ),
      /simulated WASM reset trap/
    );
    assert.ok(copiedOutputs.length > 0, "the operation must copy its output before reset");
    assert.ok(copiedOutputs.every((output) => output.every((byte) => byte === 0)),
      "every copied output must be wiped when reset aborts the return");
  } finally {
    WebAssembly.Instance = originalInstance;
    Buffer.from = originalFrom;
    for (const output of copiedOutputs) output.fill(0);
  }
});

test("[PHASE-9][WASM-02] WASM adapter applies per-input policy limits before copying", () => {
  const key = Buffer.alloc(32, 0x31);
  const nonce = Buffer.alloc(12, 0x42);
  const plaintext = Buffer.from("bounded-adapter-input");
  const aad = new Uint8Array(1024 * 1024 + 1);
  const info = new Uint8Array(4097);
  const password = new Uint8Array(1025);
  assert.throws(() => wasmProvider.aeadEncrypt(key, nonce, aad, plaintext),
    /AAD exceeds the provider input limit/);
  assert.throws(() => wasmProvider.hpkeSeal(key, key, info, Buffer.alloc(0), plaintext),
    /HPKE info exceeds the provider input limit/);
  assert.throws(() => wasmProvider.argon2id(password, Buffer.alloc(16), 32, 1, 1),
    /password exceeds the provider input limit/);
  assert.throws(() => wasmProvider.x25519Public(new Uint8Array(33)),
    /private key must be exactly 32 bytes/);
  key.fill(0); nonce.fill(0); plaintext.fill(0);
  aad.fill(0); info.fill(0); password.fill(0);
});

test("[PHASE-9][KDF-01] hostile Argon2 metadata is rejected before the provider runs", () => {
  const password = Buffer.from("phase-nine-KDF-boundary");
  const valid = sealPayload(Buffer.from("protected KDF fixture"), {
    mode: "password",
    password,
  }, provider, { argon2: { memoryKiB: 32, passes: 2, lanes: 1 } });
  let argonCalls = 0;
  const spyProvider = {
    aeadEncrypt: provider.aeadEncrypt,
    aeadDecrypt: provider.aeadDecrypt,
    hpkeSeal: provider.hpkeSeal,
    hpkeOpen: provider.hpkeOpen,
    x25519Public: provider.x25519Public,
    wipe: provider.wipe,
    argon2id(...args) {
      argonCalls++;
      return provider.argon2id(...args);
    },
  };
  try {
    const paramsOffset = envelope.FIXED_HEADER_BYTES + envelope.SALT_BYTES;
    const invalidParameters = [
      [[0, 64 * 1024 + 1]],
      [[0, 64 * 1024], [4, 5]],
      [[0, 0xffffffff]],
    ];
    for (const writes of invalidParameters) {
      const invalid = Buffer.from(valid);
      try {
        for (const [offset, value] of writes) {
          invalid.writeUInt32LE(value, paramsOffset + offset);
        }
        assert.throws(() => openPayload(invalid, { mode: "password", password }, spyProvider),
          envelope.EnvelopeFormatError);
      } finally {
        invalid.fill(0);
      }
    }
    assert.equal(argonCalls, 0, "out-of-policy KDF parameters must be rejected before the provider runs");
  } finally {
    valid.fill(0);
    password.fill(0);
  }
});

test("[PHASE-9][MEM-01] portable JS fallback clears the original decrypted VM image after snapshot construction", () => {
  const loaderSource = fs.readFileSync(
    path.join(__dirname, "../../src/runtime/minimal_crypto_loader_portable.js"), "utf8"
  );
  assert.ok(loaderSource.includes("try { return _buildJsVm(bundle.vmImage, globals); } catch (_) { return null; }"));
  assert.ok(loaderSource.includes("finally { bundle.vmImage.fill(0); }"));
  assert.ok(loaderSource.includes("finally { bundle.vmImage.fill(0); }"),
    "the original VM image must be cleared immediately after JS VM snapshot construction");
  assert.ok(loaderSource.includes("bundle.nativeBytes.fill(0); bundle.wasmBytes.fill(0); bundle.vmImage.fill(0);"),
    "all decrypted runtime components must be cleared after tier selection, including incompatible tiers");
});

test("[PHASE-9][TTY-01] unavailable controlling terminals are normalized without leaking raw-mode errors", async () => {
  const prompt = require("../../src/runtime/credential_prompt");
  const unavailable = () => {
    const error = new Error("terminal unavailable");
    error.code = "ERR_JSCLOAK_TTY_UNAVAILABLE";
    throw error;
  };
  assert.equal(await prompt.promptCredential("0123456789abcdef01234567", "key format", {
    terminalFactory: unavailable,
    platform: "win32",
  }), null);
  assert.equal(await prompt.promptRemember("0123456789abcdef01234567", {
    terminalFactory: unavailable,
    platform: "win32",
  }), null);
});

test("[PHASE-9][AUTH-01] unauthenticated header, nonce, ciphertext, and tag mutations never reach application side effects", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase9_auth_"));
  const input = path.join(directory, "app.js");
  const artifact = path.join(directory, "app_locked.js");
  const marker = path.join(directory, "application-executed.marker");
  const key = Buffer.alloc(32, 0x4b);
  const markerLiteral = JSON.stringify(marker);

  try {
    fs.writeFileSync(input,
      "require('node:fs').writeFileSync(" + markerLiteral + ", 'EXECUTED');\n" +
      "process.stdout.write('PHASE9_APPLICATION_EXECUTED\\n');\n",
      "utf8"
    );
    protectProject(input, artifact, {
      profile: "native",
      lockedMode: "key",
      recoveryKey: key,
      quiet: true,
    });

    const source = fs.readFileSync(artifact, "utf8");
    const match = source.match(/\bvar\s+_sealed\s*=\s*Buffer\.from\("([A-Za-z0-9+/=]+)"\s*,\s*"base64"\s*\);/);
    assert.ok(match, "native minimal loader must expose one sealed-envelope literal");
    const sealed = Buffer.from(match[1], "base64");
    const parsed = envelope.parseEnvelope(sealed);
    const mutations = [
      ["authenticated-bundle-id", 20],
      ["payload-nonce", 36],
      ["ciphertext", parsed.headerLength + 2],
      ["authentication-tag", sealed.length - 1],
    ];

    for (const [label, offset] of mutations) {
      const damaged = Buffer.from(sealed);
      damaged[offset] ^= 0x80;
      const damagedSource = source.replace(
        match[0],
        'var _sealed = Buffer.from("' + damaged.toString("base64") + '", "base64");'
      );
      const damagedArtifact = path.join(directory, label + ".js");
      fs.writeFileSync(damagedArtifact, damagedSource, { mode: 0o700 });
      const result = spawnSync(process.execPath, [damagedArtifact], {
        cwd: directory,
        encoding: "utf8",
        timeout: 60000,
        detached: true,
        env: {
          ...process.env,
          JSCLOAK_KEY: key.toString("base64url"),
        },
      });
      assert.notEqual(result.status, 0, label + " must fail authentication");
      assert.match(result.stderr, /Unable to unlock: the credential is invalid or the protected payload is damaged/,
        label + " must not disclose whether header or ciphertext authentication failed");
      assert.doesNotMatch(result.stdout, /PHASE9_APPLICATION_EXECUTED/,
        label + " must not execute application code");
      assert.equal(fs.existsSync(marker), false,
        label + " must not produce an application side effect or expose partial plaintext");
      damaged.fill(0);
    }
    sealed.fill(0);
  } finally {
    key.fill(0);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
