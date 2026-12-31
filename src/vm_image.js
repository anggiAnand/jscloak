"use strict";

const MAX_VM_IMAGE_BYTES = 64 * 1024 * 1024;
const MAX_VM_CONSTANTS = 0x10000;
const MAX_VM_FUNCTIONS = 0x10000;
const VM_IMAGE_MAGIC_V2 = 0x3243534a; // ASCII JSC2 in little-endian byte order.
const VM_IMAGE_VERSION_V2 = 2;
const VM_FUSED_BINARY_OPS = Object.freeze([
  "ADD", "SUB", "MUL", "DIV", "MOD", "POW",
  "BIT_AND", "BIT_OR", "BIT_XOR", "SHL", "SHR", "USHR",
  "EQ", "NEQ", "SEQ", "SNEQ", "LT", "LTE", "GT", "GTE", "IN", "INSTANCEOF",
]);
const VM_FUSED_BINARY_OPCODE_NAMES = Object.freeze(
  VM_FUSED_BINARY_OPS.map((name) => `CONST_PAIR_${name}`)
);

const VM_OPCODE_SCHEMA_KIND = Object.freeze({
  INVALID: 0,
  NO_OPERAND: 1,
  U16_IMMEDIATE: 2,
  U16_CONSTANT: 3,
  U16_LOCAL: 4,
  U16_FUNCTION: 5,
  GLOBAL_ASSIGN: 6,
  UPVALUE: 7,
  RELATIVE_BRANCH: 8,
  CONST_PAIR_BINARY: 9,
});

// Numeric parser contract. Names remain build-time metadata only and are never
// embedded in a production fallback artifact.
const K = VM_OPCODE_SCHEMA_KIND;
const VM_OPCODE_SCHEMA_BY_NAME = Object.freeze({
  CONST: K.U16_CONSTANT, GET_LOC: K.U16_LOCAL, SET_LOC: K.U16_LOCAL,
  GET_UP: K.UPVALUE, SET_UP: K.UPVALUE, GET_GLOBAL: K.U16_CONSTANT,
  SET_GLOBAL: K.GLOBAL_ASSIGN, TYPEOF_GLOBAL: K.U16_CONSTANT,
  GET_THIS: K.NO_OPERAND, GET_ARGS: K.NO_OPERAND, GET_SELF: K.NO_OPERAND,
  POP: K.NO_OPERAND, DUP: K.NO_OPERAND, DUP2: K.NO_OPERAND,
  SWAP: K.NO_OPERAND, NEW_OBJ: K.NO_OPERAND, NEW_ARR: K.U16_IMMEDIATE,
  GET_PROP: K.NO_OPERAND, SET_PROP: K.NO_OPERAND, DEL_PROP: K.NO_OPERAND,
  NEW_REGEX: K.NO_OPERAND, NEG: K.NO_OPERAND, POS: K.NO_OPERAND,
  NOT: K.NO_OPERAND, BIT_NOT: K.NO_OPERAND, TYPEOF: K.NO_OPERAND,
  VOID: K.NO_OPERAND, ADD: K.NO_OPERAND, SUB: K.NO_OPERAND,
  MUL: K.NO_OPERAND, DIV: K.NO_OPERAND, MOD: K.NO_OPERAND,
  POW: K.NO_OPERAND, BIT_AND: K.NO_OPERAND, BIT_OR: K.NO_OPERAND,
  BIT_XOR: K.NO_OPERAND, SHL: K.NO_OPERAND, SHR: K.NO_OPERAND,
  USHR: K.NO_OPERAND, EQ: K.NO_OPERAND, NEQ: K.NO_OPERAND,
  SEQ: K.NO_OPERAND, SNEQ: K.NO_OPERAND, LT: K.NO_OPERAND,
  LTE: K.NO_OPERAND, GT: K.NO_OPERAND, GTE: K.NO_OPERAND,
  IN: K.NO_OPERAND, INSTANCEOF: K.NO_OPERAND, JMP: K.RELATIVE_BRANCH,
  JMP_FALSE: K.RELATIVE_BRANCH, JMP_TRUE: K.RELATIVE_BRANCH,
  PUSH_TRY: K.RELATIVE_BRANCH, POP_TRY: K.NO_OPERAND,
  THROW: K.NO_OPERAND, RET: K.NO_OPERAND, CALL: K.U16_IMMEDIATE,
  CALL_METHOD: K.U16_IMMEDIATE, NEW: K.U16_IMMEDIATE,
  CLOSURE: K.U16_FUNCTION, FOR_IN_KEYS: K.NO_OPERAND,
  GET_CTX: K.NO_OPERAND,
  ...Object.fromEntries(VM_FUSED_BINARY_OPCODE_NAMES.map((name) => [name, K.CONST_PAIR_BINARY])),
});

const VM_OPCODE_STACK_NEED_BY_NAME = Object.freeze({
  SET_LOC: 1, SET_UP: 1, SET_GLOBAL: 1, POP: 1, DUP: 1,
  DUP2: 2, SWAP: 2, GET_PROP: 2, DEL_PROP: 2, NEW_REGEX: 2,
  NEG: 1, POS: 1, NOT: 1, BIT_NOT: 1, TYPEOF: 1, VOID: 1,
  ADD: 2, SUB: 2, MUL: 2, DIV: 2, MOD: 2, POW: 2, BIT_AND: 2,
  BIT_OR: 2, BIT_XOR: 2, SHL: 2, SHR: 2, USHR: 2, EQ: 2,
  NEQ: 2, SEQ: 2, SNEQ: 2, LT: 2, LTE: 2, GT: 2, GTE: 2,
  IN: 2, INSTANCEOF: 2, JMP_FALSE: 1, JMP_TRUE: 1,
  THROW: 1, RET: 1, FOR_IN_KEYS: 1, SET_PROP: 3,
  NEW_ARR: 4, CALL: 5, NEW: 5, CALL_METHOD: 6,
});

function createVmOpcodeSchema(opcodes) {
  let nameToByte = opcodes && opcodes.nameToByte;
  if ((!nameToByte || typeof nameToByte !== "object" || Array.isArray(nameToByte)) &&
      opcodes && opcodes.byteToName && typeof opcodes.byteToName === "object") {
    nameToByte = Object.create(null);
    for (const [byte, name] of Object.entries(opcodes.byteToName)) {
      nameToByte[name] = Number(byte);
    }
  }
  if (!nameToByte || typeof nameToByte !== "object" || Array.isArray(nameToByte)) {
    throw new Error("E0");
  }
  const schema = new Uint8Array(256);
  const used = new Set();
  for (const [name, byte] of Object.entries(nameToByte)) {
    const kind = VM_OPCODE_SCHEMA_BY_NAME[name];
    const stackNeed = VM_OPCODE_STACK_NEED_BY_NAME[name] || 0;
    if (!kind || stackNeed > 6 || !Number.isInteger(byte) ||
        byte < 0 || byte > 255 || used.has(byte)) {
      throw new Error("E0");
    }
    used.add(byte);
    schema[byte] = kind | (stackNeed << 4);
  }
  return schema;
}

/**
 * Self-contained parser embedded into the pure-JS fallback interpreter.
 * It deliberately depends only on the supplied byte view and numeric schema.
 */
function parseVmImageRuntime(bytes, opcodeSchema) {
  function bad() { throw new Error("E0"); }
  const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
  const typedArrayGetters = Object.freeze({
    tag: Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag).get,
    buffer: Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer").get,
    byteOffset: Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset").get,
    byteLength: Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength").get,
  });
  const maxBytes = 64 * 1024 * 1024;
  const vmImageMagicV2 = 0x3243534a;
  const vmImageVersionV2 = 2;
  let schemaBacking;
  let schemaOffset;
  let schemaLength;
  let schemaTag;
  try {
    schemaTag = typedArrayGetters.tag.call(opcodeSchema);
    schemaBacking = typedArrayGetters.buffer.call(opcodeSchema);
    schemaOffset = typedArrayGetters.byteOffset.call(opcodeSchema);
    schemaLength = typedArrayGetters.byteLength.call(opcodeSchema);
  } catch {
    bad();
  }
  if (schemaTag !== "Uint8Array" || schemaLength !== 256) bad();
  try {
    const stableSchema = new Uint8Array(256);
    stableSchema.set(new Uint8Array(schemaBacking, schemaOffset, schemaLength));
    opcodeSchema = stableSchema;
  } catch {
    bad();
  }
  for (let i = 0; i < 256; i++) {
    if ((opcodeSchema[i] & 0x0f) > 9 || (opcodeSchema[i] >>> 4) > 6) bad();
  }

  // Read only genuine typed-array dimensions. Caller-defined .length/.buffer
  // getters and proxies must not influence the parser's allocation bounds.
  let backing;
  let byteOffset;
  let byteLength;
  let tag;
  try {
    tag = typedArrayGetters.tag.call(bytes);
    backing = typedArrayGetters.buffer.call(bytes);
    byteOffset = typedArrayGetters.byteOffset.call(bytes);
    byteLength = typedArrayGetters.byteLength.call(bytes);
  } catch {
    bad();
  }
  if (tag !== "Uint8Array" || !Number.isSafeInteger(byteLength) ||
      byteLength < 8 || byteLength > maxBytes) bad();

  // Snapshot before parsing so detached views and concurrent mutation cannot
  // change record boundaries after the initial bounds check.
  let stableBytes;
  try {
    stableBytes = new Uint8Array(byteLength);
    stableBytes.set(new Uint8Array(backing, byteOffset, byteLength));
  } catch {
    bad();
  }
  bytes = stableBytes;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = byteLength;
  let offset = 0;
  function need(count) {
    if (!Number.isSafeInteger(count) || count < 0 || offset > length - count) bad();
  }
  function ru8() { need(1); return bytes[offset++]; }
  function ru16() { need(2); const v = view.getUint16(offset, true); offset += 2; return v; }
  function ru32() { need(4); const v = view.getUint32(offset, true); offset += 4; return v; }
  function rf64() { need(8); const v = view.getFloat64(offset, true); offset += 8; return v; }

  const firstWord = ru32();
  let version = 1;
  let constantCount = firstWord;
  if (firstWord === vmImageMagicV2) {
    version = ru32();
    if (version !== vmImageVersionV2) bad();
    constantCount = ru32();
  }
  if (constantCount > 0x10000 || constantCount > length - offset) bad();
  const consts = new Array(constantCount);
  const constantRecords = new Array(constantCount);
  const td = new TextDecoder("utf-8", { ignoreBOM: true });
  for (let i = 0; i < constantCount; i++) {
    const tag = ru8();
    let value;
    let recordValue;
    if (tag === 0) value = recordValue = undefined;
    else if (tag === 1) value = recordValue = null;
    else if (tag === 2) value = recordValue = false;
    else if (tag === 3) value = recordValue = true;
    else if (tag === 4) value = recordValue = rf64();
    else if (tag === 5 || tag === 6) {
      const size = ru32();
      need(size);
      const raw = td.decode(bytes.subarray(offset, offset + size));
      offset += size;
      recordValue = raw;
      if (tag === 5) value = raw;
      else {
        try { value = BigInt(raw); } catch (_) { bad(); }
      }
    } else bad();
    consts[i] = value;
    constantRecords[i] = { tag, value: recordValue };
  }

  const functionCount = ru32();
  if (functionCount > 0x10000 || functionCount > Math.floor((length - offset) / 8)) bad();
  const functionsOffset = offset;
  const funcs = new Array(functionCount);
  let maxLocals = 0;
  for (let i = 0; i < functionCount; i++) {
    const np = ru16();
    const nl = ru16();
    const clen = ru32();
    if (np > nl) bad();
    need(clen);
    const code = bytes.subarray(offset, offset + clen);
    offset += clen;
    maxLocals = Math.max(maxLocals, nl);
    funcs[i] = {
      np,
      nl,
      code,
      dv: new DataView(code.buffer, code.byteOffset || 0, code.byteLength),
    };
  }
  if (offset !== length) bad();

  for (const fn of funcs) {
    const code = fn.code;
    const cv = fn.dv;
    const boundaries = new Uint8Array(code.length + 1);
    const jumps = [];
    let ip = 0;
    while (ip < code.length) {
      boundaries[ip] = 1;
      const kind = opcodeSchema[code[ip++]] & 0x0f;
      if (kind === 1) {
        // No operands.
      } else if (kind === 2) {
        if (ip + 2 > code.length) bad();
        ip += 2;
      } else if (kind === 3 || kind === 4 || kind === 5) {
        if (ip + 2 > code.length) bad();
        const operand = cv.getUint16(ip, true);
        if (kind === 3 && operand >= constantCount) bad();
        if (kind === 4 && operand >= fn.nl) bad();
        if (kind === 5 && operand >= functionCount) bad();
        ip += 2;
      } else if (kind === 6) {
        if (ip + 3 > code.length) bad();
        const idx = cv.getUint16(ip, true);
        if (idx >= constantCount || code[ip + 2] > 1) bad();
        ip += 3;
      } else if (kind === 7) {
        if (ip + 4 > code.length) bad();
        const depth = cv.getUint16(ip, true);
        const slot = cv.getUint16(ip + 2, true);
        if (depth === 0 || depth >= functionCount || slot >= maxLocals) bad();
        ip += 4;
      } else if (kind === 8) {
        if (ip + 4 > code.length) bad();
        jumps.push({ base: ip + 4, relative: cv.getInt32(ip, true) });
        ip += 4;
      } else if (kind === 9) {
        if (version !== vmImageVersionV2 || ip + 4 > code.length) bad();
        const left = cv.getUint16(ip, true);
        const right = cv.getUint16(ip + 2, true);
        if (left >= constantCount || right >= constantCount) bad();
        ip += 4;
      } else {
        bad();
      }
    }
    boundaries[code.length] = 1;
    for (const jump of jumps) {
      const target = jump.base + jump.relative;
      if (!Number.isSafeInteger(target) || target < 0 || target > code.length || boundaries[target] !== 1) bad();
    }
  }

  return { version, consts, constantRecords, funcs, constantCount, functionCount, functionsOffset, byteLength: length };
}

function parseVmImage(image, opcodes) {
  const opcodeSchema = createVmOpcodeSchema(opcodes);
  const parsed = parseVmImageRuntime(image, opcodeSchema);
  return {
    version: parsed.version,
    byteLength: parsed.byteLength,
    constantCount: parsed.constantCount,
    functionCount: parsed.functionCount,
    functionsOffset: parsed.functionsOffset,
    constants: parsed.constantRecords,
    functions: parsed.funcs.map((fn, index) => ({
      index,
      numParams: fn.np,
      numLocals: fn.nl,
      code: Buffer.from(fn.code.buffer, fn.code.byteOffset, fn.code.byteLength),
    })),
  };
}

function getVmFusedOpcodeNames(image, opcodes) {
  try {
    const parsed = parseVmImage(image, opcodes);
    const schema = createVmOpcodeSchema(opcodes);
    const used = new Set();
    const operandLengths = { 1: 0, 2: 2, 3: 2, 4: 2, 5: 2, 6: 3, 7: 4, 8: 4, 9: 4 };
    for (const fn of parsed.functions) {
      const code = fn.code;
      let ip = 0;
      while (ip < code.length) {
        const opcode = code[ip++];
        const kind = schema[opcode] & 0x0f;
        if (kind === 9) used.add(opcodes.byteToName[opcode]);
        const operandLength = operandLengths[kind];
        if (operandLength === undefined || ip + operandLength > code.length) return [];
        ip += operandLength;
      }
    }
    return VM_FUSED_BINARY_OPCODE_NAMES.filter((name) => used.has(name));
  } catch {
    // Malformed-image fixtures are intentionally still compiled into a reader
    // that rejects them at runtime. They simply receive no fused-handler clones.
    return [];
  }
}

function serializeVmImage(parsed) {
  function invalid() { throw new Error("E0"); }
  if (!parsed || !Array.isArray(parsed.constants) || !Array.isArray(parsed.functions) ||
      parsed.constants.length > MAX_VM_CONSTANTS ||
      parsed.functions.length > MAX_VM_FUNCTIONS) invalid();

  function copyCodeBytes(value) {
    const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
    const typedArrayGetters = {
      tag: Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag).get,
      buffer: Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer").get,
      byteOffset: Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset").get,
      byteLength: Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength").get,
    };
    let tag;
    let backing;
    let byteOffset;
    let byteLength;
    try {
      tag = typedArrayGetters.tag.call(value);
      backing = typedArrayGetters.buffer.call(value);
      byteOffset = typedArrayGetters.byteOffset.call(value);
      byteLength = typedArrayGetters.byteLength.call(value);
    } catch { invalid(); }
    if (tag !== "Uint8Array" || !Number.isSafeInteger(byteLength) ||
        byteLength > MAX_VM_IMAGE_BYTES) invalid();
    try {
      const view = Buffer.from(backing, byteOffset, byteLength);
      return Buffer.from(view);
    } catch { invalid(); }
  }

  const version = parsed.version === undefined ? 1 : parsed.version;
  if (version !== 1 && version !== VM_IMAGE_VERSION_V2) invalid();
  const parts = [];
  let totalLength = version === VM_IMAGE_VERSION_V2 ? 16 : 8;
  const pushU32 = (value) => {
    const buf = Buffer.alloc(4);
    buf.writeUInt32LE(value, 0);
    parts.push(buf);
  };
  const pushU16 = (value) => {
    const buf = Buffer.alloc(2);
    buf.writeUInt16LE(value, 0);
    parts.push(buf);
  };

  const constantParts = [];
  for (const constant of parsed.constants) {
    if (!constant || typeof constant !== "object" ||
        !Number.isInteger(constant.tag) || constant.tag < 0 || constant.tag > 6) invalid();
    const tag = constant.tag;
    const record = [Buffer.from([tag])];
    let recordLength = 1;
    if (tag === 4) {
      if (typeof constant.value !== "number") invalid();
      const value = Buffer.alloc(8);
      value.writeDoubleLE(constant.value, 0);
      record.push(value);
      recordLength += 8;
    } else if (tag === 5 || tag === 6) {
      if (tag === 5 && typeof constant.value !== "string") invalid();
      if (tag === 6 && typeof constant.value !== "string" && typeof constant.value !== "bigint") invalid();
      const text = String(constant.value);
      if (tag === 6) {
        try { BigInt(text); } catch { invalid(); }
      }
      const byteLength = Buffer.byteLength(text, "utf8");
      if (byteLength > MAX_VM_IMAGE_BYTES) invalid();
      totalLength += 4 + byteLength;
      if (totalLength > MAX_VM_IMAGE_BYTES) invalid();
      const value = Buffer.from(text, "utf8");
      const size = Buffer.alloc(4);
      size.writeUInt32LE(byteLength, 0);
      record.push(size, value);
      recordLength += 4 + byteLength;
    } else if (tag === 0) {
      if (constant.value !== undefined) invalid();
    } else if (tag === 1) {
      if (constant.value !== null) invalid();
    } else if (tag === 2) {
      if (constant.value !== false) invalid();
    } else if (tag === 3 && constant.value !== true) invalid();
    constantParts.push({ record, length: recordLength });
    totalLength += tag === 5 || tag === 6 ? 1 : recordLength;
    if (totalLength > MAX_VM_IMAGE_BYTES) invalid();
  }

  const functionParts = [];
  for (const fn of parsed.functions) {
    if (!fn || typeof fn !== "object" ||
        !Number.isInteger(fn.numParams) || fn.numParams < 0 || fn.numParams > 0xffff ||
        !Number.isInteger(fn.numLocals) || fn.numLocals < 0 || fn.numLocals > 0xffff ||
        fn.numParams > fn.numLocals) invalid();
    const code = copyCodeBytes(fn.code);
    totalLength += 8 + code.length;
    if (totalLength > MAX_VM_IMAGE_BYTES) {
      code.fill(0);
      invalid();
    }
    functionParts.push({ fn, code });
  }

  if (totalLength > MAX_VM_IMAGE_BYTES) {
    for (const item of functionParts) item.code.fill(0);
    invalid();
  }
  if (version === VM_IMAGE_VERSION_V2) {
    pushU32(VM_IMAGE_MAGIC_V2);
    pushU32(VM_IMAGE_VERSION_V2);
  }
  pushU32(parsed.constants.length);
  for (const item of constantParts) parts.push(...item.record);
  pushU32(parsed.functions.length);
  for (const item of functionParts) {
    pushU16(item.fn.numParams);
    pushU16(item.fn.numLocals);
    pushU32(item.code.length);
    parts.push(item.code);
  }
  return Buffer.concat(parts, totalLength);
}

function buildCImageValidator({ wasm = false, fusedOpcodeNames: selectedFusedOpcodeNames } = {}) {
  const allocate = wasm ? "w_alloc(bound_len)" : "calloc(1u, bound_len)";
  const clear = wasm ? "w_memset(boundaries, 0u, bound_len)" : "memset(boundaries, 0, bound_len)";
  const release = wasm ? "((void)boundaries)" : "free(boundaries)";
  const fusedOpcodeNames = selectedFusedOpcodeNames === undefined
    ? VM_FUSED_BINARY_OPCODE_NAMES
    : selectedFusedOpcodeNames;
  if (!Array.isArray(fusedOpcodeNames)) throw new TypeError("Invalid fused opcode allowlist.");
  if (fusedOpcodeNames.some((name) => !VM_FUSED_BINARY_OPCODE_NAMES.includes(name))) {
    throw new TypeError("Invalid fused opcode allowlist.");
  }
  const fusedOpcodeCheck = fusedOpcodeNames.length
    ? fusedOpcodeNames.map((name) => `op == JSC_OP_${name}`).join(" || ")
    : "0";
  return [
    "#define JSC_MAX_VM_IMAGE_BYTES (64u * 1024u * 1024u)",
    "#define JSC_VM_IMAGE_MAGIC_V2 0x3243534au",
    "#define JSC_MAX_VM_CONSTANTS 65536u",
    "#define JSC_MAX_VM_FUNCTIONS 65536u",
    "static uint16_t jsc_iv_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }",
    "static uint32_t jsc_iv_u32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }",
    "static int32_t jsc_iv_i32(const uint8_t *p) { return (int32_t)jsc_iv_u32(p); }",
    "static int jsc_iv_code(const uint8_t *code, uint32_t code_len, uint32_t const_count, uint32_t func_count, uint32_t max_locals, uint32_t local_count, uint32_t image_version) {",
    "  uint32_t bound_len = (code_len + 1u + 7u) / 8u;",
    "  if (bound_len == 0u) bound_len = 1u;",
    "  uint8_t *boundaries = (uint8_t *)" + allocate + ";",
    "  if (!boundaries) return 0;",
    "  " + clear + ";",
    "#define JSC_IV_BAD do { " + release + "; return 0; } while (0)",
    "  uint32_t ip = 0u;",
    "  while (ip < code_len) {",
    "    boundaries[ip >> 3] |= (uint8_t)(1u << (ip & 7u));",
    "    uint8_t op = code[ip++];",
    `    if (${fusedOpcodeCheck}) {`,
    "      if (image_version < 2u || code_len - ip < 4u) JSC_IV_BAD;",
    "      uint16_t left = jsc_iv_u16(code + ip);",
    "      uint16_t right = jsc_iv_u16(code + ip + 2u);",
    "      if (left >= const_count || right >= const_count) JSC_IV_BAD;",
    "      ip += 4u;",
    "    } else if (op == JSC_OP_SET_GLOBAL) {",
    "      if (code_len - ip < 3u) JSC_IV_BAD;",
    "      uint16_t idx = jsc_iv_u16(code + ip);",
    "      uint8_t strict = code[ip + 2u];",
    "      if (idx >= const_count || strict > 1u) JSC_IV_BAD;",
    "      ip += 3u;",
    "    } else if (op == JSC_OP_GET_UP || op == JSC_OP_SET_UP) {",
    "      if (code_len - ip < 4u) JSC_IV_BAD;",
    "      uint16_t depth = jsc_iv_u16(code + ip);",
    "      uint16_t slot = jsc_iv_u16(code + ip + 2u);",
    "      if (depth == 0u || depth >= func_count || slot >= max_locals) JSC_IV_BAD;",
    "      ip += 4u;",
    "    } else if (",
    "      op == JSC_OP_CONST || op == JSC_OP_GET_LOC || op == JSC_OP_SET_LOC ||",
    "      op == JSC_OP_GET_GLOBAL || op == JSC_OP_TYPEOF_GLOBAL || op == JSC_OP_NEW_ARR ||",
    "      op == JSC_OP_CALL || op == JSC_OP_CALL_METHOD || op == JSC_OP_NEW || op == JSC_OP_CLOSURE",
    "    ) {",
    "      if (code_len - ip < 2u) JSC_IV_BAD;",
    "      uint16_t operand = jsc_iv_u16(code + ip);",
    "      if ((op == JSC_OP_CONST || op == JSC_OP_GET_GLOBAL || op == JSC_OP_TYPEOF_GLOBAL) && operand >= const_count) JSC_IV_BAD;",
    "      if ((op == JSC_OP_GET_LOC || op == JSC_OP_SET_LOC) && operand >= local_count) JSC_IV_BAD;",
    "      if (op == JSC_OP_CLOSURE && operand >= func_count) JSC_IV_BAD;",
    "      ip += 2u;",
    "    } else if (",
    "      op == JSC_OP_JMP || op == JSC_OP_JMP_FALSE || op == JSC_OP_JMP_TRUE || op == JSC_OP_PUSH_TRY",
    "    ) {",
    "      if (code_len - ip < 4u) JSC_IV_BAD;",
    "      ip += 4u;",
    "    } else if (",
    "      op == JSC_OP_GET_THIS || op == JSC_OP_GET_ARGS || op == JSC_OP_GET_SELF ||",
    "      op == JSC_OP_POP || op == JSC_OP_DUP || op == JSC_OP_DUP2 || op == JSC_OP_SWAP ||",
    "      op == JSC_OP_NEW_OBJ || op == JSC_OP_GET_PROP || op == JSC_OP_SET_PROP ||",
    "      op == JSC_OP_DEL_PROP || op == JSC_OP_NEW_REGEX || op == JSC_OP_NEG ||",
    "      op == JSC_OP_POS || op == JSC_OP_NOT || op == JSC_OP_BIT_NOT ||",
    "      op == JSC_OP_TYPEOF || op == JSC_OP_VOID || op == JSC_OP_ADD ||",
    "      op == JSC_OP_SUB || op == JSC_OP_MUL || op == JSC_OP_DIV ||",
    "      op == JSC_OP_MOD || op == JSC_OP_POW || op == JSC_OP_BIT_AND ||",
    "      op == JSC_OP_BIT_OR || op == JSC_OP_BIT_XOR || op == JSC_OP_SHL ||",
    "      op == JSC_OP_SHR || op == JSC_OP_USHR || op == JSC_OP_EQ ||",
    "      op == JSC_OP_NEQ || op == JSC_OP_SEQ || op == JSC_OP_SNEQ ||",
    "      op == JSC_OP_LT || op == JSC_OP_LTE || op == JSC_OP_GT ||",
    "      op == JSC_OP_GTE || op == JSC_OP_IN || op == JSC_OP_INSTANCEOF ||",
    "      op == JSC_OP_POP_TRY || op == JSC_OP_THROW || op == JSC_OP_RET ||",
    "      op == JSC_OP_FOR_IN_KEYS || op == JSC_OP_GET_CTX",
    "    ) {",
    "      /* zero-operand instruction */",
    "    } else {",
    "      JSC_IV_BAD;",
    "    }",
    "  }",
    "  boundaries[code_len >> 3] |= (uint8_t)(1u << (code_len & 7u));",
    "  ip = 0u;",
    "  while (ip < code_len) {",
    "    uint8_t op = code[ip++];",
    "    if (op == JSC_OP_JMP || op == JSC_OP_JMP_FALSE || op == JSC_OP_JMP_TRUE || op == JSC_OP_PUSH_TRY) {",
    "      int32_t rel = jsc_iv_i32(code + ip);",
    "      uint32_t base = ip + 4u;",
    "      int64_t target = (int64_t)base + (int64_t)rel;",
    "      if (target < 0 || target > (int64_t)code_len) JSC_IV_BAD;",
    "      uint32_t t = (uint32_t)target;",
    "      if ((boundaries[t >> 3] & (uint8_t)(1u << (t & 7u))) == 0u) JSC_IV_BAD;",
    "      ip += 4u;",
    `    } else if (${fusedOpcodeCheck}) ip += 4u;`,
    "    else if (op == JSC_OP_SET_GLOBAL) ip += 3u;",
    "    else if (op == JSC_OP_GET_UP || op == JSC_OP_SET_UP) ip += 4u;",
    "    else if (",
    "      op == JSC_OP_CONST || op == JSC_OP_GET_LOC || op == JSC_OP_SET_LOC ||",
    "      op == JSC_OP_GET_GLOBAL || op == JSC_OP_TYPEOF_GLOBAL || op == JSC_OP_NEW_ARR ||",
    "      op == JSC_OP_CALL || op == JSC_OP_CALL_METHOD || op == JSC_OP_NEW || op == JSC_OP_CLOSURE",
    "    ) ip += 2u;",
    "  }",
    "  " + release + ";",
    "#undef JSC_IV_BAD",
    "  return 1;",
    "}",
    "static int jsc_validate_vm_image(const uint8_t *image, uint32_t image_len, uint32_t *out_nc, uint32_t *out_nf, uint32_t *out_constants_off, uint32_t *out_functions_off) {",
    "  if (!image || image_len < 8u || image_len > JSC_MAX_VM_IMAGE_BYTES) return 0;",
    "  uint32_t off = 0u;",
    "  uint32_t first_word = jsc_iv_u32(image + off); off += 4u;",
    "  uint32_t image_version = 1u;",
    "  uint32_t nc = first_word;",
    "  if (first_word == JSC_VM_IMAGE_MAGIC_V2) {",
    "    if (image_len - off < 8u) return 0;",
    "    image_version = jsc_iv_u32(image + off); off += 4u;",
    "    if (image_version != 2u) return 0;",
    "    nc = jsc_iv_u32(image + off); off += 4u;",
    "  }",
    "  if (nc > JSC_MAX_VM_CONSTANTS || nc > image_len - off) return 0;",
    "  if (out_constants_off) *out_constants_off = off;",
    "  for (uint32_t i = 0u; i < nc; i++) {",
    "    if (off >= image_len) return 0;",
    "    uint8_t tag = image[off++];",
    "    if (tag <= 3u) continue;",
    "    if (tag == 4u) {",
    "      if (image_len - off < 8u) return 0;",
    "      off += 8u;",
    "    } else if (tag == 5u || tag == 6u) {",
    "      if (image_len - off < 4u) return 0;",
    "      uint32_t slen = jsc_iv_u32(image + off); off += 4u;",
    "      if (slen > image_len - off) return 0;",
    "      off += slen;",
    "    } else return 0;",
    "  }",
    "  if (image_len - off < 4u) return 0;",
    "  uint32_t nf = jsc_iv_u32(image + off); off += 4u;",
    "  if (nf > JSC_MAX_VM_FUNCTIONS || nf > (image_len - off) / 8u) return 0;",
    "  uint32_t functions_off = off;",
    "  uint32_t scan = off;",
    "  uint32_t max_locals = 0u;",
    "  for (uint32_t i = 0u; i < nf; i++) {",
    "    if (image_len - scan < 8u) return 0;",
    "    uint16_t np = jsc_iv_u16(image + scan);",
    "    uint16_t nl = jsc_iv_u16(image + scan + 2u);",
    "    uint32_t clen = jsc_iv_u32(image + scan + 4u);",
    "    scan += 8u;",
    "    if (np > nl || clen > image_len - scan) return 0;",
    "    if ((uint32_t)nl > max_locals) max_locals = (uint32_t)nl;",
    "    scan += clen;",
    "  }",
    "  if (scan != image_len) return 0;",
    "  scan = functions_off;",
    "  for (uint32_t i = 0u; i < nf; i++) {",
    "    uint16_t nl = jsc_iv_u16(image + scan + 2u);",
    "    uint32_t clen = jsc_iv_u32(image + scan + 4u);",
    "    scan += 8u;",
    "    if (!jsc_iv_code(image + scan, clen, nc, nf, max_locals, nl, image_version)) return 0;",
    "    scan += clen;",
    "  }",
    "  if (out_nc) *out_nc = nc;",
    "  if (out_nf) *out_nf = nf;",
    "  if (out_functions_off) *out_functions_off = functions_off;",
    "  return 1;",
    "}",
  ].join("\n");
}

module.exports = {
  MAX_VM_IMAGE_BYTES,
  MAX_VM_CONSTANTS,
  MAX_VM_FUNCTIONS,
  VM_IMAGE_MAGIC_V2,
  VM_IMAGE_VERSION_V2,
  VM_FUSED_BINARY_OPS,
  VM_FUSED_BINARY_OPCODE_NAMES,
  VM_OPCODE_SCHEMA_KIND,
  createVmOpcodeSchema,
  parseVmImage,
  serializeVmImage,
  getVmFusedOpcodeNames,
  parseVmImageRuntime,
  buildCImageValidator,
};
