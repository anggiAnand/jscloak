"use strict";

const {
  createVmOpcodeSchema,
  parseVmImageRuntime,
  VM_FUSED_BINARY_OPS,
  VM_FUSED_BINARY_OPCODE_NAMES,
} = require("../vm_image");

function findMatchingBrace(source, openIndex) {
  let depth = 0;
  let quote = null;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;

  for (let i = openIndex; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];

    if (lineComment) {
      if (ch === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (ch === "*" && next === "/") {
        blockComment = false;
        i++;
      }
      continue;
    }
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "/" && next === "/") {
      lineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      blockComment = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}" && --depth === 0) return i;
  }
  throw new Error("Unable to isolate generated VM dispatch block.");
}

/**
 * Convert the generated conditional chain into a per-build switch. A
 * deterministic permutation derived from the shuffled opcode map changes
 * handler layout without consuming the shared build PRNG.
 */
function buildSwitchDispatcher(source, opcodes, dispatchOpcodeNames = Object.keys(opcodes.nameToByte)) {
  const start = source.indexOf("          if (_op === ");
  const fallbackMarker = ' else {\n            throw new Error("E0");\n          }';
  const fallbackStart = source.indexOf(fallbackMarker, start);
  if (start < 0 || fallbackStart < 0) {
    throw new Error("Unable to locate generated VM dispatch block.");
  }

  const branches = [];
  let cursor = start;
  while (cursor < fallbackStart) {
    const conditionStart = source.indexOf("if (_op ===", cursor);
    if (conditionStart < 0 || conditionStart >= fallbackStart) break;
    const conditionEnd = source.indexOf(") {", conditionStart);
    if (conditionEnd < 0 || conditionEnd >= fallbackStart) {
      throw new Error("Malformed generated VM dispatch condition.");
    }
    const condition = source.slice(conditionStart, conditionEnd + 1);
    const match = condition.match(/^if\s*\(\s*_op\s*===\s*(\d+)\s*\)$/);
    const openBrace = conditionEnd + 2;
    if (!match || source[openBrace] !== "{") {
      throw new Error("Malformed generated VM opcode handler.");
    }
    const closeBrace = findMatchingBrace(source, openBrace);
    if (closeBrace > fallbackStart) {
      throw new Error("Generated VM handler overlaps its fallback.");
    }
    branches.push({
      opcode: Number(match[1]),
      body: source.slice(openBrace + 1, closeBrace),
    });
    cursor = closeBrace + 1;
  }

  const expectedOpcodes = new Set(dispatchOpcodeNames.map((name) => opcodes.nameToByte[name]));
  if (
    branches.length === 0 ||
    new Set(branches.map((branch) => branch.opcode)).size !== branches.length ||
    branches.length !== expectedOpcodes.size ||
    branches.some((branch) => !expectedOpcodes.has(branch.opcode))
  ) {
    throw new Error("Generated VM dispatch is incomplete or ambiguous.");
  }

  // Derive a deterministic layout seed from the already randomized opcode map.
  // This changes textual handler order per build without consuming the shared
  // build PRNG or making repeated generation for one VM image nondeterministic.
  let layoutSeed = 0x811c9dc5;
  for (const [name, byte] of Object.entries(opcodes.nameToByte).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    for (let i = 0; i < name.length; i++) {
      layoutSeed = Math.imul(layoutSeed ^ name.charCodeAt(i), 0x01000193) >>> 0;
    }
    layoutSeed = Math.imul(layoutSeed ^ byte, 0x01000193) >>> 0;
  }
  if (layoutSeed === 0) layoutSeed = 0x6d2b79f5;
  const nextLayoutValue = () => {
    layoutSeed ^= layoutSeed << 13;
    layoutSeed ^= layoutSeed >>> 17;
    layoutSeed ^= layoutSeed << 5;
    return layoutSeed >>> 0;
  };
  for (let i = branches.length - 1; i > 0; i--) {
    const j = nextLayoutValue() % (i + 1);
    [branches[i], branches[j]] = [branches[j], branches[i]];
  }

  const switchSource = [
    "          switch (_op) {",
    ...branches.map(({ opcode, body }) =>
      "            case " + opcode + ": {" + body + "\n              break;\n            }"
    ),
    '            default: throw new Error("E0");',
    "          }",
  ].join("\n");
  const fallbackEnd = fallbackStart + fallbackMarker.length;
  return source.slice(0, start) + switchSource + source.slice(fallbackEnd);
}

/**
 * Generate the pure-JS VM interpreter source code using the build's shuffled opcodes.
 * dispatchMode "chain" is retained only for controlled local benchmarking.
 */
function buildJsVmSource(opcodes, fnName, options = {}) {
  const b = opcodes.nameToByte;
  const opcodeSchema = createVmOpcodeSchema(opcodes);
  const selectedFusedNames = options.fusedOpcodeNames === undefined
    ? new Set(VM_FUSED_BINARY_OPCODE_NAMES)
    : new Set(options.fusedOpcodeNames);
  for (const name of selectedFusedNames) {
    if (!VM_FUSED_BINARY_OPCODE_NAMES.includes(name) || !Number.isInteger(b[name])) {
      throw new TypeError("Invalid selected fused VM opcode.");
    }
  }
  for (const name of VM_FUSED_BINARY_OPCODE_NAMES) {
    if (!selectedFusedNames.has(name)) opcodeSchema[b[name]] = 0;
  }
  const schemaLiteral = JSON.stringify(Array.from(opcodeSchema));
  const dispatchOpcodeNames = Object.keys(b).filter((name) =>
    !VM_FUSED_BINARY_OPCODE_NAMES.includes(name) || selectedFusedNames.has(name)
  );
  const parserSource = parseVmImageRuntime.toString();
  const fusedExpressions = {
    ADD: "+", SUB: "-", MUL: "*", DIV: "/", MOD: "%", POW: "**",
    BIT_AND: "&", BIT_OR: "|", BIT_XOR: "^", SHL: "<<", SHR: ">>", USHR: ">>>",
    EQ: "==", NEQ: "!=", SEQ: "===", SNEQ: "!==", LT: "<", LTE: "<=",
    GT: ">", GTE: ">=", IN: "in", INSTANCEOF: "instanceof",
  };
  const fusedBranches = VM_FUSED_BINARY_OPS.filter((name) => selectedFusedNames.has(`CONST_PAIR_${name}`)).map((name) => `          } else if (_op === ${b[`CONST_PAIR_${name}`]}) {
            var _leftIndex = _cdv.getUint16(_ip, true); _ip += 2;
            var _rightIndex = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push(_consts[_leftIndex] ${fusedExpressions[name]} _consts[_rightIndex]);
`).join("");
  const source = `\nfunction ${fnName}(_imgBytes, _hostGlobals) {\n  "use strict";\n  var _opcodeSchema = new Uint8Array(${schemaLiteral});\n  var _parsed = (${parserSource})(_imgBytes, _opcodeSchema);
  var _consts = _parsed.consts;
  var _funcs = _parsed.funcs;

  var _execDepth = 0;
  function _execImpl(fnIdx, thisVal, argsArr, parentEnv, selfFn, ctxObj) {
    if (!Number.isInteger(fnIdx) || fnIdx < 0 || fnIdx >= _funcs.length) throw new Error("E0");
    var _fn = _funcs[fnIdx];
    var _code = _fn.code;
    var _cdv = _fn.dv;
    var _slots = new Array(_fn.nl);
    var _copyN = argsArr ? Math.min(_fn.np, argsArr.length) : 0;
    for (var _ai = 0; _ai < _copyN; _ai++) _slots[_ai] = argsArr[_ai];
    var _env = { slots: _slots, parent: parentEnv };
    var _stk = [];
    var _trys = [];
    var _argsObj = null;
    var _ip = 0;

    while (true) {
      try {
        while (_ip < _code.length) {
          var _op = _code[_ip++];
          var _needKind = _opcodeSchema[_op] >>> 4;
          var _need = 0;
          if (_needKind === 1) _need = 1;
          else if (_needKind === 2) _need = 2;
          else if (_needKind === 3) _need = 3;
          else if (_needKind === 4) _need = _cdv.getUint16(_ip, true);
          else if (_needKind === 5) _need = _cdv.getUint16(_ip, true) + 1;
          else if (_needKind === 6) _need = _cdv.getUint16(_ip, true) + 2;
          if (_stk.length < _need) throw new Error("E0");
          if (_op === ${b.CONST}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push(_consts[_i]);
${fusedBranches}          } else if (_op === ${b.GET_LOC}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push(_slots[_i]);
          } else if (_op === ${b.SET_LOC}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _slots[_i] = _stk[_stk.length - 1];
          } else if (_op === ${b.GET_UP}) {
            var _d = _cdv.getUint16(_ip, true); _ip += 2;
            var _s = _cdv.getUint16(_ip, true); _ip += 2;
            var _e = _env; while (_d-- > 0 && _e) _e = _e.parent;
            if (!_e || !_e.slots || _s >= _e.slots.length) throw new Error("E0");
            _stk.push(_e.slots[_s]);
          } else if (_op === ${b.SET_UP}) {
            var _d = _cdv.getUint16(_ip, true); _ip += 2;
            var _s = _cdv.getUint16(_ip, true); _ip += 2;
            var _e = _env; while (_d-- > 0 && _e) _e = _e.parent;
            if (!_e || !_e.slots || _s >= _e.slots.length) throw new Error("E0");
            _e.slots[_s] = _stk[_stk.length - 1];
          } else if (_op === ${b.GET_GLOBAL}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            var _gn = _consts[_i];
            if (_hostGlobals && Object.prototype.hasOwnProperty.call(_hostGlobals, _gn)) {
              _stk.push(_hostGlobals[_gn]);
            } else if (_gn in globalThis) {
              _stk.push(globalThis[_gn]);
            } else {
              throw new ReferenceError(_gn + " is not defined");
            }
          } else if (_op === ${b.SET_GLOBAL}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            var _st = _code[_ip++];
            var _gn = _consts[_i];
            var _sv = _stk[_stk.length - 1];
            if (_st) {
              if (!(_gn in globalThis)) throw new ReferenceError(_gn + " is not defined");
              globalThis[_gn] = _sv;
            } else {
              Reflect.set(globalThis, _gn, _sv);
            }
          } else if (_op === ${b.GET_CTX}) {
            _stk.push(ctxObj);
          } else if (_op === ${b.TYPEOF_GLOBAL}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            var _gn = _consts[_i];
            if (_hostGlobals && Object.prototype.hasOwnProperty.call(_hostGlobals, _gn)) {
              _stk.push(typeof _hostGlobals[_gn]);
            } else {
              _stk.push(typeof globalThis[_gn]);
            }
          } else if (_op === ${b.GET_THIS}) {
            _stk.push(thisVal);
          } else if (_op === ${b.GET_ARGS}) {
            if (_argsObj === null) _argsObj = argsArr ? Array.prototype.slice.call(argsArr) : [];
            _stk.push(_argsObj);
          } else if (_op === ${b.GET_SELF}) {
            _stk.push(selfFn);
          } else if (_op === ${b.POP}) {
            _stk.pop();
          } else if (_op === ${b.DUP}) {
            _stk.push(_stk[_stk.length - 1]);
          } else if (_op === ${b.DUP2}) {
            var _n = _stk.length;
            _stk.push(_stk[_n - 2], _stk[_n - 1]);
          } else if (_op === ${b.SWAP}) {
            var _n = _stk.length;
            var _t = _stk[_n - 1]; _stk[_n - 1] = _stk[_n - 2]; _stk[_n - 2] = _t;
          } else if (_op === ${b.NEW_OBJ}) {
            _stk.push({});
          } else if (_op === ${b.NEW_ARR}) {
            var _cnt = _cdv.getUint16(_ip, true); _ip += 2;
            var _arr = new Array(_cnt);
            for (var _k = _cnt - 1; _k >= 0; _k--) _arr[_k] = _stk.pop();
            _stk.push(_arr);
          } else if (_op === ${b.GET_PROP}) {
            var _k = _stk.pop(); var _o = _stk.pop();
            _stk.push(_o[_k]);
          } else if (_op === ${b.SET_PROP}) {
            var _v = _stk.pop(); var _k = _stk.pop(); var _o = _stk.pop();
            _o[_k] = _v;
            _stk.push(_v);
          } else if (_op === ${b.DEL_PROP}) {
            var _k = _stk.pop(); var _o = _stk.pop();
            _stk.push(delete _o[_k]);
          } else if (_op === ${b.NEW_REGEX}) {
            var _fl = _stk.pop(); var _pt = _stk.pop();
            _stk.push(new RegExp(_pt, _fl));
          } else if (_op === ${b.NEG}) { _stk.push(-_stk.pop());
          } else if (_op === ${b.POS}) { _stk.push(+_stk.pop());
          } else if (_op === ${b.NOT}) { _stk.push(!_stk.pop());
          } else if (_op === ${b.BIT_NOT}) { _stk.push(~_stk.pop());
          } else if (_op === ${b.TYPEOF}) { _stk.push(typeof _stk.pop());
          } else if (_op === ${b.VOID}) { _stk.pop(); _stk.push(undefined);
          } else if (_op === ${b.ADD}) { var _r = _stk.pop(); _stk.push(_stk.pop() + _r);
          } else if (_op === ${b.SUB}) { var _r = _stk.pop(); _stk.push(_stk.pop() - _r);
          } else if (_op === ${b.MUL}) { var _r = _stk.pop(); _stk.push(_stk.pop() * _r);
          } else if (_op === ${b.DIV}) { var _r = _stk.pop(); _stk.push(_stk.pop() / _r);
          } else if (_op === ${b.MOD}) { var _r = _stk.pop(); _stk.push(_stk.pop() % _r);
          } else if (_op === ${b.POW}) { var _r = _stk.pop(); _stk.push(_stk.pop() ** _r);
          } else if (_op === ${b.BIT_AND}) { var _r = _stk.pop(); _stk.push(_stk.pop() & _r);
          } else if (_op === ${b.BIT_OR}) { var _r = _stk.pop(); _stk.push(_stk.pop() | _r);
          } else if (_op === ${b.BIT_XOR}) { var _r = _stk.pop(); _stk.push(_stk.pop() ^ _r);
          } else if (_op === ${b.SHL}) { var _r = _stk.pop(); _stk.push(_stk.pop() << _r);
          } else if (_op === ${b.SHR}) { var _r = _stk.pop(); _stk.push(_stk.pop() >> _r);
          } else if (_op === ${b.USHR}) { var _r = _stk.pop(); _stk.push(_stk.pop() >>> _r);
          } else if (_op === ${b.EQ}) { var _r = _stk.pop(); _stk.push(_stk.pop() == _r);
          } else if (_op === ${b.NEQ}) { var _r = _stk.pop(); _stk.push(_stk.pop() != _r);
          } else if (_op === ${b.SEQ}) { var _r = _stk.pop(); _stk.push(_stk.pop() === _r);
          } else if (_op === ${b.SNEQ}) { var _r = _stk.pop(); _stk.push(_stk.pop() !== _r);
          } else if (_op === ${b.LT}) { var _r = _stk.pop(); _stk.push(_stk.pop() < _r);
          } else if (_op === ${b.LTE}) { var _r = _stk.pop(); _stk.push(_stk.pop() <= _r);
          } else if (_op === ${b.GT}) { var _r = _stk.pop(); _stk.push(_stk.pop() > _r);
          } else if (_op === ${b.GTE}) { var _r = _stk.pop(); _stk.push(_stk.pop() >= _r);
          } else if (_op === ${b.IN}) { var _r = _stk.pop(); _stk.push(_stk.pop() in _r);
          } else if (_op === ${b.INSTANCEOF}) { var _r = _stk.pop(); _stk.push(_stk.pop() instanceof _r);
          } else if (_op === ${b.JMP}) {
            var _rel = _cdv.getInt32(_ip, true); _ip += 4 + _rel;
          } else if (_op === ${b.JMP_FALSE}) {
            var _rel = _cdv.getInt32(_ip, true); _ip += 4;
            if (!_stk.pop()) _ip += _rel;
          } else if (_op === ${b.JMP_TRUE}) {
            var _rel = _cdv.getInt32(_ip, true); _ip += 4;
            if (_stk.pop()) _ip += _rel;
          } else if (_op === ${b.PUSH_TRY}) {
            var _rel = _cdv.getInt32(_ip, true); _ip += 4;
            _trys.push({ catchIp: _ip + _rel, sp: _stk.length });
          } else if (_op === ${b.POP_TRY}) {
            _trys.pop();
          } else if (_op === ${b.THROW}) {
            throw _stk.pop();
          } else if (_op === ${b.RET}) {
            return _stk.pop();
          } else if (_op === ${b.CALL}) {
            var _argc = _cdv.getUint16(_ip, true); _ip += 2;
            var _args = new Array(_argc);
            for (var _k = _argc - 1; _k >= 0; _k--) _args[_k] = _stk.pop();
            var _callee = _stk.pop();
            _stk.push(Reflect.apply(_callee, undefined, _args));
          } else if (_op === ${b.CALL_METHOD}) {
            var _argc = _cdv.getUint16(_ip, true); _ip += 2;
            var _args = new Array(_argc);
            for (var _k = _argc - 1; _k >= 0; _k--) _args[_k] = _stk.pop();
            var _mkey = _stk.pop();
            var _obj = _stk.pop();
            _stk.push(Reflect.apply(_obj[_mkey], _obj, _args));
          } else if (_op === ${b.NEW}) {
            var _argc = _cdv.getUint16(_ip, true); _ip += 2;
            var _args = new Array(_argc);
            for (var _k = _argc - 1; _k >= 0; _k--) _args[_k] = _stk.pop();
            var _ctor = _stk.pop();
            _stk.push(Reflect.construct(_ctor, _args));
          } else if (_op === ${b.CLOSURE}) {
            var _cidx = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push((function(_targetIdx, _capturedEnv) {
              return function _jsc_fn() {
                var _res = _exec(_targetIdx, this, arguments, _capturedEnv, _jsc_fn);
                if (new.target) {
                  return (_res !== null && (typeof _res === "object" || typeof _res === "function")) ? _res : this;
                }
                return _res;
              };
            })(_cidx, _env));
          } else if (_op === ${b.FOR_IN_KEYS}) {
            var _o = _stk.pop();
            var _ks = [];
            for (var _p in _o) _ks.push(_p);
            _stk.push(_ks);
          } else {
            throw new Error("E0");
          }
        }
        return undefined;
      } catch (_err) {
        if (_trys.length > 0) {
          var _tr = _trys.pop();
          _stk.length = _tr.sp;
          _stk.push(_err);
          _ip = _tr.catchIp;
        } else {
          throw _err;
        }
      }
    }
  }

  function _exec(fnIdx, thisVal, argsArr, parentEnv, selfFn, ctxObj) {
    if (_execDepth >= 256) throw new RangeError("Maximum call stack size exceeded");
    _execDepth++;
    try {
      return _execImpl(fnIdx, thisVal, argsArr, parentEnv, selfFn, ctxObj);
    } finally {
      _execDepth--;
    }
  }

  return function(_fnIdx, _thisVal, _argsArr, _modCtx) {
    return _exec(_fnIdx, _thisVal, _argsArr, null, null, _modCtx);
  };
}
`.trim();

  const dispatchMode = options.dispatchMode || "switch";
  if (dispatchMode === "chain") return source;
  if (dispatchMode !== "switch") throw new TypeError("Unknown JS VM dispatch mode.");
  return buildSwitchDispatcher(source, opcodes, dispatchOpcodeNames);
}

module.exports = { buildJsVmSource };
