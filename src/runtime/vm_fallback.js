"use strict";

/**
 * Generate the pure-JS VM interpreter source code using the build's shuffled opcodes.
 */
function buildJsVmSource(opcodes, fnName) {
  const b = opcodes.nameToByte;
  return `
function ${fnName}(_imgBytes, _hostGlobals) {
  "use strict";
  var _dv = new DataView(_imgBytes.buffer, _imgBytes.byteOffset, _imgBytes.byteLength);
  var _off = 0;
  function _ru8() { return _imgBytes[_off++]; }
  function _ru16() { var v = _dv.getUint16(_off, true); _off += 2; return v; }
  function _ru32() { var v = _dv.getUint32(_off, true); _off += 4; return v; }
  function _ri32() { var v = _dv.getInt32(_off, true); _off += 4; return v; }
  function _rf64() { var v = _dv.getFloat64(_off, true); _off += 8; return v; }
  var _td = new TextDecoder();

  var _nc = _ru32();
  var _consts = new Array(_nc);
  for (var _ci = 0; _ci < _nc; _ci++) {
    var _tag = _ru8();
    if (_tag === 0) _consts[_ci] = undefined;
    else if (_tag === 1) _consts[_ci] = null;
    else if (_tag === 2) _consts[_ci] = false;
    else if (_tag === 3) _consts[_ci] = true;
    else if (_tag === 4) _consts[_ci] = _rf64();
    else if (_tag === 5) {
      var _slen = _ru32();
      _consts[_ci] = _td.decode(_imgBytes.subarray(_off, _off + _slen));
      _off += _slen;
    } else {
      var _blen = _ru32();
      _consts[_ci] = BigInt(_td.decode(_imgBytes.subarray(_off, _off + _blen)));
      _off += _blen;
    }
  }

  var _nf = _ru32();
  var _funcs = new Array(_nf);
  for (var _fi = 0; _fi < _nf; _fi++) {
    var _np = _ru16();
    var _nl = _ru16();
    var _clen = _ru32();
    var _code = _imgBytes.subarray(_off, _off + _clen);
    _off += _clen;
    _funcs[_fi] = { np: _np, nl: _nl, code: _code, dv: new DataView(_code.buffer, _code.byteOffset, _code.byteLength) };
  }

  function _exec(fnIdx, thisVal, argsArr, parentEnv, selfFn, ctxObj) {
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
          if (_op === ${b.CONST}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push(_consts[_i]);
          } else if (_op === ${b.GET_LOC}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _stk.push(_slots[_i]);
          } else if (_op === ${b.SET_LOC}) {
            var _i = _cdv.getUint16(_ip, true); _ip += 2;
            _slots[_i] = _stk[_stk.length - 1];
          } else if (_op === ${b.GET_UP}) {
            var _d = _cdv.getUint16(_ip, true); _ip += 2;
            var _s = _cdv.getUint16(_ip, true); _ip += 2;
            var _e = _env; while (_d-- > 0) _e = _e.parent;
            _stk.push(_e.slots[_s]);
          } else if (_op === ${b.SET_UP}) {
            var _d = _cdv.getUint16(_ip, true); _ip += 2;
            var _s = _cdv.getUint16(_ip, true); _ip += 2;
            var _e = _env; while (_d-- > 0) _e = _e.parent;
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
            throw new Error("VM opcode error");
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

  return function(_fnIdx, _thisVal, _argsArr, _modCtx) {
    return _exec(_fnIdx, _thisVal, _argsArr, null, null, _modCtx);
  };
}
`.trim();
}

module.exports = { buildJsVmSource };
