"use strict";

const { OPCODE_NAMES, FUSED_BINARY_OPS } = require("../vm_compiler");
const { VM_FUSED_BINARY_OPCODE_NAMES } = require("../vm_image");
const { buildCImageValidator, getVmFusedOpcodeNames } = require("../vm_image");
const {
  normalizeHardeningLevel,
  computeTableDigest,
  sha256Buf,
  formatCBytes,
  emitCrc32C,
  emitSha256C,
  mbaZeroExpr,
  mbaConst32Expr,
  emitOpaquePred,
  encryptEnvelopeBlob,
  buildMasterKeyMaterial,
  normalizeAntiDebugPolicy,
  emitShareAReconstructC,
  buildDispatchPlan,
  emitAntiDebugC,
} = require("./vm_hardening");

const H_SRC_JS =
  "(() => { 'use strict'; var _s = {}, _t = [undefined]; return [" +
  "(a,b)=>a+b,(a,b)=>a==b,(a,b)=>a<b,(a,b)=>a<=b,(a,b)=>a in b," +
  "(a,b)=>a instanceof b,(p,f)=>new RegExp(p,f)," +
  "(o)=>{var r=[];for(var k in o)r.push(k);return r;}," +
  "(g,n)=>(n in g)?typeof g[n]:typeof globalThis[n]," +
  "(g,n)=>{if(n in g)return g[n];if(n in globalThis)return globalThis[n];throw new ReferenceError(n+' is not defined');}," +
  "(n,v,st)=>{if(st){if(!(n in globalThis))throw new ReferenceError(n+' is not defined');globalThis[n]=v;}else{Reflect.set(globalThis,n,v);}}," +
  "(a,b)=>a>b,(a,b)=>a>=b,(a)=>typeof a," +
  "(a)=>-a,(a)=>+a,(a)=>~a," +
  "(a,b)=>a-b,(a,b)=>a*b,(a,b)=>a/b,(a,b)=>a%b,(a,b)=>a**b," +
  "(a,b)=>a&b,(a,b)=>a|b,(a,b)=>a^b,(a,b)=>a<<b,(a,b)=>a>>b,(a,b)=>a>>>b," +
  "(s)=>BigInt(s)," +
  "(cb)=>new Proxy(function(){" +
    "if(new.target){var r=Reflect.apply(cb,this,arguments);return(r!==null&&(typeof r==='object'||typeof r==='function'))?r:this;}" +
    "_t[0]=this;return Reflect.apply(cb,_s,arguments);" +
  "},{})," +
  "_s,_t," +
  FUSED_BINARY_OPS.map((name) => {
    const expressions = {
      ADD: "+", SUB: "-", MUL: "*", DIV: "/", MOD: "%", POW: "**",
      BIT_AND: "&", BIT_OR: "|", BIT_XOR: "^", SHL: "<<", SHR: ">>", USHR: ">>>",
      EQ: "==", NEQ: "!=", SEQ: "===", SNEQ: "!==", LT: "<", LTE: "<=",
      GT: ">", GTE: ">=", IN: "in", INSTANCEOF: "instanceof",
    };
    return `(a,b)=>a ${expressions[name]} b`;
  }).join(",") +
  "]; })()";

function emitHardenedNativeHandlers(plan, rng, adConfig = null, activeFusedNames = FUSED_BINARY_OPS) {
  const va = "_hva";
  const vb = "_hvb";
  const intense = plan.intense;

  const trapFns = [];
  for (let t = 0; t < plan.trapCount; t++) {
    const junk = (rng.nextU32() | 1) >>> 0;
    const opPred = emitOpaquePred(va, vb, true, rng);
    trapFns.push(`
static int jsc_trap_${t}(VMExecCtx *ctx) {
  volatile uint32_t _hva = ctx->run_salt ^ ${junk}u;
  volatile uint32_t _hvb = (uint32_t)ctx->ip + ${(t + 3) * 17}u;
  if (${opPred}) {
    ctx->ret_val = NULL;
    return 2;
  }
  ctx->sp = 0u;
  return 2;
}`);
  }

  // Group-free clean C11 handlers operating on VMExecCtx
  const coreHandlers = `
#define H_ENSURE(need) do { if (jsc_ensure_stk(ctx, (need)) != 0) return jsc_handle_fail(ctx); } while (0)
#define H_CHECK(cond) do { if (!(cond)) return jsc_handle_fail(ctx); } while (0)
#define H_REQUIRE_POP(need) do { if (ctx->sp < (uint32_t)(need)) return jsc_handle_fail(ctx); } while (0)

static int h_CONST(VMExecCtx *ctx) {
  uint16_t idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value val;
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, idx, &val) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_GET_LOC(VMExecCtx *ctx) {
  uint16_t slot = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value val;
  H_CHECK(napi_get_element(ctx->env, ctx->slots_arr, slot, &val) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_SET_LOC(VMExecCtx *ctx) {
  uint16_t slot = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP(1u);
  H_CHECK(napi_set_element(ctx->env, ctx->slots_arr, slot, ctx->stk[ctx->sp - 1u]) == napi_ok);
  return 0;
}
static int h_GET_UP(VMExecCtx *ctx) {
  uint16_t depth = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t slot = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  EnvFrame *e = ctx->frame;
  while (depth-- > 0u && e) e = e->parent;
  napi_value earr, val;
  uint32_t slot_count = 0u;
  H_CHECK(e && napi_get_reference_value(ctx->env, e->slots_ref, &earr) == napi_ok);
  H_CHECK(napi_get_array_length(ctx->env, earr, &slot_count) == napi_ok && slot < slot_count);
  H_CHECK(napi_get_element(ctx->env, earr, slot, &val) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_SET_UP(VMExecCtx *ctx) {
  uint16_t depth = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t slot = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP(1u);
  EnvFrame *e = ctx->frame;
  while (depth-- > 0u && e) e = e->parent;
  napi_value earr;
  uint32_t slot_count = 0u;
  H_CHECK(e && napi_get_reference_value(ctx->env, e->slots_ref, &earr) == napi_ok);
  H_CHECK(napi_get_array_length(ctx->env, earr, &slot_count) == napi_ok && slot < slot_count);
  H_CHECK(napi_set_element(ctx->env, earr, slot, ctx->stk[ctx->sp - 1u]) == napi_ok);
  return 0;
}
static int h_GET_GLOBAL(VMExecCtx *ctx) {
  uint16_t idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value name, hg, val;
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, idx, &name) == napi_ok);
  H_CHECK(napi_get_reference_value(ctx->env, ctx->vm->host_globals_ref, &hg) == napi_ok);
  napi_value hargs[2] = { hg, name };
  val = call_helper(ctx->vm, 9u, 2u, hargs);
  H_CHECK(val != NULL);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_SET_GLOBAL(VMExecCtx *ctx) {
  uint16_t idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint8_t is_strict = ctx->code[ctx->ip++];
  H_REQUIRE_POP(1u);
  napi_value name, val = ctx->stk[ctx->sp - 1u];
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, idx, &name) == napi_ok);
  napi_value hargs[3] = { name, val, is_strict ? ctx->v_true : ctx->v_false };
  H_CHECK(call_helper(ctx->vm, 10u, 3u, hargs) != NULL);
  return 0;
}
static int h_TYPEOF_GLOBAL(VMExecCtx *ctx) {
  uint16_t idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value name, hg, val;
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, idx, &name) == napi_ok);
  H_CHECK(napi_get_reference_value(ctx->env, ctx->vm->host_globals_ref, &hg) == napi_ok);
  napi_value hargs[2] = { hg, name };
  val = call_helper(ctx->vm, 8u, 2u, hargs);
  H_CHECK(val != NULL);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_GET_THIS(VMExecCtx *ctx) {
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ctx->this_val ? ctx->this_val : ctx->v_undef;
  return 0;
}
static int h_GET_CTX(VMExecCtx *ctx) {
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ctx->ctx_val ? ctx->ctx_val : ctx->v_undef;
  return 0;
}
static int h_GET_ARGS(VMExecCtx *ctx) {
  if (!ctx->args_cache) {
    H_CHECK(napi_create_array_with_length(ctx->env, ctx->argc, &ctx->args_cache) == napi_ok);
    for (size_t i = 0; i < ctx->argc; i++) {
      napi_set_element(ctx->env, ctx->args_cache, (uint32_t)i, ctx->argv[i]);
    }
  }
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ctx->args_cache;
  return 0;
}
static int h_GET_SELF(VMExecCtx *ctx) {
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ctx->self_fn ? ctx->self_fn : ctx->v_undef;
  return 0;
}
static int h_POP(VMExecCtx *ctx) { H_REQUIRE_POP(1u); ctx->sp--; return 0; }
static int h_DUP(VMExecCtx *ctx) { H_REQUIRE_POP(1u); H_ENSURE(1u); ctx->stk[ctx->sp] = ctx->stk[ctx->sp - 1u]; ctx->sp++; return 0; }
static int h_DUP2(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  H_ENSURE(2u);
  ctx->stk[ctx->sp] = ctx->stk[ctx->sp - 2u];
  ctx->stk[ctx->sp + 1u] = ctx->stk[ctx->sp - 1u];
  ctx->sp += 2u;
  return 0;
}
static int h_SWAP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value t = ctx->stk[ctx->sp - 1u];
  ctx->stk[ctx->sp - 1u] = ctx->stk[ctx->sp - 2u];
  ctx->stk[ctx->sp - 2u] = t;
  return 0;
}
static int h_NEW_OBJ(VMExecCtx *ctx) {
  napi_value obj;
  H_CHECK(napi_create_object(ctx->env, &obj) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = obj;
  return 0;
}
static int h_NEW_ARR(VMExecCtx *ctx) {
  uint16_t cnt = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP(cnt);
  napi_value arr;
  H_CHECK(napi_create_array_with_length(ctx->env, cnt, &arr) == napi_ok);
  for (uint16_t i = 0; i < cnt; i++) {
    napi_set_element(ctx->env, arr, i, ctx->stk[ctx->sp - cnt + i]);
  }
  ctx->sp -= cnt;
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = arr;
  return 0;
}
static int h_GET_PROP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value key = ctx->stk[--ctx->sp];
  napi_value obj = ctx->stk[--ctx->sp];
  napi_value val;
  H_CHECK(napi_get_property(ctx->env, obj, key, &val) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_SET_PROP(VMExecCtx *ctx) {
  H_REQUIRE_POP(3u);
  napi_value val = ctx->stk[--ctx->sp];
  napi_value key = ctx->stk[--ctx->sp];
  napi_value obj = ctx->stk[--ctx->sp];
  H_CHECK(napi_set_property(ctx->env, obj, key, val) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = val;
  return 0;
}
static int h_DEL_PROP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value key = ctx->stk[--ctx->sp];
  napi_value obj = ctx->stk[--ctx->sp];
  bool ok = false;
  H_CHECK(napi_delete_property(ctx->env, obj, key, &ok) == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ok ? ctx->v_true : ctx->v_false;
  return 0;
}
static int h_NEW_REGEX(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value fl = ctx->stk[--ctx->sp];
  napi_value pt = ctx->stk[--ctx->sp];
  napi_value hargs[2] = { pt, fl };
  napi_value rx = call_helper(ctx->vm, 6u, 2u, hargs);
  H_CHECK(rx != NULL);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = rx;
  return 0;
}
static int h_NEG(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value a = ctx->stk[--ctx->sp];
  napi_valuetype ta;
  napi_typeof(ctx->env, a, &ta);
  if (ta == napi_number) {
    double d = 0.0; napi_value res;
    napi_get_value_double(ctx->env, a, &d);
    napi_create_double(ctx->env, -d, &res);
    ctx->stk[ctx->sp++] = res;
  } else {
    napi_value res = call_helper(ctx->vm, 14u, 1u, &a);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_POS(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value a = ctx->stk[--ctx->sp];
  napi_valuetype ta;
  napi_typeof(ctx->env, a, &ta);
  if (ta == napi_number) {
    ctx->stk[ctx->sp++] = a;
  } else {
    napi_value res = call_helper(ctx->vm, 15u, 1u, &a);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_NOT(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value a = ctx->stk[--ctx->sp], bval;
  H_CHECK(napi_coerce_to_bool(ctx->env, a, &bval) == napi_ok);
  bool bv = false; napi_get_value_bool(ctx->env, bval, &bv);
  ctx->stk[ctx->sp++] = bv ? ctx->v_false : ctx->v_true;
  return 0;
}
static int h_BIT_NOT(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value a = ctx->stk[--ctx->sp];
  napi_valuetype ta;
  napi_typeof(ctx->env, a, &ta);
  if (ta == napi_number) {
    double d = 0.0; napi_value res;
    napi_get_value_double(ctx->env, a, &d);
    napi_create_int32(ctx->env, ~js_to_i32(d), &res);
    ctx->stk[ctx->sp++] = res;
  } else {
    napi_value res = call_helper(ctx->vm, 16u, 1u, &a);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_TYPEOF(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value a = ctx->stk[--ctx->sp];
  napi_value res = call_helper(ctx->vm, 13u, 1u, &a);
  H_CHECK(res != NULL);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_VOID(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  ctx->sp--;
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = ctx->v_undef;
  return 0;
}
static int h_ADD(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_valuetype tl, tr;
  napi_typeof(ctx->env, l, &tl); napi_typeof(ctx->env, r, &tr);
  if (tl == napi_number && tr == napi_number) {
    double dl = 0, dr = 0; napi_value res;
    napi_get_value_double(ctx->env, l, &dl); napi_get_value_double(ctx->env, r, &dr);
    napi_create_double(ctx->env, dl + dr, &res);
    ctx->stk[ctx->sp++] = res;
  } else {
    napi_value hargs[2] = { l, r };
    napi_value res = call_helper(ctx->vm, 0u, 2u, hargs);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_ARITH(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  uint8_t op = ctx->cur_op;
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_valuetype tl, tr;
  napi_typeof(ctx->env, l, &tl); napi_typeof(ctx->env, r, &tr);
  if (tl == napi_number && tr == napi_number) {
    double dl = 0, dr = 0, out = 0; napi_value res;
    napi_get_value_double(ctx->env, l, &dl); napi_get_value_double(ctx->env, r, &dr);
    if (op == JSC_OP_SUB) out = dl - dr;
    else if (op == JSC_OP_MUL) out = dl * dr;
    else if (op == JSC_OP_DIV) out = dl / dr;
    else if (op == JSC_OP_MOD) out = fmod(dl, dr);
    else out = js_pow(dl, dr);
    napi_create_double(ctx->env, out, &res);
    ctx->stk[ctx->sp++] = res;
  } else {
    uint32_t hid = (op == JSC_OP_SUB) ? 17u : (op == JSC_OP_MUL) ? 18u : (op == JSC_OP_DIV) ? 19u : (op == JSC_OP_MOD) ? 20u : 21u;
    napi_value hargs[2] = { l, r };
    napi_value res = call_helper(ctx->vm, hid, 2u, hargs);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_BITOP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  uint8_t op = ctx->cur_op;
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_valuetype tl, tr;
  napi_typeof(ctx->env, l, &tl); napi_typeof(ctx->env, r, &tr);
  if (tl == napi_number && tr == napi_number) {
    double dl = 0, dr = 0; napi_value res;
    napi_get_value_double(ctx->env, l, &dl); napi_get_value_double(ctx->env, r, &dr);
    int32_t il = js_to_i32(dl);
    uint32_t ur = js_to_u32(dr) & 31u;
    if (op == JSC_OP_USHR) {
      napi_create_uint32(ctx->env, js_to_u32(dl) >> ur, &res);
    } else {
      int32_t ir = js_to_i32(dr), out = 0;
      if (op == JSC_OP_BIT_AND) out = il & ir;
      else if (op == JSC_OP_BIT_OR) out = il | ir;
      else if (op == JSC_OP_BIT_XOR) out = il ^ ir;
      else if (op == JSC_OP_SHL) out = (int32_t)((uint32_t)il << ur);
      else out = il >> ur;
      napi_create_int32(ctx->env, out, &res);
    }
    ctx->stk[ctx->sp++] = res;
  } else {
    uint32_t hid = (op == JSC_OP_BIT_AND) ? 22u : (op == JSC_OP_BIT_OR) ? 23u : (op == JSC_OP_BIT_XOR) ? 24u : (op == JSC_OP_SHL) ? 25u : (op == JSC_OP_SHR) ? 26u : 27u;
    napi_value hargs[2] = { l, r };
    napi_value res = call_helper(ctx->vm, hid, 2u, hargs);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_EQOP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_value hargs[2] = { l, r };
  napi_value res = call_helper(ctx->vm, 1u, 2u, hargs);
  H_CHECK(res != NULL);
  if (ctx->cur_op == JSC_OP_NEQ) {
    bool bv = false; napi_get_value_bool(ctx->env, res, &bv);
    res = bv ? ctx->v_false : ctx->v_true;
  }
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_SEQOP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  bool eq = false;
  H_CHECK(napi_strict_equals(ctx->env, l, r, &eq) == napi_ok);
  if (ctx->cur_op == JSC_OP_SNEQ) eq = !eq;
  ctx->stk[ctx->sp++] = eq ? ctx->v_true : ctx->v_false;
  return 0;
}
static int h_RELOP(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  uint8_t op = ctx->cur_op;
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_valuetype tl, tr;
  napi_typeof(ctx->env, l, &tl); napi_typeof(ctx->env, r, &tr);
  if (tl == napi_number && tr == napi_number) {
    double dl = 0, dr = 0;
    napi_get_value_double(ctx->env, l, &dl); napi_get_value_double(ctx->env, r, &dr);
    bool b = false;
    if (op == JSC_OP_LT) b = (dl < dr);
    else if (op == JSC_OP_LTE) b = (dl <= dr);
    else if (op == JSC_OP_GT) b = (dl > dr);
    else b = (dl >= dr);
    ctx->stk[ctx->sp++] = b ? ctx->v_true : ctx->v_false;
  } else {
    napi_value hargs[2] = { l, r };
    uint32_t hid = (op == JSC_OP_LT) ? 2u : (op == JSC_OP_LTE) ? 3u : (op == JSC_OP_GT) ? 11u : 12u;
    napi_value res = call_helper(ctx->vm, hid, 2u, hargs);
    H_CHECK(res != NULL);
    ctx->stk[ctx->sp++] = res;
  }
  return 0;
}
static int h_IN(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  napi_value hargs[2] = { l, r };
  napi_value res = call_helper(ctx->vm, 4u, 2u, hargs);
  H_CHECK(res != NULL);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_INSTANCEOF(VMExecCtx *ctx) {
  H_REQUIRE_POP(2u);
  napi_value r = ctx->stk[--ctx->sp], l = ctx->stk[--ctx->sp];
  bool inst = false;
  H_CHECK(napi_instanceof(ctx->env, l, r, &inst) == napi_ok);
  ctx->stk[ctx->sp++] = inst ? ctx->v_true : ctx->v_false;
  return 0;
}
static int h_JMP(VMExecCtx *ctx) {
  int32_t rel = read_i32(ctx->code + ctx->ip); ctx->ip += 4 + rel;
  return 0;
}
static int h_JMP_COND(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  int32_t rel = read_i32(ctx->code + ctx->ip); ctx->ip += 4;
  napi_value a = ctx->stk[--ctx->sp], bval;
  H_CHECK(napi_coerce_to_bool(ctx->env, a, &bval) == napi_ok);
  bool bv = false; napi_get_value_bool(ctx->env, bval, &bv);
  if ((ctx->cur_op == JSC_OP_JMP_FALSE && !bv) || (ctx->cur_op == JSC_OP_JMP_TRUE && bv)) {
    ctx->ip += rel;
  }
  return 0;
}
static int h_PUSH_TRY(VMExecCtx *ctx) {
  int32_t rel = read_i32(ctx->code + ctx->ip); ctx->ip += 4;
  if (jsc_reserve_try_stack(&ctx->try_stk, &ctx->try_cap, ctx->try_sp, 1u) != 0) {
    return jsc_handle_fail(ctx);
  }
  ctx->try_stk[ctx->try_sp].catch_ip = (uint32_t)((int32_t)ctx->ip + rel);
  ctx->try_stk[ctx->try_sp].saved_sp = ctx->sp;
  ctx->try_sp++;
  return 0;
}
static int h_POP_TRY(VMExecCtx *ctx) {
  if (ctx->try_sp > 0u) ctx->try_sp--;
  return 0;
}
static int h_THROW(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value ex = ctx->stk[--ctx->sp];
  if (ctx->try_sp > 0u) {
    ctx->try_sp--;
    ctx->sp = ctx->try_stk[ctx->try_sp].saved_sp;
    H_ENSURE(1u);
    ctx->stk[ctx->sp++] = ex;
    ctx->ip = ctx->try_stk[ctx->try_sp].catch_ip;
    return 0;
  }
  napi_throw(ctx->env, ex);
  ctx->ret_val = NULL;
  return 2;
}
static int h_RET(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  ctx->ret_val = ctx->stk[--ctx->sp];
  return 1;
}
static int h_CALL(VMExecCtx *ctx) {
  uint16_t call_argc = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP((uint32_t)call_argc + 1u);
  napi_value *cargs = call_argc > 0u ? &ctx->stk[ctx->sp - call_argc] : NULL;
  napi_value callee = ctx->stk[ctx->sp - call_argc - 1u];
  napi_value res;
  napi_status st = napi_call_function(ctx->env, ctx->v_undef, callee, call_argc, cargs, &res);
  ctx->sp -= (call_argc + 1u);
  H_CHECK(st == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_CALL_METHOD(VMExecCtx *ctx) {
  uint16_t call_argc = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP((uint32_t)call_argc + 2u);
  napi_value *cargs = call_argc > 0u ? &ctx->stk[ctx->sp - call_argc] : NULL;
  napi_value key = ctx->stk[ctx->sp - call_argc - 1u];
  napi_value obj = ctx->stk[ctx->sp - call_argc - 2u];
  napi_value fn_prop, res;
  napi_status st = napi_get_property(ctx->env, obj, key, &fn_prop);
  if (st == napi_ok) {
    st = napi_call_function(ctx->env, obj, fn_prop, call_argc, cargs, &res);
  }
  ctx->sp -= (call_argc + 2u);
  H_CHECK(st == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_NEW(VMExecCtx *ctx) {
  uint16_t call_argc = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  H_REQUIRE_POP((uint32_t)call_argc + 1u);
  napi_value *cargs = call_argc > 0u ? &ctx->stk[ctx->sp - call_argc] : NULL;
  napi_value ctor = ctx->stk[ctx->sp - call_argc - 1u];
  napi_value res;
  napi_status st = napi_new_instance(ctx->env, ctor, call_argc, cargs, &res);
  ctx->sp -= (call_argc + 1u);
  H_CHECK(st == napi_ok);
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
static int h_CLOSURE(VMExecCtx *ctx) {
  uint16_t cidx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value cfn = NULL;
  if (!jsc_closure_create(ctx->vm, ctx->env, cidx, ctx->frame, &cfn)) {
    return jsc_handle_fail(ctx);
  }
  H_ENSURE(1u);
  ctx->stk[ctx->sp++] = cfn;
  return 0;
}
static int h_FOR_IN_KEYS(VMExecCtx *ctx) {
  H_REQUIRE_POP(1u);
  napi_value o = ctx->stk[--ctx->sp];
  napi_value res = call_helper(ctx->vm, 7u, 1u, &o);
  H_CHECK(res != NULL);
  ctx->stk[ctx->sp++] = res;
  return 0;
}
#undef H_REQUIRE_POP
`;

  const fusedBaseHandler = (name) => {
    if (name === "ADD") return "h_ADD";
    if (["SUB", "MUL", "DIV", "MOD", "POW"].includes(name)) return "h_ARITH";
    if (["BIT_AND", "BIT_OR", "BIT_XOR", "SHL", "SHR", "USHR"].includes(name)) return "h_BITOP";
    if (["EQ", "NEQ"].includes(name)) return "h_EQOP";
    if (["SEQ", "SNEQ"].includes(name)) return "h_SEQOP";
    if (["LT", "LTE", "GT", "GTE"].includes(name)) return "h_RELOP";
    if (name === "IN") return "h_IN";
    return "h_INSTANCEOF";
  };
  const activeFusedSet = new Set(activeFusedNames);
  const fusedHandlers = FUSED_BINARY_OPS.filter((name) => activeFusedSet.has(name)).map((name) => `
static int h_CONST_PAIR_${name}(VMExecCtx *ctx) {
  uint16_t left_idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t right_idx = read_u16(ctx->code + ctx->ip); ctx->ip += 2u;
  napi_value left, right;
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, left_idx, &left) == napi_ok);
  H_CHECK(napi_get_element(ctx->env, ctx->consts_arr, right_idx, &right) == napi_ok);
  H_ENSURE(2u);
  ctx->stk[ctx->sp++] = left;
  ctx->stk[ctx->sp++] = right;
  uint8_t previous_op = ctx->cur_op;
  ctx->cur_op = JSC_OP_${name};
  int result = ${fusedBaseHandler(name)}(ctx);
  ctx->cur_op = previous_op;
  return result;
}`).join("\n");

  const opHandlerName = (opName) => {
    if (["SUB", "MUL", "DIV", "MOD", "POW"].includes(opName)) return "h_ARITH";
    if (["BIT_AND", "BIT_OR", "BIT_XOR", "SHL", "SHR", "USHR"].includes(opName)) return "h_BITOP";
    if (["EQ", "NEQ"].includes(opName)) return "h_EQOP";
    if (["SEQ", "SNEQ"].includes(opName)) return "h_SEQOP";
    if (["LT", "LTE", "GT", "GTE"].includes(opName)) return "h_RELOP";
    if (["JMP_FALSE", "JMP_TRUE"].includes(opName)) return "h_JMP_COND";
    return `h_${opName}`;
  };

  const cloneFns = [];
  const emittedClones = new Set();
  const tblInit = [];
  for (let i = 0; i < 256; i++) {
    const e = plan.slotEntries[i];
    if (e.kind === "trap") {
      tblInit.push(`jsc_trap_${e.trapIdx}`);
    } else if (e.cloneIdx === 1) {
      const cname = `h_clone_${e.opName}`;
      if (!emittedClones.has(e.opName)) {
        emittedClones.add(e.opName);
        const targetFn = opHandlerName(e.opName);
        const junk = (rng.nextU32() | 1) >>> 0;
        const predTrue = emitOpaquePred(va, vb, true, rng);
        cloneFns.push(`
static int ${cname}(VMExecCtx *ctx) {
  volatile uint32_t _hva = ctx->run_salt ^ ${junk}u;
  volatile uint32_t _hvb = ctx->sp + ${i + 5}u;
  if (${predTrue}) {
    return ${targetFn}(ctx);
  }
  return 2;
}`);
      }
      tblInit.push(cname);
    } else {
      tblInit.push(opHandlerName(e.opName));
    }
  }

  const st = plan.stateIds;
  const adInit = adConfig
    ? `  uint32_t _ad_tick = 0u;\n  uint32_t _ad_next = (((++vm->ad_call_seq % ${adConfig.callStride}u) == 0u)) ? 0u : ${adConfig.stepStride}u;\n`
    : "";
  const adLoopCheck = adConfig
    ? `    if (_ad_tick >= _ad_next && jsc_ad_tick_check(vm, env, _ad_tick, &_ad_next, ${adConfig.stepStride}u)) { ctx.ret_val = NULL; break; }\n    _ad_tick++;\n`
    : "";
  const stSetup = [
    `  uint32_t st_check = ${mbaConst32Expr(st.S_CHECK, "_va", "_vb", rng, intense)};`,
    `  uint32_t st_fetch = ${mbaConst32Expr(st.S_FETCH, "_va", "_vb", rng, intense)};`,
    `  uint32_t st_disp = ${mbaConst32Expr(st.S_DISP, "_va", "_vb", rng, intense)};`,
    `  uint32_t st_ret = ${mbaConst32Expr(st.S_RET, "_va", "_vb", rng, intense)};`,
    `  uint32_t st_trap = ${mbaConst32Expr(st.S_TRAP, "_va", "_vb", rng, intense)};`,
  ];
  for (let d = 0; d < plan.decoyCount; d++) {
    stSetup.push(
      `  uint32_t st_decoy_${d} = ${mbaConst32Expr(st[`S_DECOY_${d}`], "_va", "_vb", rng, intense)};`
    );
  }

  const dCheckToFetch = (st.S_CHECK ^ st.S_FETCH) >>> 0;
  const dCheckToRet = (st.S_CHECK ^ st.S_RET) >>> 0;
  const dFetchToDisp = (st.S_FETCH ^ st.S_DISP) >>> 0;
  const dDispToCheck = (st.S_DISP ^ st.S_CHECK) >>> 0;
  const dDispToRet = (st.S_DISP ^ st.S_RET) >>> 0;
  const dTrapToRet = (st.S_TRAP ^ st.S_RET) >>> 0;

  const arms = [
    {
      cond: "state == st_check",
      body: `
      if (${emitOpaquePred("_va", "_vb", false, rng)}) {
        state = st_decoy_0;
      } else if (ctx.ip < ctx.code_len) {
        state ^= ${mbaConst32Expr(dCheckToFetch, "_va", "_vb", rng, intense)};
      } else {
        state ^= ${mbaConst32Expr(dCheckToRet, "_va", "_vb", rng, intense)};
      }`,
    },
    {
      cond: "state == st_fetch",
      body: `
      uint8_t op = ctx.code[ctx.ip++];
      ctx.cur_op = op;
      state ^= ${mbaConst32Expr(dFetchToDisp, "_va", "_vb", rng, intense)};`,
    },
    {
      cond: "state == st_disp",
      body: `
      uint32_t _z = ${mbaZeroExpr("_va", "_vb", rng.int(0, 2))};
      uint32_t _slot = ((uint32_t)vm->disp_map[(uint8_t)(ctx.cur_op ^ (uint8_t)_z)] ^ vm->disp_xor) & 0xffu;
      int _rc = dispatch_tbl[_slot](&ctx);
      if (${emitOpaquePred("_va", "_vb", true, rng)}) {
        if (_rc == 0) {
          state ^= ${mbaConst32Expr(dDispToCheck, "_va", "_vb", rng, intense)};
        } else {
          state ^= ${mbaConst32Expr(dDispToRet, "_va", "_vb", rng, intense)};
        }
      } else {
        state = st_trap;
      }`,
    },
    {
      cond: "state == st_trap",
      body: `
      ctx.ret_val = NULL;
      state ^= ${mbaConst32Expr(dTrapToRet, "_va", "_vb", rng, intense)};`,
    },
  ];

  for (let d = 0; d < plan.decoyCount; d++) {
    const decoyDelta = (st[`S_DECOY_${d}`] ^ (d + 1 < plan.decoyCount ? st[`S_DECOY_${d + 1}`] : st.S_CHECK)) >>> 0;
    arms.push({
      cond: `state == st_decoy_${d}`,
      body: `
      _va ^= _vb + ${(d + 1) * 37}u;
      ctx.run_salt = (_va | 1u);
      state ^= ${decoyDelta}u;`,
    });
  }

  rng.shuffle(arms);

  const flattenedExecFn = `
static napi_value vm_exec(
  VMState *vm,
  uint32_t fn_idx,
  napi_value this_val,
  size_t argc,
  const napi_value *argv,
  EnvFrame *parent_env,
  napi_value self_fn,
  napi_value ctx_val
) {
  napi_env env = vm->env;
  if (fn_idx >= vm->num_funcs) {
    napi_throw_error(env, "E0", "E0");
    return NULL;
  }
  VMFunc *fn = &vm->funcs[fn_idx];

  napi_value v_undef, v_null, v_true, v_false, consts_arr;
  napi_get_undefined(env, &v_undef);
  napi_get_null(env, &v_null);
  napi_get_boolean(env, true, &v_true);
  napi_get_boolean(env, false, &v_false);
  if (napi_get_reference_value(env, vm->consts_ref, &consts_arr) != napi_ok) return NULL;

  napi_value slots_arr;
  if (napi_create_array_with_length(env, fn->num_locals, &slots_arr) != napi_ok) return NULL;
  size_t copy_n = argc < fn->num_params ? argc : fn->num_params;
  for (size_t i = 0; i < copy_n; i++) {
    napi_set_element(env, slots_arr, (uint32_t)i, argv[i]);
  }
  for (uint32_t i = (uint32_t)copy_n; i < fn->num_locals; i++) {
    napi_set_element(env, slots_arr, i, v_undef);
  }

  EnvFrame *frame = env_frame_create(vm, env, slots_arr, parent_env);
  if (!frame) return NULL;

  uint32_t stk_cap = 128u;
  napi_value *stk = (napi_value *)malloc(stk_cap * sizeof(napi_value));
  uint32_t try_cap = 16u;
  TryEntry *try_stk = (TryEntry *)malloc(try_cap * sizeof(TryEntry));
  if (!stk || !try_stk) {
    free(stk);
    free(try_stk);
    env_frame_release(vm, frame, !vm->tearing_down);
    napi_throw_error(env, NULL, "E0");
    return NULL;
  }

  VMExecCtx ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.vm = vm;
  ctx.env = env;
  ctx.fn = fn;
  ctx.frame = frame;
  ctx.slots_arr = slots_arr;
  ctx.consts_arr = consts_arr;
  ctx.v_undef = v_undef;
  ctx.v_null = v_null;
  ctx.v_true = v_true;
  ctx.v_false = v_false;
  ctx.this_val = this_val;
  ctx.self_fn = self_fn;
  ctx.ctx_val = ctx_val ? ctx_val : v_undef;
  ctx.argc = argc;
  ctx.argv = argv;
  ctx.stk = stk;
  ctx.sp = 0u;
  ctx.stk_cap = stk_cap;
  ctx.try_stk = try_stk;
  ctx.try_sp = 0u;
  ctx.try_cap = try_cap;
  ctx.ip = 0u;
  ctx.code = fn->code;
  ctx.code_len = fn->code_len;
  ctx.ret_val = v_undef;
  ctx.run_salt = vm->run_salt;

  volatile uint32_t _va = (uint32_t)((uintptr_t)&ctx ^ (uintptr_t)fn ^ 0x9e3779b9u);
  volatile uint32_t _vb = (uint32_t)(fn_idx * 0x85ebca6bu + fn->code_len + 1u);
${stSetup.join("\n")}
${adInit}  uint32_t state = st_check;

  while (state != st_ret) {
${adLoopCheck}${arms.map((a, idx) => `    ${idx === 0 ? "if" : "else if"} (${a.cond}) {${a.body}\n    }`).join("\n")}
    else {
      state = st_trap;
    }
  }

  free(ctx.stk);
  free(ctx.try_stk);
  env_frame_release(vm, frame, !vm->tearing_down);
  return ctx.ret_val;
}`;

  return `
typedef int (*VmHandlerFn)(VMExecCtx *);
${trapFns.join("\n")}
${coreHandlers}
${fusedHandlers}
${cloneFns.join("\n")}

static const VmHandlerFn dispatch_tbl[256] = {
  ${tblInit.join(", ")}
};
${flattenedExecFn}
`;
}

function emitBaselineSwitchExec(adConfig = null, activeFusedNames = FUSED_BINARY_OPS) {
  const adInit = adConfig
    ? `  uint32_t _ad_tick = 0u;\n  uint32_t _ad_next = (((++vm->ad_call_seq % ${adConfig.callStride}u) == 0u)) ? 0u : ${adConfig.stepStride}u;\n`
    : "";
  const adLoopCheck = adConfig
    ? `    if (_ad_tick >= _ad_next && jsc_ad_tick_check(vm, env, _ad_tick, &_ad_next, ${adConfig.stepStride}u)) { ret_val = NULL; goto done; }\n    _ad_tick++;\n`
    : "";
  const activeFusedSet = new Set(activeFusedNames);
  const fusedBaselineCases = FUSED_BINARY_OPS.filter((name) => activeFusedSet.has(name)).map((name) => {
    const index = FUSED_BINARY_OPS.indexOf(name);
    return `
      case JSC_OP_CONST_PAIR_${name}: {
        uint16_t left_idx = read_u16(code + ip); ip += 2u;
        uint16_t right_idx = read_u16(code + ip); ip += 2u;
        napi_value left, right;
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, left_idx, &left) == napi_ok);
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, right_idx, &right) == napi_ok);
        napi_value hargs[2] = { left, right };
        napi_value result = call_helper(vm, ${32 + index}u, 2u, hargs);
        CHECK_OR_UNWIND(result != NULL);
        ENSURE_STK(1u);
        stk[sp++] = result;
        break;
      }`;
  }).join("\n");
  return `
static napi_value vm_exec(
  VMState *vm,
  uint32_t fn_idx,
  napi_value this_val,
  size_t argc,
  const napi_value *argv,
  EnvFrame *parent_env,
  napi_value self_fn,
  napi_value ctx_val
) {
  napi_env env = vm->env;
  if (fn_idx >= vm->num_funcs) {
    napi_throw_error(env, "E0", "E0");
    return NULL;
  }
  VMFunc *fn = &vm->funcs[fn_idx];

  napi_value v_undef, v_null, v_true, v_false, consts_arr;
  napi_value args_cache = NULL;
  napi_get_undefined(env, &v_undef);
  napi_get_null(env, &v_null);
  napi_get_boolean(env, true, &v_true);
  napi_get_boolean(env, false, &v_false);
  if (napi_get_reference_value(env, vm->consts_ref, &consts_arr) != napi_ok) return NULL;

  napi_value slots_arr;
  if (napi_create_array_with_length(env, fn->num_locals, &slots_arr) != napi_ok) return NULL;
  size_t copy_n = argc < fn->num_params ? argc : fn->num_params;
  for (size_t i = 0; i < copy_n; i++) {
    napi_set_element(env, slots_arr, (uint32_t)i, argv[i]);
  }
  for (uint32_t i = (uint32_t)copy_n; i < fn->num_locals; i++) {
    napi_set_element(env, slots_arr, i, v_undef);
  }

  EnvFrame *frame = env_frame_create(vm, env, slots_arr, parent_env);
  if (!frame) return NULL;

  uint32_t stk_cap = 128;
  uint32_t sp = 0;
  napi_value *stk = (napi_value *)malloc(stk_cap * sizeof(napi_value));
  uint32_t try_cap = 16;
  uint32_t try_sp = 0;
  TryEntry *try_stk = (TryEntry *)malloc(try_cap * sizeof(TryEntry));
  if (!stk || !try_stk) {
    free(stk);
    free(try_stk);
    env_frame_release(vm, frame, !vm->tearing_down);
    napi_throw_error(env, NULL, "E0");
    return NULL;
  }

  #define ENSURE_STK(need) do { if (jsc_reserve_napi_stack(&stk, &stk_cap, sp, (uint32_t)(need)) != 0) { napi_throw_error(env, NULL, "E0"); ret_val = NULL; goto done; } } while (0)

  #define CHECK_OR_UNWIND(cond_expr) do { \\
    if (!(cond_expr)) { \\
      bool _pend = false; \\
      napi_is_exception_pending(env, &_pend); \\
      napi_value _ex = NULL; \\
      if (_pend) { \\
        napi_get_and_clear_last_exception(env, &_ex); \\
      } else { \\
        napi_value _msg = NULL; \\
        napi_create_string_utf8(env, "E0", 2, &_msg); \\
        napi_create_type_error(env, _msg, _msg, &_ex); \\
      } \\
      if (_ex != NULL) { \\
        if (try_sp > 0) { \\
          try_sp--; \\
          sp = try_stk[try_sp].saved_sp; \\
          ENSURE_STK(1); \\
          stk[sp++] = _ex; \\
          ip = try_stk[try_sp].catch_ip; \\
          goto next_op; \\
        } \\
        napi_throw(env, _ex); \\
      } \\
      ret_val = NULL; \\
      goto done; \\
    } \\
  } while (0)
  #define REQUIRE_POP(need) CHECK_OR_UNWIND(sp >= (uint32_t)(need))

  napi_value ret_val = v_undef;
  uint32_t ip = 0;
  const uint8_t *code = fn->code;
  uint32_t code_len = fn->code_len;
${adInit}
  while (ip < code_len) {
    next_op:;
    if (ip >= code_len) break;
${adLoopCheck}    uint8_t op = code[ip++];
    switch (op) {
      case JSC_OP_CONST: {
        uint16_t idx = read_u16(code + ip); ip += 2;
        napi_value val;
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, idx, &val) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
${fusedBaselineCases}
      case JSC_OP_GET_LOC: {
        uint16_t slot = read_u16(code + ip); ip += 2;
        napi_value val;
        CHECK_OR_UNWIND(napi_get_element(env, slots_arr, slot, &val) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_SET_LOC: {
        uint16_t slot = read_u16(code + ip); ip += 2;
        REQUIRE_POP(1u);
        CHECK_OR_UNWIND(napi_set_element(env, slots_arr, slot, stk[sp - 1]) == napi_ok);
        break;
      }
      case JSC_OP_GET_UP: {
        uint16_t depth = read_u16(code + ip); ip += 2;
        uint16_t slot = read_u16(code + ip); ip += 2;
        EnvFrame *e = frame;
        while (depth-- > 0 && e) e = e->parent;
        napi_value earr, val;
        uint32_t slot_count = 0u;
        CHECK_OR_UNWIND(e && napi_get_reference_value(env, e->slots_ref, &earr) == napi_ok);
        CHECK_OR_UNWIND(napi_get_array_length(env, earr, &slot_count) == napi_ok && slot < slot_count);
        CHECK_OR_UNWIND(napi_get_element(env, earr, slot, &val) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_SET_UP: {
        uint16_t depth = read_u16(code + ip); ip += 2;
        uint16_t slot = read_u16(code + ip); ip += 2;
        REQUIRE_POP(1u);
        EnvFrame *e = frame;
        while (depth-- > 0 && e) e = e->parent;
        napi_value earr;
        uint32_t slot_count = 0u;
        CHECK_OR_UNWIND(e && napi_get_reference_value(env, e->slots_ref, &earr) == napi_ok);
        CHECK_OR_UNWIND(napi_get_array_length(env, earr, &slot_count) == napi_ok && slot < slot_count);
        CHECK_OR_UNWIND(napi_set_element(env, earr, slot, stk[sp - 1]) == napi_ok);
        break;
      }
      case JSC_OP_GET_GLOBAL: {
        uint16_t idx = read_u16(code + ip); ip += 2;
        napi_value name, hg, val;
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, idx, &name) == napi_ok);
        CHECK_OR_UNWIND(napi_get_reference_value(env, vm->host_globals_ref, &hg) == napi_ok);
        napi_value hargs[2] = { hg, name };
        val = call_helper(vm, 9, 2, hargs);
        CHECK_OR_UNWIND(val != NULL);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_SET_GLOBAL: {
        uint16_t idx = read_u16(code + ip); ip += 2;
        uint8_t is_strict = code[ip++];
        REQUIRE_POP(1u);
        napi_value name, val = stk[sp - 1];
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, idx, &name) == napi_ok);
        napi_value hargs[3] = { name, val, is_strict ? v_true : v_false };
        CHECK_OR_UNWIND(call_helper(vm, 10, 3, hargs) != NULL);
        break;
      }
      case JSC_OP_TYPEOF_GLOBAL: {
        uint16_t idx = read_u16(code + ip); ip += 2;
        napi_value name, hg, val;
        CHECK_OR_UNWIND(napi_get_element(env, consts_arr, idx, &name) == napi_ok);
        CHECK_OR_UNWIND(napi_get_reference_value(env, vm->host_globals_ref, &hg) == napi_ok);
        napi_value hargs[2] = { hg, name };
        val = call_helper(vm, 8, 2, hargs);
        CHECK_OR_UNWIND(val != NULL);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_GET_THIS: {
        ENSURE_STK(1);
        stk[sp++] = this_val ? this_val : v_undef;
        break;
      }
      case JSC_OP_GET_CTX: {
        ENSURE_STK(1);
        stk[sp++] = ctx_val ? ctx_val : v_undef;
        break;
      }
      case JSC_OP_GET_ARGS: {
        if (!args_cache) {
          CHECK_OR_UNWIND(napi_create_array_with_length(env, argc, &args_cache) == napi_ok);
          for (size_t i = 0; i < argc; i++) {
            napi_set_element(env, args_cache, (uint32_t)i, argv[i]);
          }
        }
        ENSURE_STK(1);
        stk[sp++] = args_cache;
        break;
      }
      case JSC_OP_GET_SELF: {
        ENSURE_STK(1);
        stk[sp++] = self_fn ? self_fn : v_undef;
        break;
      }
      case JSC_OP_POP: { REQUIRE_POP(1u); sp--; break; }
      case JSC_OP_DUP: { REQUIRE_POP(1u); ENSURE_STK(1); stk[sp] = stk[sp - 1]; sp++; break; }
      case JSC_OP_DUP2: {
        REQUIRE_POP(2u);
        ENSURE_STK(2);
        stk[sp] = stk[sp - 2];
        stk[sp + 1] = stk[sp - 1];
        sp += 2;
        break;
      }
      case JSC_OP_SWAP: {
        REQUIRE_POP(2u);
        napi_value t = stk[sp - 1];
        stk[sp - 1] = stk[sp - 2];
        stk[sp - 2] = t;
        break;
      }
      case JSC_OP_NEW_OBJ: {
        napi_value obj;
        CHECK_OR_UNWIND(napi_create_object(env, &obj) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = obj;
        break;
      }
      case JSC_OP_NEW_ARR: {
        uint16_t cnt = read_u16(code + ip); ip += 2;
        REQUIRE_POP(cnt);
        napi_value arr;
        CHECK_OR_UNWIND(napi_create_array_with_length(env, cnt, &arr) == napi_ok);
        for (uint16_t i = 0; i < cnt; i++) {
          napi_set_element(env, arr, i, stk[sp - cnt + i]);
        }
        sp -= cnt;
        ENSURE_STK(1);
        stk[sp++] = arr;
        break;
      }
      case JSC_OP_GET_PROP: {
        REQUIRE_POP(2u);
        napi_value key = stk[--sp];
        napi_value obj = stk[--sp];
        napi_value val;
        CHECK_OR_UNWIND(napi_get_property(env, obj, key, &val) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_SET_PROP: {
        REQUIRE_POP(3u);
        napi_value val = stk[--sp];
        napi_value key = stk[--sp];
        napi_value obj = stk[--sp];
        CHECK_OR_UNWIND(napi_set_property(env, obj, key, val) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = val;
        break;
      }
      case JSC_OP_DEL_PROP: {
        REQUIRE_POP(2u);
        napi_value key = stk[--sp];
        napi_value obj = stk[--sp];
        bool ok = false;
        CHECK_OR_UNWIND(napi_delete_property(env, obj, key, &ok) == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = ok ? v_true : v_false;
        break;
      }
      case JSC_OP_NEW_REGEX: {
        REQUIRE_POP(2u);
        napi_value fl = stk[--sp];
        napi_value pt = stk[--sp];
        napi_value hargs[2] = { pt, fl };
        napi_value rx = call_helper(vm, 6, 2, hargs);
        CHECK_OR_UNWIND(rx != NULL);
        ENSURE_STK(1);
        stk[sp++] = rx;
        break;
      }
      case JSC_OP_NEG: {
        REQUIRE_POP(1u);
        napi_value a = stk[--sp];
        napi_valuetype ta;
        napi_typeof(env, a, &ta);
        if (ta == napi_number) {
          double d = 0.0; napi_value res;
          napi_get_value_double(env, a, &d);
          napi_create_double(env, -d, &res);
          stk[sp++] = res;
        } else {
          napi_value res = call_helper(vm, 14, 1, &a);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_POS: {
        REQUIRE_POP(1u);
        napi_value a = stk[--sp];
        napi_valuetype ta;
        napi_typeof(env, a, &ta);
        if (ta == napi_number) {
          stk[sp++] = a;
        } else {
          napi_value res = call_helper(vm, 15, 1, &a);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_NOT: {
        REQUIRE_POP(1u);
        napi_value a = stk[--sp], bval;
        CHECK_OR_UNWIND(napi_coerce_to_bool(env, a, &bval) == napi_ok);
        bool bv = false; napi_get_value_bool(env, bval, &bv);
        stk[sp++] = bv ? v_false : v_true;
        break;
      }
      case JSC_OP_BIT_NOT: {
        REQUIRE_POP(1u);
        napi_value a = stk[--sp];
        napi_valuetype ta;
        napi_typeof(env, a, &ta);
        if (ta == napi_number) {
          double d = 0.0; napi_value res;
          napi_get_value_double(env, a, &d);
          napi_create_int32(env, ~js_to_i32(d), &res);
          stk[sp++] = res;
        } else {
          napi_value res = call_helper(vm, 16, 1, &a);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_TYPEOF: {
        REQUIRE_POP(1u);
        napi_value a = stk[--sp];
        napi_value res = call_helper(vm, 13, 1, &a);
        CHECK_OR_UNWIND(res != NULL);
        stk[sp++] = res;
        break;
      }
      case JSC_OP_VOID: {
        REQUIRE_POP(1u);
        sp--;
        ENSURE_STK(1);
        stk[sp++] = v_undef;
        break;
      }
      case JSC_OP_ADD: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_valuetype tl, tr;
        napi_typeof(env, l, &tl); napi_typeof(env, r, &tr);
        if (tl == napi_number && tr == napi_number) {
          double dl = 0, dr = 0; napi_value res;
          napi_get_value_double(env, l, &dl); napi_get_value_double(env, r, &dr);
          napi_create_double(env, dl + dr, &res);
          stk[sp++] = res;
        } else {
          napi_value hargs[2] = { l, r };
          napi_value res = call_helper(vm, 0, 2, hargs);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_SUB: case JSC_OP_MUL: case JSC_OP_DIV: case JSC_OP_MOD: case JSC_OP_POW: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_valuetype tl, tr;
        napi_typeof(env, l, &tl); napi_typeof(env, r, &tr);
        if (tl == napi_number && tr == napi_number) {
          double dl = 0, dr = 0, out = 0; napi_value res;
          napi_get_value_double(env, l, &dl); napi_get_value_double(env, r, &dr);
          if (op == JSC_OP_SUB) out = dl - dr;
          else if (op == JSC_OP_MUL) out = dl * dr;
          else if (op == JSC_OP_DIV) out = dl / dr;
          else if (op == JSC_OP_MOD) out = fmod(dl, dr);
          else out = js_pow(dl, dr);
          napi_create_double(env, out, &res);
          stk[sp++] = res;
        } else {
          uint32_t hid = (op == JSC_OP_SUB) ? 17 : (op == JSC_OP_MUL) ? 18 : (op == JSC_OP_DIV) ? 19 : (op == JSC_OP_MOD) ? 20 : 21;
          napi_value hargs[2] = { l, r };
          napi_value res = call_helper(vm, hid, 2, hargs);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_BIT_AND: case JSC_OP_BIT_OR: case JSC_OP_BIT_XOR:
      case JSC_OP_SHL: case JSC_OP_SHR: case JSC_OP_USHR: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_valuetype tl, tr;
        napi_typeof(env, l, &tl); napi_typeof(env, r, &tr);
        if (tl == napi_number && tr == napi_number) {
          double dl = 0, dr = 0; napi_value res;
          napi_get_value_double(env, l, &dl); napi_get_value_double(env, r, &dr);
          int32_t il = js_to_i32(dl);
          uint32_t ur = js_to_u32(dr) & 31u;
          if (op == JSC_OP_USHR) {
            napi_create_uint32(env, js_to_u32(dl) >> ur, &res);
          } else {
            int32_t ir = js_to_i32(dr), out = 0;
            if (op == JSC_OP_BIT_AND) out = il & ir;
            else if (op == JSC_OP_BIT_OR) out = il | ir;
            else if (op == JSC_OP_BIT_XOR) out = il ^ ir;
            else if (op == JSC_OP_SHL) out = (int32_t)((uint32_t)il << ur);
            else out = il >> ur;
            napi_create_int32(env, out, &res);
          }
          stk[sp++] = res;
        } else {
          uint32_t hid = (op == JSC_OP_BIT_AND) ? 22 : (op == JSC_OP_BIT_OR) ? 23 : (op == JSC_OP_BIT_XOR) ? 24 : (op == JSC_OP_SHL) ? 25 : (op == JSC_OP_SHR) ? 26 : 27;
          napi_value hargs[2] = { l, r };
          napi_value res = call_helper(vm, hid, 2, hargs);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_EQ: case JSC_OP_NEQ: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_value hargs[2] = { l, r };
        napi_value res = call_helper(vm, 1, 2, hargs);
        CHECK_OR_UNWIND(res != NULL);
        if (op == JSC_OP_NEQ) {
          bool bv = false; napi_get_value_bool(env, res, &bv);
          res = bv ? v_false : v_true;
        }
        stk[sp++] = res;
        break;
      }
      case JSC_OP_SEQ: case JSC_OP_SNEQ: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        bool eq = false;
        CHECK_OR_UNWIND(napi_strict_equals(env, l, r, &eq) == napi_ok);
        if (op == JSC_OP_SNEQ) eq = !eq;
        stk[sp++] = eq ? v_true : v_false;
        break;
      }
      case JSC_OP_LT: case JSC_OP_LTE: case JSC_OP_GT: case JSC_OP_GTE: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_valuetype tl, tr;
        napi_typeof(env, l, &tl); napi_typeof(env, r, &tr);
        if (tl == napi_number && tr == napi_number) {
          double dl = 0, dr = 0;
          napi_get_value_double(env, l, &dl); napi_get_value_double(env, r, &dr);
          bool b = false;
          if (op == JSC_OP_LT) b = (dl < dr);
          else if (op == JSC_OP_LTE) b = (dl <= dr);
          else if (op == JSC_OP_GT) b = (dl > dr);
          else b = (dl >= dr);
          stk[sp++] = b ? v_true : v_false;
        } else {
          napi_value hargs[2] = { l, r };
          uint32_t hid = (op == JSC_OP_LT) ? 2 : (op == JSC_OP_LTE) ? 3 : (op == JSC_OP_GT) ? 11 : 12;
          napi_value res = call_helper(vm, hid, 2, hargs);
          CHECK_OR_UNWIND(res != NULL);
          stk[sp++] = res;
        }
        break;
      }
      case JSC_OP_IN: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        napi_value hargs[2] = { l, r };
        napi_value res = call_helper(vm, 4, 2, hargs);
        CHECK_OR_UNWIND(res != NULL);
        stk[sp++] = res;
        break;
      }
      case JSC_OP_INSTANCEOF: {
        REQUIRE_POP(2u);
        napi_value r = stk[--sp], l = stk[--sp];
        bool inst = false;
        CHECK_OR_UNWIND(napi_instanceof(env, l, r, &inst) == napi_ok);
        stk[sp++] = inst ? v_true : v_false;
        break;
      }
      case JSC_OP_JMP: {
        int32_t rel = read_i32(code + ip); ip += 4 + rel;
        break;
      }
      case JSC_OP_JMP_FALSE: case JSC_OP_JMP_TRUE: {
        REQUIRE_POP(1u);
        int32_t rel = read_i32(code + ip); ip += 4;
        napi_value a = stk[--sp], bval;
        CHECK_OR_UNWIND(napi_coerce_to_bool(env, a, &bval) == napi_ok);
        bool bv = false; napi_get_value_bool(env, bval, &bv);
        if ((op == JSC_OP_JMP_FALSE && !bv) || (op == JSC_OP_JMP_TRUE && bv)) ip += rel;
        break;
      }
      case JSC_OP_PUSH_TRY: {
        int32_t rel = read_i32(code + ip); ip += 4;
        if (jsc_reserve_try_stack(&try_stk, &try_cap, try_sp, 1u) != 0) {
          napi_throw_error(env, NULL, "E0");
          ret_val = NULL;
          goto done;
        }
        try_stk[try_sp].catch_ip = (uint32_t)((int32_t)ip + rel);
        try_stk[try_sp].saved_sp = sp;
        try_sp++;
        break;
      }
      case JSC_OP_POP_TRY: {
        if (try_sp > 0) try_sp--;
        break;
      }
      case JSC_OP_THROW: {
        REQUIRE_POP(1u);
        napi_value ex = stk[--sp];
        if (try_sp > 0) {
          try_sp--;
          sp = try_stk[try_sp].saved_sp;
          ENSURE_STK(1);
          stk[sp++] = ex;
          ip = try_stk[try_sp].catch_ip;
          break;
        }
        napi_throw(env, ex);
        ret_val = NULL;
        goto done;
      }
      case JSC_OP_RET: {
        REQUIRE_POP(1u);
        ret_val = stk[--sp];
        goto done;
      }
      case JSC_OP_CALL: {
        uint16_t call_argc = read_u16(code + ip); ip += 2;
        REQUIRE_POP((uint32_t)call_argc + 1u);
        napi_value *cargs = call_argc > 0 ? &stk[sp - call_argc] : NULL;
        napi_value callee = stk[sp - call_argc - 1];
        napi_value res;
        napi_status st = napi_call_function(env, v_undef, callee, call_argc, cargs, &res);
        sp -= (call_argc + 1);
        CHECK_OR_UNWIND(st == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = res;
        break;
      }
      case JSC_OP_CALL_METHOD: {
        uint16_t call_argc = read_u16(code + ip); ip += 2;
        REQUIRE_POP((uint32_t)call_argc + 2u);
        napi_value *cargs = call_argc > 0 ? &stk[sp - call_argc] : NULL;
        napi_value key = stk[sp - call_argc - 1];
        napi_value obj = stk[sp - call_argc - 2];
        napi_value fn_prop, res;
        napi_status st = napi_get_property(env, obj, key, &fn_prop);
        if (st == napi_ok) {
          st = napi_call_function(env, obj, fn_prop, call_argc, cargs, &res);
        }
        sp -= (call_argc + 2);
        CHECK_OR_UNWIND(st == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = res;
        break;
      }
      case JSC_OP_NEW: {
        uint16_t call_argc = read_u16(code + ip); ip += 2;
        REQUIRE_POP((uint32_t)call_argc + 1u);
        napi_value *cargs = call_argc > 0 ? &stk[sp - call_argc] : NULL;
        napi_value ctor = stk[sp - call_argc - 1];
        napi_value res;
        napi_status st = napi_new_instance(env, ctor, call_argc, cargs, &res);
        sp -= (call_argc + 1);
        CHECK_OR_UNWIND(st == napi_ok);
        ENSURE_STK(1);
        stk[sp++] = res;
        break;
      }
      case JSC_OP_CLOSURE: {
        uint16_t cidx = read_u16(code + ip); ip += 2;
        napi_value cfn = NULL;
        CHECK_OR_UNWIND(jsc_closure_create(vm, env, cidx, frame, &cfn));
        ENSURE_STK(1);
        stk[sp++] = cfn;
        break;
      }
      case JSC_OP_FOR_IN_KEYS: {
        REQUIRE_POP(1u);
        napi_value o = stk[--sp];
        napi_value res = call_helper(vm, 7, 1, &o);
        CHECK_OR_UNWIND(res != NULL);
        stk[sp++] = res;
        break;
      }
      default: {
        napi_throw_error(env, "E0", "E0");
        ret_val = NULL;
        goto done;
      }
    }
  }

done:
  #undef REQUIRE_POP
  free(stk);
  free(try_stk);
  env_frame_release(vm, frame, !vm->tearing_down);
  return ret_val;
}
`;
}

function buildNativeCSource(vmImageBuf, opcodes, rng, options = {}) {
  const level = normalizeHardeningLevel(options.vmHardening);
  const intense = level === "intense";
  const hardened = level !== "off";
  const antiDebugPolicy = normalizeAntiDebugPolicy(options.antiDebugPolicy, Boolean(options.antiDebug));
  const antiDebug = antiDebugPolicy !== "off";
  const externalProof = options.externalProof || null;

  const activeFusedOpcodeNames = getVmFusedOpcodeNames(vmImageBuf, opcodes);
  const activeFusedNames = activeFusedOpcodeNames.map((name) => name.slice("CONST_PAIR_".length));
  const activeFusedSet = new Set(activeFusedOpcodeNames);
  const runtimeOpcodeNames = OPCODE_NAMES.filter((name) =>
    !VM_FUSED_BINARY_OPCODE_NAMES.includes(name) || activeFusedSet.has(name)
  );
  const plan = buildDispatchPlan(runtimeOpcodeNames, opcodes, rng, level, {
    cloneOpcodes: activeFusedOpcodeNames,
  });
  const dispXor = hardened ? rng.int(1, 254) : 0;

  // Mask dispMap inside the encrypted vmImage envelope when hardened
  const dispPacked = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) {
    dispPacked[i] = (plan.dispMap[i] ^ dispXor) & 0xff;
  }

  // First build a dummy sbox/h_sbox so we know invSbox/hInvSbox exact bytes for tblDigest!
  const permMain = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(permMain);
  const sboxMain = Buffer.from(permMain);
  const invMain = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) invMain[sboxMain[i]] = i;

  const permH = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(permH);
  const sboxH = Buffer.from(permH);
  const invH = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) invH[sboxH[i]] = i;

  const tblDigest = computeTableDigest(invMain, invH);
  const km = buildMasterKeyMaterial(rng, externalProof, tblDigest);

  // Encrypt h_src with hKey = SHA256("HS" || masterKey)
  const hSrcBuf = Buffer.from(H_SRC_JS, "utf8");
  const hKey = sha256Buf(Buffer.concat([Buffer.from("HS", "ascii"), km.masterKey]));
  const hMagic = (rng.nextU32() | 0x01010101) >>> 0;
  const hCrc = require("./vm_hardening").crc32Buf(hSrcBuf);
  const hSalt = rng.nextU32() >>> 0;
  const hPlain = Buffer.allocUnsafe(16 + hSrcBuf.length);
  hPlain.writeUInt32LE(hMagic, 0);
  hPlain.writeUInt32LE(hCrc, 4);
  hPlain.writeUInt32LE(hSrcBuf.length >>> 0, 8);
  hPlain.writeUInt32LE(hSalt, 12);
  hSrcBuf.copy(hPlain, 16);

  const hEnc = Buffer.allocUnsafe(hPlain.length);
  let hPrev = (hKey[0] ^ hKey[7] ^ hKey[15] ^ hKey[31]) & 0xff;
  for (let i = 0; i < hPlain.length; i++) {
    const sub = sboxH[hPlain[i]];
    const c = (sub ^ hKey[i & 31] ^ hPrev) & 0xff;
    hEnc[i] = c;
    hPrev = c;
  }

  // Encrypt vmImage + dispPacked using masterKey & sboxMain
  const mainMagic = (rng.nextU32() | 0x01010101) >>> 0;
  const mainCrc = require("./vm_hardening").crc32Buf(vmImageBuf);
  const mainSalt = rng.nextU32() >>> 0;
  const mainPlain = Buffer.allocUnsafe(16 + 256 + vmImageBuf.length);
  mainPlain.writeUInt32LE(mainMagic, 0);
  mainPlain.writeUInt32LE(mainCrc, 4);
  mainPlain.writeUInt32LE(vmImageBuf.length >>> 0, 8);
  mainPlain.writeUInt32LE(mainSalt, 12);
  dispPacked.copy(mainPlain, 16);
  vmImageBuf.copy(mainPlain, 16 + 256);

  const mainEnc = Buffer.allocUnsafe(mainPlain.length);
  let mPrev = (km.masterKey[0] ^ km.masterKey[7] ^ km.masterKey[15] ^ km.masterKey[31]) & 0xff;
  for (let i = 0; i < mainPlain.length; i++) {
    const sub = sboxMain[mainPlain[i]];
    const c = (sub ^ km.masterKey[i & 31] ^ mPrev) & 0xff;
    mainEnc[i] = c;
    mPrev = c;
  }

  const b = opcodes.nameToByte;
  const opDefs = Object.entries(b)
    .map(([name, val]) => `#define JSC_OP_${name} ${val}`)
    .join("\n");

  const adConfig = antiDebug
    ? { callStride: rng.int(3, 6), stepStride: rng.int(24, 52) }
    : null;
  const bootstrapAdCheck = antiDebug
    ? [
        "  JSCEnvObservation ad_observation = jsc_env_probe();",
        "  vm->ad_last_signals = ad_observation.signals;",
        "  vm->ad_last_unavailable = ad_observation.unavailable;",
        "  jsc_ad_diagnostic(ad_observation);",
        "  if (jsc_ad_policy_rejects(ad_observation)) {",
        "    vm->ad_poisoned = 1u;",
        "    return 0;",
        "  }",
      ].join("\n") + "\n"
    : "";
  const execImpl = hardened
    ? emitHardenedNativeHandlers(plan, rng, adConfig, activeFusedNames)
    : emitBaselineSwitchExec(adConfig, activeFusedNames);

  const preExecSupport = `
static void jsc_memzero(void *p, size_t n) {
  if (!p || n == 0u) return;
#if defined(_WIN32)
  SecureZeroMemory(p, n);
#elif defined(__STDC_LIB_EXT1__)
  memset_s(p, n, 0, n);
#elif defined(__OpenBSD__) || defined(__FreeBSD__) || (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25)))
  explicit_bzero(p, n);
#else
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0u;
  #if defined(__GNUC__) || defined(__clang__)
  __asm__ volatile("" : : "r"(p) : "memory");
  #endif
#endif
}

${emitAntiDebugC(antiDebugPolicy, false, rng)}

static int jsc_ad_tick_check(VMState *vm, napi_env env, uint32_t step_tick, uint32_t *next_check, uint32_t stride) {
  if (!vm) return 0;
  if (vm->ad_poisoned) {
    napi_throw_type_error(env, "E0", "E0");
    return 1;
  }
  if (step_tick < *next_check) return 0;

  JSCEnvObservation observation = jsc_env_probe();
  vm->ad_last_signals = observation.signals;
  vm->ad_last_unavailable = observation.unavailable;
  jsc_ad_diagnostic(observation);

  if (jsc_ad_policy_rejects(observation)) {
    vm->ad_poisoned = 1u;
    napi_throw_type_error(env, "E0", "E0");
    return 1;
  }

  *next_check = step_tick + stride + (vm->run_salt & 15u);
  return 0;
}
`;

  const initC = `
${emitCrc32C()}
${emitSha256C()}
${buildCImageValidator({ fusedOpcodeNames: activeFusedOpcodeNames })}

static int jsc_verify_global_proxy_native(napi_env env) {
  napi_value global = NULL, obj_ctor = NULL, gopd_fn = NULL, fn_ctor = NULL, fn_proto = NULL, tostr_fn = NULL;
  if (napi_get_global(env, &global) != napi_ok || !global) return 0;
  if (napi_get_named_property(env, global, "Object", &obj_ctor) != napi_ok || !obj_ctor) return 0;
  if (napi_get_named_property(env, obj_ctor, "getOwnPropertyDescriptor", &gopd_fn) != napi_ok || !gopd_fn) return 0;
  napi_value k_proxy = NULL, desc = NULL;
  napi_create_string_utf8(env, "Proxy", 5, &k_proxy);
  napi_value gargs[2] = { global, k_proxy };
  if (napi_call_function(env, obj_ctor, gopd_fn, 2u, gargs, &desc) != napi_ok || !desc) return 0;
  napi_valuetype dt = napi_undefined;
  if (napi_typeof(env, desc, &dt) != napi_ok || dt != napi_object) return 0;
  bool has_get = false, has_set = false, has_val = false;
  napi_value k_get = NULL, k_set = NULL, k_val = NULL;
  napi_create_string_utf8(env, "get", 3, &k_get);
  napi_create_string_utf8(env, "set", 3, &k_set);
  napi_create_string_utf8(env, "value", 5, &k_val);
  if (napi_has_own_property(env, desc, k_get, &has_get) != napi_ok || has_get) return 0;
  if (napi_has_own_property(env, desc, k_set, &has_set) != napi_ok || has_set) return 0;
  if (napi_has_own_property(env, desc, k_val, &has_val) != napi_ok || !has_val) return 0;
  napi_value proxy_val = NULL;
  if (napi_get_property(env, desc, k_val, &proxy_val) != napi_ok || !proxy_val) return 0;
  napi_valuetype pt = napi_undefined;
  if (napi_typeof(env, proxy_val, &pt) != napi_ok || pt != napi_function) return 0;
  if (napi_get_named_property(env, global, "Function", &fn_ctor) != napi_ok || !fn_ctor) return 0;
  if (napi_get_named_property(env, fn_ctor, "prototype", &fn_proto) != napi_ok || !fn_proto) return 0;
  if (napi_get_named_property(env, fn_proto, "toString", &tostr_fn) != napi_ok || !tostr_fn) return 0;
  napi_value pstr = NULL;
  if (napi_call_function(env, proxy_val, tostr_fn, 0u, NULL, &pstr) != napi_ok || !pstr) return 0;
  char sbuf[128];
  size_t slen = 0;
  if (napi_get_value_string_utf8(env, pstr, sbuf, sizeof(sbuf), &slen) != napi_ok) return 0;
  if (!strstr(sbuf, "[native code]")) return 0;
  return 1;
}

static int jsc_decrypt_and_verify(
  const uint8_t *enc, uint32_t enc_len, const uint8_t inv[256], const uint8_t key[32],
  uint32_t exp_magic, uint32_t exp_crc, uint32_t exp_raw_len, uint32_t payload_off,
  uint8_t **out_plain
) {
  if (enc_len < 16u + payload_off + exp_raw_len) return 0;
  uint8_t *plain = (uint8_t *)malloc(enc_len);
  if (!plain) return 0;
  uint8_t prev = (key[0] ^ key[7] ^ key[15] ^ key[31]) & 0xffu;
  for (uint32_t i = 0; i < enc_len; i++) {
    uint8_t c = enc[i];
    uint8_t sub = c ^ key[i & 31u] ^ prev;
    plain[i] = inv[sub];
    prev = c;
  }
  uint32_t magic = read_u32(plain + 0u);
  uint32_t crc = read_u32(plain + 4u);
  uint32_t rlen = read_u32(plain + 8u);
  if (magic != exp_magic || rlen != exp_raw_len || (16u + payload_off + rlen) != enc_len) {
    jsc_memzero(plain, enc_len);
    free(plain);
    return 0;
  }
  uint32_t got_crc = jsc_crc32(plain + 16u + payload_off, rlen);
  if (crc != exp_crc || got_crc != exp_crc) {
    jsc_memzero(plain, enc_len);
    free(plain);
    return 0;
  }
  *out_plain = plain;
  return 1;
}

static int vm_bootstrap(VMState *vm, const uint8_t proof[32]) {
  napi_env env = vm->env;
  volatile uint32_t _kva = (uint32_t)((uintptr_t)vm ^ (uintptr_t)proof ^ 0x517cc1b7u);
  volatile uint32_t _kvb = (uint32_t)((uintptr_t)&env ^ 0x27220a95u);
${bootstrapAdCheck}
  uint8_t kdf_in[72];
${emitShareAReconstructC(km.shareA, "_kva", "_kvb", rng, intense)}
  for (uint32_t i = 0; i < 32u; i++) {
    kdf_in[i] ^= JSC_KSB[i];
    kdf_in[32u + i] = proof[i];
  }
  uint32_t c1 = jsc_crc32(JSC_INV, 256u);
  uint32_t c2 = jsc_crc32(JSC_H_INV, 256u);
  uint32_t tdig = c1 ^ jsc_rotl32(c2, 13u);
  kdf_in[64] = (uint8_t)(tdig & 0xffu);
  kdf_in[65] = (uint8_t)((tdig >> 8) & 0xffu);
  kdf_in[66] = (uint8_t)((tdig >> 16) & 0xffu);
  kdf_in[67] = (uint8_t)((tdig >> 24) & 0xffu);
  kdf_in[68] = 0u;
  kdf_in[69] = 0u;
  kdf_in[70] = 0u;
  kdf_in[71] = 0u;

  uint8_t mkey[32];
  jsc_sha256(kdf_in, 72u, mkey);
  jsc_memzero(kdf_in, sizeof(kdf_in));

  uint8_t hk_in[34];
  hk_in[0] = 'H';
  hk_in[1] = 'S';
  memcpy(hk_in + 2, mkey, 32u);
  uint8_t hkey[32];
  jsc_sha256(hk_in, 34u, hkey);
  jsc_memzero(hk_in, sizeof(hk_in));

  uint8_t *h_plain = NULL;
  uint32_t exp_hm = ${mbaConst32Expr(hMagic, "_kva", "_kvb", rng, intense)};
  uint32_t exp_hc = ${mbaConst32Expr(hCrc, "_kva", "_kvb", rng, intense)};
  uint32_t exp_hl = ${mbaConst32Expr(hSrcBuf.length, "_kva", "_kvb", rng, intense)};
  if (!jsc_decrypt_and_verify(JSC_H_BLOB, (uint32_t)sizeof(JSC_H_BLOB), JSC_H_INV, hkey, exp_hm, exp_hc, exp_hl, 0u, &h_plain)) {
    jsc_memzero(hkey, sizeof(hkey));
    jsc_memzero(mkey, sizeof(mkey));
    return 0;
  }
  jsc_memzero(hkey, sizeof(hkey));

  if (!jsc_verify_global_proxy_native(env)) {
    jsc_memzero(h_plain, (size_t)sizeof(JSC_H_BLOB));
    free(h_plain);
    jsc_memzero(mkey, sizeof(mkey));
    return 0;
  }

  napi_value h_str, h_arr, v_sent, v_slot;
  if (napi_create_string_utf8(env, (const char *)(h_plain + 16u), exp_hl, &h_str) != napi_ok ||
      napi_run_script(env, h_str, &h_arr) != napi_ok) {
    jsc_memzero(h_plain, (size_t)sizeof(JSC_H_BLOB));
    free(h_plain);
    jsc_memzero(mkey, sizeof(mkey));
    return 0;
  }
  jsc_memzero(h_plain, (size_t)sizeof(JSC_H_BLOB));
  free(h_plain);
  napi_create_reference(env, h_arr, 1, &vm->helpers_ref);
  napi_get_element(env, h_arr, 30u, &v_sent);
  napi_create_reference(env, v_sent, 1, &vm->sentinel_ref);
  napi_get_element(env, h_arr, 31u, &v_slot);
  napi_create_reference(env, v_slot, 1, &vm->this_slot_ref);

  uint8_t *plain = NULL;
  uint32_t exp_mm = ${mbaConst32Expr(mainMagic, "_kva", "_kvb", rng, intense)};
  uint32_t exp_mc = ${mbaConst32Expr(mainCrc, "_kva", "_kvb", rng, intense)};
  uint32_t exp_ml = ${mbaConst32Expr(vmImageBuf.length, "_kva", "_kvb", rng, intense)};
  if (!jsc_decrypt_and_verify(JSC_BLOB, (uint32_t)sizeof(JSC_BLOB), JSC_INV, mkey, exp_mm, exp_mc, exp_ml, 256u, &plain)) {
    jsc_memzero(mkey, sizeof(mkey));
    return 0;
  }
  jsc_memzero(mkey, sizeof(mkey));

  uint32_t validated_nc = 0u, validated_nf = 0u;
  uint32_t validated_constants_off = 0u, validated_functions_off = 0u;
  if (!jsc_validate_vm_image(plain + 16u + 256u, exp_ml, &validated_nc, &validated_nf, &validated_constants_off, &validated_functions_off)) {
    jsc_memzero(plain, (size_t)sizeof(JSC_BLOB));
    free(plain);
    return 0;
  }

  memcpy(vm->disp_map, plain + 16u, 256u);
  vm->disp_xor = ${mbaConst32Expr(dispXor, "_kva", "_kvb", rng, intense)} & 0xffu;
  vm->run_salt = ${mbaConst32Expr(plan.runSalt, "_kva", "_kvb", rng, intense)};

  size_t off = 16u + 256u + validated_constants_off;
  uint32_t nc = validated_nc;
  napi_value consts_arr, v_undef, v_null, v_false, v_true;
  napi_get_undefined(env, &v_undef);
  napi_get_null(env, &v_null);
  napi_get_boolean(env, false, &v_false);
  napi_get_boolean(env, true, &v_true);
  napi_create_array_with_length(env, nc, &consts_arr);

  for (uint32_t i = 0; i < nc; i++) {
    uint8_t tag = plain[off++];
    napi_value cv = v_undef;
    if (tag == 0u) cv = v_undef;
    else if (tag == 1u) cv = v_null;
    else if (tag == 2u) cv = v_false;
    else if (tag == 3u) cv = v_true;
    else if (tag == 4u) {
      double d = read_f64(plain + off); off += 8u;
      napi_create_double(env, d, &cv);
    } else if (tag == 6u) {
      uint32_t slen = read_u32(plain + off); off += 4u;
      napi_value sval;
      napi_create_string_utf8(env, (const char *)(plain + off), slen, &sval);
      off += slen;
      napi_value bres = call_helper(vm, 28u, 1u, &sval);
      if (!bres) {
        bool pending = false;
        napi_is_exception_pending(env, &pending);
        if (pending) {
          napi_value ignored = NULL;
          napi_get_and_clear_last_exception(env, &ignored);
        }
        jsc_memzero(plain, (size_t)sizeof(JSC_BLOB));
        free(plain);
        return 0;
      }
      cv = bres;
    } else {
      uint32_t slen = read_u32(plain + off); off += 4u;
      napi_create_string_utf8(env, (const char *)(plain + off), slen, &cv);
      off += slen;
    }
    napi_set_element(env, consts_arr, i, cv);
  }
  napi_create_reference(env, consts_arr, 1, &vm->consts_ref);

  vm->num_funcs = validated_nf;
  off = 16u + 256u + validated_functions_off;
  vm->funcs = (VMFunc *)calloc(vm->num_funcs, sizeof(VMFunc));
  if (vm->num_funcs > 0u && !vm->funcs) {
    jsc_memzero(plain, (size_t)sizeof(JSC_BLOB));
    free(plain);
    return 0;
  }
  for (uint32_t i = 0; i < vm->num_funcs; i++) {
    vm->funcs[i].num_params = read_u16(plain + off); off += 2u;
    vm->funcs[i].num_locals = read_u16(plain + off); off += 2u;
    uint32_t clen = read_u32(plain + off); off += 4u;
    vm->funcs[i].code_len = clen;
    vm->funcs[i].code = (uint8_t *)malloc(clen ? clen : 1u);
    if (!vm->funcs[i].code) {
      jsc_memzero(plain, (size_t)sizeof(JSC_BLOB));
      free(plain);
      return 0;
    }
    if (clen) memcpy(vm->funcs[i].code, plain + off, clen);
    off += clen;
  }
  jsc_memzero(plain, (size_t)sizeof(JSC_BLOB));
  free(plain);
  return 1;
}
`;

  return `
#define NAPI_VERSION 8
#include <node_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#if defined(_WIN32)
#include <windows.h>
#endif
${antiDebug ? "#include <stdio.h>" : ""}

${opDefs}

static const uint8_t JSC_KSB[32] = {
${formatCBytes(km.shareB)}
};

static const uint8_t JSC_INV[256] = {
${formatCBytes(invMain)}
};

static const uint8_t JSC_BLOB[${mainEnc.length}] = {
${formatCBytes(mainEnc)}
};

static const uint8_t JSC_H_INV[256] = {
${formatCBytes(invH)}
};

static const uint8_t JSC_H_BLOB[${hEnc.length}] = {
${formatCBytes(hEnc)}
};

enum {
  JSC_INIT_UNINIT = 0,
  JSC_INIT_IN_PROGRESS = 1,
  JSC_INIT_READY = 2,
  JSC_INIT_FAILED = 3
};

#define JSC_MAX_VM_EXEC_DEPTH 256u

typedef struct EnvFrame {
  napi_ref slots_ref;
  struct EnvFrame *parent;
  uint32_t refs;
  uint32_t generation;
  uint8_t disposed;
  uint8_t tracked;
  struct EnvFrame *prev_alloc;
  struct EnvFrame *next_alloc;
} EnvFrame;

typedef struct {
  uint16_t num_params;
  uint16_t num_locals;
  uint32_t code_len;
  uint8_t *code;
} VMFunc;

typedef struct {
  napi_env env;
  napi_ref consts_ref;
  napi_ref host_globals_ref;
  napi_ref helpers_ref;
  napi_ref sentinel_ref;
  napi_ref this_slot_ref;
  napi_ref entry_fn_ref;
  uint32_t num_funcs;
  VMFunc *funcs;
  uint8_t disp_map[256];
  uint32_t disp_xor;
  uint32_t run_salt;
  uint8_t init_state;
  uint8_t tearing_down;
  uint8_t ad_poisoned;
  uint32_t ad_call_seq;
  uint32_t ad_last_signals;
  uint32_t ad_last_unavailable;
  uint32_t state_refs;
  uint32_t exec_depth;
  uint32_t next_gen;
  uint8_t proof_hash[32];
  EnvFrame *alloc_head;
  struct ClosureCtx *closure_head;
} VMState;

typedef struct ClosureCtx {
  VMState *vm;
  uint32_t fn_idx;
  EnvFrame *parent_env;
  napi_ref self_ref;
  uint32_t generation;
  uint8_t disposed;
  uint8_t has_finalizer;
  struct ClosureCtx *prev;
  struct ClosureCtx *next;
} ClosureCtx;

typedef struct {
  uint32_t catch_ip;
  uint32_t saved_sp;
} TryEntry;

typedef struct {
  VMState *vm;
  napi_env env;
  const VMFunc *fn;
  EnvFrame *frame;
  napi_value slots_arr;
  napi_value consts_arr;
  napi_value v_undef;
  napi_value v_null;
  napi_value v_true;
  napi_value v_false;
  napi_value this_val;
  napi_value self_fn;
  napi_value ctx_val;
  size_t argc;
  const napi_value *argv;
  napi_value args_cache;
  napi_value *stk;
  uint32_t sp;
  uint32_t stk_cap;
  TryEntry *try_stk;
  uint32_t try_sp;
  uint32_t try_cap;
  uint32_t ip;
  const uint8_t *code;
  uint32_t code_len;
  napi_value ret_val;
  uint8_t cur_op;
  uint32_t run_salt;
} VMExecCtx;

static uint16_t read_u16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int32_t read_i32(const uint8_t *p) {
  return (int32_t)read_u32(p);
}

static double read_f64(const uint8_t *p) {
  double d;
  memcpy(&d, p, 8);
  return d;
}

static int32_t js_to_i32(double d) {
  if (!isfinite(d) || d == 0.0) return 0;
  double i = trunc(d);
  double r = fmod(i, 4294967296.0);
  if (r < 0) r += 4294967296.0;
  uint32_t u = (uint32_t)r;
  return (int32_t)u;
}

static uint32_t js_to_u32(double d) {
  return (uint32_t)js_to_i32(d);
}

static double js_pow(double b, double e) {
  if (isnan(e)) return NAN;
  if (e == 0.0) return 1.0;
  if (isnan(b)) return NAN;
  if (fabs(b) == 1.0 && isinf(e)) return NAN;
  return pow(b, e);
}

static napi_value call_helper(VMState *vm, uint32_t idx, size_t argc, const napi_value *argv) {
  napi_env env = vm->env;
  napi_value helpers, fn, undef, res = NULL;
  if (napi_get_reference_value(env, vm->helpers_ref, &helpers) != napi_ok) return NULL;
  if (napi_get_element(env, helpers, idx, &fn) != napi_ok) return NULL;
  if (napi_get_undefined(env, &undef) != napi_ok) return NULL;
  if (napi_call_function(env, undef, fn, argc, argv, &res) != napi_ok) return NULL;
  return res;
}

static int jsc_next_capacity(uint32_t current, uint32_t used, uint32_t need,
                             size_t element_size, uint32_t *next) {
  if (!next || need > UINT32_MAX - used || element_size == 0u) return -1;
  uint32_t required = used + need;
  if (required <= current) { *next = current; return 0; }
  uint32_t capacity = current ? current : 16u;
  while (capacity < required) {
    if (capacity > UINT32_MAX / 2u) { capacity = required; break; }
    capacity *= 2u;
  }
  if ((size_t)capacity > SIZE_MAX / element_size) return -1;
  *next = capacity;
  return 0;
}

static int jsc_reserve_napi_stack(napi_value **stack, uint32_t *capacity,
                                  uint32_t used, uint32_t need) {
  uint32_t next = 0u;
  if (!stack || !capacity || jsc_next_capacity(*capacity, used, need,
      sizeof(napi_value), &next) != 0) return -1;
  if (next == *capacity) return 0;
  napi_value *replacement = (napi_value *)realloc(*stack, (size_t)next * sizeof(napi_value));
  if (!replacement) return -1;
  *stack = replacement;
  *capacity = next;
  return 0;
}

static int jsc_reserve_try_stack(TryEntry **stack, uint32_t *capacity,
                                 uint32_t used, uint32_t need) {
  uint32_t next = 0u;
  if (!stack || !capacity || jsc_next_capacity(*capacity, used, need,
      sizeof(TryEntry), &next) != 0) return -1;
  if (next == *capacity) return 0;
  TryEntry *replacement = (TryEntry *)realloc(*stack, (size_t)next * sizeof(TryEntry));
  if (!replacement) return -1;
  *stack = replacement;
  *capacity = next;
  return 0;
}

static int jsc_ensure_stk(VMExecCtx *ctx, uint32_t need) {
  if (!ctx) return -1;
  return jsc_reserve_napi_stack(&ctx->stk, &ctx->stk_cap, ctx->sp, need);
}

static int jsc_handle_fail(VMExecCtx *ctx) {
  napi_env env = ctx->env;
  bool _pend = false;
  napi_is_exception_pending(env, &_pend);
  napi_value _ex = NULL;
  if (_pend) {
    napi_get_and_clear_last_exception(env, &_ex);
  } else {
    napi_value _msg = NULL;
    napi_create_string_utf8(env, "E0", 2, &_msg);
    napi_create_type_error(env, _msg, _msg, &_ex);
  }
  if (_ex != NULL) {
    if (ctx->try_sp > 0u) {
      ctx->try_sp--;
      ctx->sp = ctx->try_stk[ctx->try_sp].saved_sp;
      if (jsc_ensure_stk(ctx, 1u) != 0) {
        napi_throw(env, _ex);
        ctx->ret_val = NULL;
        return 2;
      }
      ctx->stk[ctx->sp++] = _ex;
      ctx->ip = ctx->try_stk[ctx->try_sp].catch_ip;
      return 0;
    }
    napi_throw(env, _ex);
  } else {
    napi_throw_error(env, NULL, "E0");
  }
  ctx->ret_val = NULL;
  return 2;
}

static napi_value vm_closure_cb(napi_env env, napi_callback_info info);

static void vm_state_release(VMState *vm) {
  if (!vm || vm->state_refs == 0u) return;
  vm->state_refs--;
  if (vm->state_refs == 0u) {
    free(vm);
  }
}

static EnvFrame *env_frame_create(VMState *vm, napi_env env, napi_value slots_arr, EnvFrame *parent_env) {
  EnvFrame *f = (EnvFrame *)calloc(1, sizeof(EnvFrame));
  if (!f) return NULL;
  if (napi_create_reference(env, slots_arr, 1, &f->slots_ref) != napi_ok) {
    free(f);
    return NULL;
  }
  if (parent_env && !parent_env->disposed) {
    f->parent = parent_env;
    parent_env->refs++;
  }
  f->refs = 1u;
  f->disposed = 0u;
  f->generation = vm->next_gen++;
  if (f->generation == 0u) f->generation = 1u;
  f->tracked = 1u;
  f->prev_alloc = NULL;
  f->next_alloc = vm->alloc_head;
  if (vm->alloc_head) vm->alloc_head->prev_alloc = f;
  vm->alloc_head = f;
  return f;
}

static void env_frame_release(VMState *vm, EnvFrame *f, int can_touch_js) {
  while (f) {
    if (f->disposed || f->refs == 0u) return;
    f->refs--;
    if (f->refs > 0u) return;
    f->disposed = 1u;
    EnvFrame *parent = f->parent;
    f->parent = NULL;
    if (f->tracked) {
      if (f->prev_alloc) f->prev_alloc->next_alloc = f->next_alloc;
      else if (vm->alloc_head == f) vm->alloc_head = f->next_alloc;
      if (f->next_alloc) f->next_alloc->prev_alloc = f->prev_alloc;
      f->prev_alloc = NULL;
      f->next_alloc = NULL;
      f->tracked = 0u;
    }
    if (can_touch_js && !vm->tearing_down && f->slots_ref) {
      napi_delete_reference(vm->env, f->slots_ref);
    }
    f->slots_ref = NULL;
    free(f);
    f = parent;
  }
}

static void closure_unlink(VMState *vm, ClosureCtx *c) {
  if (!vm || !c) return;
  if (c->prev) c->prev->next = c->next;
  else if (vm->closure_head == c) vm->closure_head = c->next;
  if (c->next) c->next->prev = c->prev;
  c->prev = NULL;
  c->next = NULL;
}

static void vm_closure_finalize(napi_env env, void *data, void *hint) {
  (void)hint;
  ClosureCtx *cctx = (ClosureCtx *)data;
  if (!cctx || cctx->disposed) return;
  cctx->disposed = 1u;
  VMState *vm = cctx->vm;
  cctx->vm = NULL;
  if (vm) {
    closure_unlink(vm, cctx);
    if (!vm->tearing_down && cctx->self_ref) {
      napi_delete_reference(env, cctx->self_ref);
    }
    cctx->self_ref = NULL;
    EnvFrame *pe = cctx->parent_env;
    cctx->parent_env = NULL;
    env_frame_release(vm, pe, !vm->tearing_down);
    free(cctx);
    vm_state_release(vm);
    return;
  }
  free(cctx);
}

static int jsc_closure_create(VMState *vm, napi_env env, uint32_t cidx, EnvFrame *frame, napi_value *out_cfn) {
  ClosureCtx *cctx = (ClosureCtx *)calloc(1, sizeof(ClosureCtx));
  if (!cctx) return 0;
  cctx->vm = vm;
  cctx->fn_idx = cidx;
  cctx->parent_env = frame;
  frame->refs++;
  cctx->generation = vm->next_gen++;
  if (cctx->generation == 0u) cctx->generation = 1u;
  cctx->prev = NULL;
  cctx->next = vm->closure_head;
  if (vm->closure_head) vm->closure_head->prev = cctx;
  vm->closure_head = cctx;

  napi_value raw_cb = NULL, cfn = NULL;
  if (napi_create_function(env, NULL, 0, vm_closure_cb, cctx, &raw_cb) != napi_ok) {
    closure_unlink(vm, cctx);
    cctx->parent_env = NULL;
    env_frame_release(vm, frame, !vm->tearing_down);
    free(cctx);
    return 0;
  }
  if (napi_add_finalizer(env, raw_cb, cctx, vm_closure_finalize, NULL, NULL) == napi_ok) {
    cctx->has_finalizer = 1u;
    vm->state_refs++;
  }
  cfn = call_helper(vm, 29u, 1u, &raw_cb);
  if (!cfn) {
    if (!cctx->has_finalizer) {
      closure_unlink(vm, cctx);
      cctx->parent_env = NULL;
      env_frame_release(vm, frame, !vm->tearing_down);
      free(cctx);
    }
    return 0;
  }
  napi_create_reference(env, cfn, 0u, &cctx->self_ref);
  *out_cfn = cfn;
  return 1;
}

${preExecSupport}

${execImpl}

static napi_value vm_exec_guarded(
  VMState *vm,
  uint32_t fn_idx,
  napi_value this_val,
  size_t argc,
  const napi_value *argv,
  EnvFrame *parent_env,
  napi_value self_fn,
  napi_value ctx_val
) {
  if (!vm) return NULL;
  if (vm->exec_depth >= JSC_MAX_VM_EXEC_DEPTH) {
    napi_throw_range_error(vm->env, NULL, "Maximum call stack size exceeded");
    return NULL;
  }
  vm->exec_depth++;
  napi_value result = vm_exec(vm, fn_idx, this_val, argc, argv, parent_env, self_fn, ctx_val);
  vm->exec_depth--;
  return result;
}

static napi_value vm_closure_cb(napi_env env, napi_callback_info info) {
  size_t argc = 0;
  if (napi_get_cb_info(env, info, &argc, NULL, NULL, NULL) != napi_ok) return NULL;
  if (argc > 65536u || argc > SIZE_MAX / sizeof(napi_value)) {
    napi_throw_range_error(env, NULL, "Too many VM closure arguments");
    return NULL;
  }
  napi_value *argv = argc > 0u ? (napi_value *)malloc(argc * sizeof(napi_value)) : NULL;
  if (argc > 0u && !argv) {
    napi_throw_error(env, NULL, "E0");
    return NULL;
  }
  napi_value this_arg, new_target;
  void *data = NULL;
  if (napi_get_cb_info(env, info, &argc, argv, &this_arg, &data) != napi_ok) {
    free(argv);
    return NULL;
  }
  if (napi_get_new_target(env, info, &new_target) != napi_ok) {
    free(argv);
    return NULL;
  }

  ClosureCtx *cctx = (ClosureCtx *)data;
  if (!cctx || cctx->disposed || !cctx->vm || cctx->vm->tearing_down) {
    free(argv);
    return NULL;
  }
  VMState *vm = cctx->vm;
  napi_value sentinel = NULL, this_slot = NULL;
  bool is_sent = false;
  if (vm->sentinel_ref && napi_get_reference_value(env, vm->sentinel_ref, &sentinel) == napi_ok) {
    napi_strict_equals(env, this_arg, sentinel, &is_sent);
  }
  if (is_sent && vm->this_slot_ref && napi_get_reference_value(env, vm->this_slot_ref, &this_slot) == napi_ok) {
    napi_value real_this = NULL, v_undef = NULL;
    napi_get_undefined(env, &v_undef);
    if (napi_get_element(env, this_slot, 0, &real_this) == napi_ok) {
      this_arg = real_this;
    } else {
      this_arg = v_undef;
    }
    napi_set_element(env, this_slot, 0, v_undef);
  }
  napi_value self_fn = NULL;
  if (cctx->self_ref) napi_get_reference_value(env, cctx->self_ref, &self_fn);
  napi_value res = vm_exec_guarded(vm, cctx->fn_idx, this_arg, argc, argv, cctx->parent_env, self_fn, NULL);
  free(argv);
  if (!res) return NULL;

  if (new_target) {
    napi_valuetype rt = napi_undefined;
    napi_typeof(env, res, &rt);
    if (rt != napi_object && rt != napi_function) {
      return this_arg;
    }
  }
  return res;
}

static napi_value vm_entry_call(napi_env env, napi_callback_info info) {
  size_t argc = 4;
  napi_value args[4];
  void *data = NULL;
  napi_get_cb_info(env, info, &argc, args, NULL, &data);
  VMState *vm = (VMState *)data;
  if (argc < 1) {
    napi_throw_type_error(env, "E0", "E0");
    return NULL;
  }
  uint32_t fn_idx = 0;
  napi_get_value_uint32(env, args[0], &fn_idx);
  napi_value this_val = argc >= 2 ? args[1] : NULL;
  napi_value ctx_val = argc >= 4 ? args[3] : NULL;

  size_t call_argc = 0u;
  napi_value *call_argv = NULL;
  if (argc >= 3) {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, args[2], &t) != napi_ok) return NULL;
    if (t == napi_object) {
      napi_value len_val;
      if (napi_get_named_property(env, args[2], "length", &len_val) != napi_ok) return NULL;
      double length_number = 0.0;
      if (napi_get_value_double(env, len_val, &length_number) != napi_ok ||
          !(length_number >= 0.0 && length_number <= 65536.0) ||
          length_number != (double)(uint32_t)length_number) {
        napi_throw_range_error(env, NULL, "VM entry argument length is outside policy");
        return NULL;
      }
      uint32_t len = (uint32_t)length_number;
      call_argc = (size_t)len;
      if (len > 0u) {
        if ((size_t)len > SIZE_MAX / sizeof(napi_value)) {
          napi_throw_range_error(env, NULL, "VM entry argument allocation overflow");
          return NULL;
        }
        call_argv = (napi_value *)malloc((size_t)len * sizeof(napi_value));
        if (!call_argv) {
          napi_throw_error(env, NULL, "E0");
          return NULL;
        }
        for (uint32_t i = 0u; i < len; i++) {
          if (napi_get_element(env, args[2], i, &call_argv[i]) != napi_ok) {
            free(call_argv);
            return NULL;
          }
        }
      }
    }
  }

  napi_value res = vm_exec_guarded(vm, fn_idx, this_val, call_argc, call_argv, NULL, NULL, ctx_val);
  free(call_argv);
  return res;
}

static void jsc_destroy_vm_resources(VMState *vm) {
  if (!vm) return;
  if (vm->consts_ref) { napi_delete_reference(vm->env, vm->consts_ref); vm->consts_ref = NULL; }
  if (vm->host_globals_ref) { napi_delete_reference(vm->env, vm->host_globals_ref); vm->host_globals_ref = NULL; }
  if (vm->helpers_ref) { napi_delete_reference(vm->env, vm->helpers_ref); vm->helpers_ref = NULL; }
  if (vm->sentinel_ref) { napi_delete_reference(vm->env, vm->sentinel_ref); vm->sentinel_ref = NULL; }
  if (vm->this_slot_ref) { napi_delete_reference(vm->env, vm->this_slot_ref); vm->this_slot_ref = NULL; }
  if (vm->entry_fn_ref) { napi_delete_reference(vm->env, vm->entry_fn_ref); vm->entry_fn_ref = NULL; }
  if (vm->funcs) {
    for (uint32_t i = 0; i < vm->num_funcs; i++) free(vm->funcs[i].code);
    free(vm->funcs);
    vm->funcs = NULL;
    vm->num_funcs = 0u;
  }
}

static void vm_cleanup(void *arg) {
  VMState *vm = (VMState *)arg;
  if (!vm || vm->tearing_down) return;
  vm->tearing_down = 1u;
  jsc_destroy_vm_resources(vm);
  EnvFrame *f = vm->alloc_head;
  while (f) {
    EnvFrame *nx = f->next_alloc;
    if (f->slots_ref) {
      napi_delete_reference(vm->env, f->slots_ref);
      f->slots_ref = NULL;
    }
    f = nx;
  }
  ClosureCtx *c = vm->closure_head;
  while (c) {
    ClosureCtx *nx = c->next;
    if (c->self_ref) {
      napi_delete_reference(vm->env, c->self_ref);
      c->self_ref = NULL;
    }
    if (!c->has_finalizer) {
      closure_unlink(vm, c);
      c->disposed = 1u;
      EnvFrame *pe = c->parent_env;
      c->parent_env = NULL;
      env_frame_release(vm, pe, 0);
      free(c);
    }
    c = nx;
  }
  jsc_memzero(vm->proof_hash, sizeof(vm->proof_hash));
  vm_state_release(vm);
}

${initC}

static void jsc_extract_proof(napi_env env, size_t argc, napi_value *args, uint8_t proof[32]) {
  memset(proof, 0, 32u);
  if (argc >= 2u) {
    bool is_buf = false;
    void *pdata = NULL;
    size_t plen = 0;
    if (napi_is_buffer(env, args[1], &is_buf) == napi_ok && is_buf) {
      if (napi_get_buffer_info(env, args[1], &pdata, &plen) == napi_ok && pdata && plen >= 32u) {
        memcpy(proof, pdata, 32u);
      }
    } else {
      bool is_ta = false;
      if (napi_is_typedarray(env, args[1], &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type tat;
        napi_value ab;
        size_t boff = 0;
        if (napi_get_typedarray_info(env, args[1], &tat, &plen, &pdata, &ab, &boff) == napi_ok && pdata && plen >= 32u) {
          memcpy(proof, pdata, 32u);
        }
      }
    }
  }
}

static napi_value vm_init_call(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value args[2];
  void *data = NULL;
  napi_get_cb_info(env, info, &argc, args, NULL, &data);
  VMState *vm = (VMState *)data;
  uint8_t proof[32];
  uint8_t hash_tmp[32];
  memset(proof, 0, sizeof(proof));
  memset(hash_tmp, 0, sizeof(hash_tmp));

  #define JSC_INIT_RET(rv) do { \
    jsc_memzero(proof, sizeof(proof)); \
    jsc_memzero(hash_tmp, sizeof(hash_tmp)); \
    return (rv); \
  } while (0)

  if (!vm || vm->tearing_down) {
    napi_throw_type_error(env, "E0", "E0");
    JSC_INIT_RET(NULL);
  }
  if (vm->init_state == JSC_INIT_IN_PROGRESS) {
    napi_throw_type_error(env, "E0", "E0");
    JSC_INIT_RET(NULL);
  }
  if (vm->init_state == JSC_INIT_FAILED) {
    napi_throw_type_error(env, "E0", "E0");
    JSC_INIT_RET(NULL);
  }
  if (vm->init_state == JSC_INIT_READY) {
    jsc_extract_proof(env, argc, args, proof);
    jsc_sha256(proof, 32u, hash_tmp);
    uint8_t diff = 0u;
    for (uint32_t i = 0u; i < 32u; i++) diff |= (uint8_t)(hash_tmp[i] ^ vm->proof_hash[i]);
    if (diff != 0u) {
      napi_throw_type_error(env, "E0", "E0");
      JSC_INIT_RET(NULL);
    }
    napi_value cached_fn = NULL;
    if (vm->entry_fn_ref && napi_get_reference_value(env, vm->entry_fn_ref, &cached_fn) == napi_ok && cached_fn) {
      JSC_INIT_RET(cached_fn);
    }
    napi_value run_fn = NULL;
    napi_create_function(env, NULL, 0, vm_entry_call, vm, &run_fn);
    JSC_INIT_RET(run_fn);
  }

  vm->init_state = JSC_INIT_IN_PROGRESS;
  if (argc >= 1 && !vm->host_globals_ref) {
    if (napi_create_reference(env, args[0], 1, &vm->host_globals_ref) != napi_ok) {
      vm->init_state = JSC_INIT_FAILED;
      jsc_destroy_vm_resources(vm);
      napi_throw_type_error(env, "E0", "E0");
      JSC_INIT_RET(NULL);
    }
  } else if (!vm->host_globals_ref) {
    napi_value empty; napi_create_object(env, &empty);
    napi_create_reference(env, empty, 1, &vm->host_globals_ref);
  }
  jsc_extract_proof(env, argc, args, proof);
  jsc_sha256(proof, 32u, hash_tmp);
  int ok = vm_bootstrap(vm, proof);
  if (!ok) {
    vm->init_state = JSC_INIT_FAILED;
    jsc_destroy_vm_resources(vm);
    napi_throw_type_error(env, "E0", "E0");
    JSC_INIT_RET(NULL);
  }
  memcpy(vm->proof_hash, hash_tmp, 32u);
  vm->init_state = JSC_INIT_READY;
  napi_value run_fn = NULL;
  napi_create_function(env, NULL, 0, vm_entry_call, vm, &run_fn);
  napi_create_reference(env, run_fn, 1, &vm->entry_fn_ref);
  JSC_INIT_RET(run_fn);
  #undef JSC_INIT_RET
}

NAPI_MODULE_INIT() {
  VMState *vm = (VMState *)calloc(1, sizeof(VMState));
  if (!vm) {
    napi_throw_error(env, NULL, "E0");
    return NULL;
  }
  vm->env = env;
  vm->state_refs = 1u;
  vm->next_gen = 1u;
  vm->init_state = JSC_INIT_UNINIT;
  napi_value init_fn = NULL;
  if (napi_create_function(env, NULL, 0, vm_init_call, vm, &init_fn) != napi_ok) {
    free(vm);
    return NULL;
  }
  if (napi_add_env_cleanup_hook(env, vm_cleanup, vm) != napi_ok) {
    free(vm);
    napi_throw_error(env, NULL, "E0");
    return NULL;
  }
  return init_fn;
}
`;
}

module.exports = { buildNativeCSource, H_SRC_JS };
