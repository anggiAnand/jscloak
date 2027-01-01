"use strict";

const { OPCODE_NAMES, FUSED_BINARY_OPS } = require("../vm_compiler");
const { VM_FUSED_BINARY_OPCODE_NAMES } = require("../vm_image");
const { buildCImageValidator, getVmFusedOpcodeNames } = require("../vm_image");
const {
  normalizeHardeningLevel,
  crc32Buf,
  computeTableDigest,
  formatCBytes,
  emitCrc32C,
  emitSha256C,
  mbaZeroExpr,
  mbaConst32Expr,
  emitOpaquePred,
  buildMasterKeyMaterial,
  emitShareAReconstructC,
  createWasmImportMap,
  buildDispatchPlan,
} = require("./vm_hardening");

function emitHardenedWasmHandlers(plan, rng, activeFusedNames = FUSED_BINARY_OPS) {
  const va = "_wva";
  const vb = "_wvb";
  const intense = plan.intense;

  const trapFns = [];
  for (let t = 0; t < plan.trapCount; t++) {
    const junk = (rng.nextU32() | 1) >>> 0;
    const opPred = emitOpaquePred(va, vb, true, rng);
    trapFns.push(`
static int32_t wtrap_${t}(WExecCtx *ctx) {
  volatile uint32_t _wva = ctx->run_salt ^ ${junk}u;
  volatile uint32_t _wvb = ctx->ip + ${(t + 5) * 19}u;
  if (${opPred}) {
    ctx->ret_h = -1;
    return 2;
  }
  return 2;
}`);
  }

  const coreHandlers = `
static int ensure_stk(uint32_t need);
static int ensure_trys(void);
#define W_REQUIRE_STK(need) do { if (ensure_stk((need)) != 0) { ctx->ret_h = -1; return 2; } } while (0)
#define W_REQUIRE_POP(need) do { if (g_sp < ctx->sp_base || g_sp - ctx->sp_base < (uint32_t)(need)) { ctx->ret_h = -1; return 2; } } while (0)
#define W_REQUIRE_TRYS() do { if (ensure_trys() != 0) { ctx->ret_h = -1; return 2; } } while (0)
static int32_t w_check_err(WExecCtx *ctx) {
  int32_t _eh = h_err_take();
  if (_eh < 0) return 0;
  if (g_try_sp > ctx->try_base) {
    g_try_sp--;
    g_sp = g_trys[g_try_sp].saved_sp;
    W_REQUIRE_STK(1u);
    g_stk[g_sp++] = _eh;
    ctx->ip = g_trys[g_try_sp].catch_ip;
    return 1;
  }
  h_err_set(_eh);
  ctx->ret_h = -1;
  return 2;
}

#define W_TRY_END_PUSH(val_expr) do { \\
  int32_t _r = (val_expr); \\
  int32_t _ew = w_check_err(ctx); \\
  if (_ew != 0) return (_ew == 1) ? 0 : 2; \\
  W_REQUIRE_STK(1u); \\
  g_stk[g_sp++] = _r; \\
  return 0; \\
} while (0)

static int32_t wh_CONST(WExecCtx *ctx) {
  uint16_t idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_STK(1u);
  g_stk[g_sp++] = h_const(idx);
  return 0;
}
static int32_t wh_GET_LOC(WExecCtx *ctx) {
  uint16_t s = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_STK(1u);
  g_stk[g_sp++] = h_get_slot(ctx->env_h, 0u, s);
  return 0;
}
static int32_t wh_SET_LOC(WExecCtx *ctx) {
  uint16_t s = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP(1u);
  h_set_slot(ctx->env_h, 0u, s, g_stk[g_sp - 1u]);
  return 0;
}
static int32_t wh_GET_UP(WExecCtx *ctx) {
  uint16_t d = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t s = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_TRY_END_PUSH(h_get_slot(ctx->env_h, d, s));
}
static int32_t wh_SET_UP(WExecCtx *ctx) {
  uint16_t d = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t s = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP(1u);
  h_set_slot(ctx->env_h, d, s, g_stk[g_sp - 1u]);
  int32_t ew = w_check_err(ctx);
  return (ew == 2) ? 2 : 0;
}
static int32_t wh_GET_GLOBAL(WExecCtx *ctx) {
  uint16_t idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_TRY_END_PUSH(h_global(0u, idx, 0));
}
static int32_t wh_SET_GLOBAL(WExecCtx *ctx) {
  uint16_t idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint8_t is_strict = ctx->code[ctx->ip++];
  W_REQUIRE_POP(1u);
  h_global(is_strict ? 3u : 1u, idx, g_stk[g_sp - 1u]);
  int32_t ew = w_check_err(ctx);
  return (ew == 2) ? 2 : 0;
}
static int32_t wh_TYPEOF_GLOBAL(WExecCtx *ctx) {
  uint16_t idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_STK(1u);
  g_stk[g_sp++] = h_global(2u, idx, 0);
  return 0;
}
static int32_t wh_GET_THIS(WExecCtx *ctx) { W_REQUIRE_STK(1u); g_stk[g_sp++] = ctx->this_h; return 0; }
static int32_t wh_GET_CTX(WExecCtx *ctx) { W_REQUIRE_STK(1u); g_stk[g_sp++] = ctx->ctx_h; return 0; }
static int32_t wh_GET_ARGS(WExecCtx *ctx) { W_REQUIRE_STK(1u); g_stk[g_sp++] = ctx->args_h; return 0; }
static int32_t wh_GET_SELF(WExecCtx *ctx) { W_REQUIRE_STK(1u); g_stk[g_sp++] = ctx->self_h; return 0; }
static int32_t wh_POP(WExecCtx *ctx) { W_REQUIRE_POP(1u); g_sp--; return 0; }
static int32_t wh_DUP(WExecCtx *ctx) { W_REQUIRE_POP(1u); W_REQUIRE_STK(1u); g_stk[g_sp] = g_stk[g_sp - 1u]; g_sp++; return 0; }
static int32_t wh_DUP2(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  W_REQUIRE_STK(2u);
  g_stk[g_sp] = g_stk[g_sp - 2u];
  g_stk[g_sp + 1u] = g_stk[g_sp - 1u];
  g_sp += 2u;
  return 0;
}
static int32_t wh_SWAP(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  int32_t t = g_stk[g_sp - 1u];
  g_stk[g_sp - 1u] = g_stk[g_sp - 2u];
  g_stk[g_sp - 2u] = t;
  return 0;
}
static int32_t wh_NEW_OBJ(WExecCtx *ctx) { (void)ctx; W_REQUIRE_STK(1u); g_stk[g_sp++] = h_obj(); return 0; }
static int32_t wh_NEW_ARR(WExecCtx *ctx) {
  uint16_t cnt = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP(cnt);
  int32_t ah = h_arr((uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
  g_sp -= cnt;
  W_REQUIRE_STK(1u);
  g_stk[g_sp++] = ah;
  return 0;
}
static int32_t wh_GET_PROP(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  int32_t k = g_stk[--g_sp], o = g_stk[--g_sp];
  W_TRY_END_PUSH(h_prop(0u, o, k, 0));
}
static int32_t wh_SET_PROP(WExecCtx *ctx) {
  W_REQUIRE_POP(3u);
  int32_t v = g_stk[--g_sp], k = g_stk[--g_sp], o = g_stk[--g_sp];
  W_TRY_END_PUSH(h_prop(1u, o, k, v));
}
static int32_t wh_DEL_PROP(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  int32_t k = g_stk[--g_sp], o = g_stk[--g_sp];
  W_TRY_END_PUSH(h_prop(2u, o, k, 0));
}
static int32_t wh_NEW_REGEX(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  int32_t f = g_stk[--g_sp], p = g_stk[--g_sp];
  W_TRY_END_PUSH(h_regex(p, f));
}
static int32_t wh_UNARY(WExecCtx *ctx) {
  W_REQUIRE_POP(1u);
  uint8_t op = ctx->cur_op;
  uint32_t ucode = (op == JSC_OP_NEG) ? 0u : (op == JSC_OP_POS) ? 1u : (op == JSC_OP_NOT) ? 2u :
                   (op == JSC_OP_BIT_NOT) ? 3u : (op == JSC_OP_TYPEOF) ? 4u : 5u;
  int32_t a = g_stk[--g_sp];
  W_TRY_END_PUSH(h_un(ucode, a));
}
static int32_t wh_BINARY(WExecCtx *ctx) {
  W_REQUIRE_POP(2u);
  uint8_t op = ctx->cur_op;
  uint32_t bcode =
    (op == JSC_OP_ADD) ? 0u : (op == JSC_OP_SUB) ? 1u : (op == JSC_OP_MUL) ? 2u : (op == JSC_OP_DIV) ? 3u :
    (op == JSC_OP_MOD) ? 4u : (op == JSC_OP_POW) ? 5u : (op == JSC_OP_BIT_AND) ? 6u : (op == JSC_OP_BIT_OR) ? 7u :
    (op == JSC_OP_BIT_XOR) ? 8u : (op == JSC_OP_SHL) ? 9u : (op == JSC_OP_SHR) ? 10u : (op == JSC_OP_USHR) ? 11u :
    (op == JSC_OP_EQ) ? 12u : (op == JSC_OP_NEQ) ? 13u : (op == JSC_OP_SEQ) ? 14u : (op == JSC_OP_SNEQ) ? 15u :
    (op == JSC_OP_LT) ? 16u : (op == JSC_OP_LTE) ? 17u : (op == JSC_OP_GT) ? 18u : (op == JSC_OP_GTE) ? 19u :
    (op == JSC_OP_IN) ? 20u : 21u;
  int32_t r = g_stk[--g_sp], l = g_stk[--g_sp];
  W_TRY_END_PUSH(h_bin(bcode, l, r));
}
static int32_t wh_JMP(WExecCtx *ctx) {
  int32_t rel = ri32(ctx->code + ctx->ip); ctx->ip += 4 + rel;
  return 0;
}
static int32_t wh_JMP_COND(WExecCtx *ctx) {
  W_REQUIRE_POP(1u);
  int32_t rel = ri32(ctx->code + ctx->ip); ctx->ip += 4;
  int32_t b = h_truthy(g_stk[--g_sp]);
  if ((ctx->cur_op == JSC_OP_JMP_FALSE && !b) || (ctx->cur_op == JSC_OP_JMP_TRUE && b)) {
    ctx->ip += rel;
  }
  return 0;
}
static int32_t wh_PUSH_TRY(WExecCtx *ctx) {
  int32_t rel = ri32(ctx->code + ctx->ip); ctx->ip += 4;
  W_REQUIRE_TRYS();
  g_trys[g_try_sp].catch_ip = (uint32_t)((int32_t)ctx->ip + rel);
  g_trys[g_try_sp].saved_sp = g_sp;
  g_try_sp++;
  return 0;
}
static int32_t wh_POP_TRY(WExecCtx *ctx) {
  if (g_try_sp > ctx->try_base) g_try_sp--;
  return 0;
}
static int32_t wh_THROW(WExecCtx *ctx) {
  W_REQUIRE_POP(1u);
  int32_t ex = g_stk[--g_sp];
  if (g_try_sp > ctx->try_base) {
    g_try_sp--;
    g_sp = g_trys[g_try_sp].saved_sp;
    W_REQUIRE_STK(1u);
    g_stk[g_sp++] = ex;
    ctx->ip = g_trys[g_try_sp].catch_ip;
    return 0;
  }
  h_err_set(ex);
  ctx->ret_h = -1;
  return 2;
}
static int32_t wh_RET(WExecCtx *ctx) {
  W_REQUIRE_POP(1u);
  ctx->ret_h = g_stk[--g_sp];
  return 1;
}
static int32_t wh_CALL(WExecCtx *ctx) {
  uint16_t cnt = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP((uint32_t)cnt + 1u);
  int32_t fn_h = g_stk[g_sp - cnt - 1u];
  int32_t r = h_call(0u, fn_h, 0, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
  g_sp -= (cnt + 1u);
  W_TRY_END_PUSH(r);
}
static int32_t wh_CALL_METHOD(WExecCtx *ctx) {
  uint16_t cnt = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP((uint32_t)cnt + 2u);
  int32_t o_h = g_stk[g_sp - cnt - 2u];
  int32_t k_h = g_stk[g_sp - cnt - 1u];
  int32_t r = h_call(1u, o_h, k_h, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
  g_sp -= (cnt + 2u);
  W_TRY_END_PUSH(r);
}
static int32_t wh_NEW(WExecCtx *ctx) {
  uint16_t cnt = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_POP((uint32_t)cnt + 1u);
  int32_t ctor_h = g_stk[g_sp - cnt - 1u];
  int32_t r = h_call(2u, ctor_h, 0, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
  g_sp -= (cnt + 1u);
  W_TRY_END_PUSH(r);
}
static int32_t wh_CLOSURE(WExecCtx *ctx) {
  uint16_t cidx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  W_REQUIRE_STK(1u);
  g_stk[g_sp++] = h_closure(cidx, ctx->env_h);
  return 0;
}
static int32_t wh_FOR_IN_KEYS(WExecCtx *ctx) {
  W_REQUIRE_POP(1u);
  int32_t o = g_stk[--g_sp];
  W_TRY_END_PUSH(h_forin(o));
}
`;

  const fusedBinaryIds = new Map(FUSED_BINARY_OPS.map((name, index) => [name, index]));
  const activeFusedSet = new Set(activeFusedNames);
  const fusedHandlers = FUSED_BINARY_OPS.filter((name) => activeFusedSet.has(name)).map((name) => `
static int32_t wh_CONST_PAIR_${name}(WExecCtx *ctx) {
  uint16_t left_idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  uint16_t right_idx = ru16(ctx->code + ctx->ip); ctx->ip += 2u;
  int32_t left = h_const(left_idx);
  int32_t right = h_const(right_idx);
  W_TRY_END_PUSH(h_bin(${fusedBinaryIds.get(name)}u, left, right));
}`).join("\n");

  const wHandlerName = (opName) => {
    if (["NEG", "POS", "NOT", "BIT_NOT", "TYPEOF", "VOID"].includes(opName)) return "wh_UNARY";
    if (
      [
        "ADD", "SUB", "MUL", "DIV", "MOD", "POW",
        "BIT_AND", "BIT_OR", "BIT_XOR", "SHL", "SHR", "USHR",
        "EQ", "NEQ", "SEQ", "SNEQ", "LT", "LTE", "GT", "GTE",
        "IN", "INSTANCEOF",
      ].includes(opName)
    ) {
      return "wh_BINARY";
    }
    if (["JMP_FALSE", "JMP_TRUE"].includes(opName)) return "wh_JMP_COND";
    return `wh_${opName}`;
  };

  const cloneFns = [];
  const emittedClones = new Set();
  const tblInit = [];
  for (let i = 0; i < 256; i++) {
    const e = plan.slotEntries[i];
    if (e.kind === "trap") {
      tblInit.push(`wtrap_${e.trapIdx}`);
    } else if (e.cloneIdx === 1) {
      const cname = `wh_clone_${e.opName}`;
      if (!emittedClones.has(e.opName)) {
        emittedClones.add(e.opName);
        const targetFn = wHandlerName(e.opName);
        const junk = (rng.nextU32() | 1) >>> 0;
        const predTrue = emitOpaquePred(va, vb, true, rng);
        cloneFns.push(`
static int32_t ${cname}(WExecCtx *ctx) {
  volatile uint32_t _wva = ctx->run_salt ^ ${junk}u;
  volatile uint32_t _wvb = g_sp + ${i + 9}u;
  if (${predTrue}) {
    return ${targetFn}(ctx);
  }
  return 2;
}`);
      }
      tblInit.push(cname);
    } else {
      tblInit.push(wHandlerName(e.opName));
    }
  }

  const st = plan.stateIds;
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
      } else if (ctx.ip < ctx.clen) {
        state ^= ${mbaConst32Expr(dCheckToFetch, "_va", "_vb", rng, intense)};
      } else {
        state ^= ${mbaConst32Expr(dCheckToRet, "_va", "_vb", rng, intense)};
      }`,
    },
    {
      cond: "state == st_fetch",
      body: `
      ctx.cur_op = ctx.code[ctx.ip++];
      state ^= ${mbaConst32Expr(dFetchToDisp, "_va", "_vb", rng, intense)};`,
    },
    {
      cond: "state == st_disp",
      body: `
      uint32_t _z = ${mbaZeroExpr("_va", "_vb", rng.int(0, 2))};
      uint32_t _slot = ((uint32_t)w_disp_map[(uint8_t)(ctx.cur_op ^ (uint8_t)_z)] ^ w_disp_xor) & 0xffu;
      int32_t _rc = w_disp[_slot](&ctx);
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
      ctx.ret_h = -1;
      state ^= ${mbaConst32Expr(dTrapToRet, "_va", "_vb", rng, intense)};`,
    },
  ];

  for (let d = 0; d < plan.decoyCount; d++) {
    const decoyDelta = (st[`S_DECOY_${d}`] ^ (d + 1 < plan.decoyCount ? st[`S_DECOY_${d + 1}`] : st.S_CHECK)) >>> 0;
    arms.push({
      cond: `state == st_decoy_${d}`,
      body: `
      _va ^= _vb + ${(d + 1) * 41}u;
      ctx.run_salt = (_va | 1u);
      state ^= ${decoyDelta}u;`,
    });
  }

  rng.shuffle(arms);

  return `
typedef int32_t (*WOpFn)(WExecCtx *);
${trapFns.join("\n")}
${coreHandlers}
${fusedHandlers}
#undef W_REQUIRE_STK
#undef W_REQUIRE_POP
#undef W_REQUIRE_TRYS
${cloneFns.join("\n")}

static const WOpFn w_disp[256] = {
  ${tblInit.join(", ")}
};

__attribute__((export_name("jsc_exec")))
int32_t jsc_exec(uint32_t fn_idx, int32_t this_h, int32_t args_h, int32_t parent_env_h, int32_t self_h, int32_t ctx_h) {
  if (!w_initialized || fn_idx >= num_funcs) return -1;
  WFunc *fn = &funcs[fn_idx];
  int32_t env_h = h_new_env(fn->num_locals, parent_env_h, args_h, fn->num_params);

  uint32_t sp_base = g_sp;
  uint32_t try_base = g_try_sp;
  if (ensure_stk(32u) != 0) { g_sp = sp_base; g_try_sp = try_base; return -1; }

  WExecCtx ctx;
  ctx.env_h = env_h;
  ctx.this_h = this_h;
  ctx.args_h = args_h;
  ctx.self_h = self_h;
  ctx.ctx_h = ctx_h;
  ctx.sp_base = sp_base;
  ctx.try_base = try_base;
  ctx.code = fn->code;
  ctx.clen = fn->code_len;
  ctx.ip = 0u;
  ctx.ret_h = 0;
  ctx.cur_op = 0u;
  ctx.run_salt = w_run_salt;

  volatile uint32_t _va = (uint32_t)((uintptr_t)&ctx ^ (uintptr_t)fn ^ 0x9e3779b9u);
  volatile uint32_t _vb = (uint32_t)(fn_idx * 0x85ebca6bu + fn->code_len + 1u);
${stSetup.join("\n")}
  uint32_t state = st_check;

  while (state != st_ret) {
${arms.map((a, idx) => `    ${idx === 0 ? "if" : "else if"} (${a.cond}) {${a.body}\n    }`).join("\n")}
    else {
      state = st_trap;
    }
  }

  g_sp = sp_base;
  g_try_sp = try_base;
  return ctx.ret_h;
}
`;
}

function emitBaselineWasmExec(activeFusedNames = FUSED_BINARY_OPS) {
  const activeFusedSet = new Set(activeFusedNames);
  const fusedBaselineBranches = FUSED_BINARY_OPS.filter((name) => activeFusedSet.has(name)).map((name) => {
    const index = FUSED_BINARY_OPS.indexOf(name);
    return `
    } else if (op == JSC_OP_CONST_PAIR_${name}) {
      uint16_t left_idx = ru16(code + ip); ip += 2u;
      uint16_t right_idx = ru16(code + ip); ip += 2u;
      int32_t left = h_const(left_idx);
      int32_t right = h_const(right_idx);
      int32_t result = h_bin(${index}u, left, right);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = result;
`;
  }).join("");
  return `
__attribute__((export_name("jsc_exec")))
int32_t jsc_exec(uint32_t fn_idx, int32_t this_h, int32_t args_h, int32_t parent_env_h, int32_t self_h, int32_t ctx_h) {
  if (!w_initialized || fn_idx >= num_funcs) return -1;
  WFunc *fn = &funcs[fn_idx];
  int32_t env_h = h_new_env(fn->num_locals, parent_env_h, args_h, fn->num_params);

  uint32_t sp_base = g_sp;
  uint32_t try_base = g_try_sp;
  if (ensure_stk(32u) != 0) { g_sp = sp_base; g_try_sp = try_base; return -1; }
  #define BASE_REQUIRE_STK(need) do { if (ensure_stk((need)) != 0) { g_sp = sp_base; g_try_sp = try_base; return -1; } } while (0)
  #define BASE_REQUIRE_POP(need) do { if (g_sp < sp_base || g_sp - sp_base < (uint32_t)(need)) { g_sp = sp_base; g_try_sp = try_base; return -1; } } while (0)
  #define BASE_REQUIRE_TRYS() do { if (ensure_trys() != 0) { g_sp = sp_base; g_try_sp = try_base; return -1; } } while (0)

  const uint8_t *code = fn->code;
  uint32_t clen = fn->code_len;
  uint32_t ip = 0;

  #define CHECK_WERR() do { \\
    int32_t _eh = h_err_take(); \\
    if (_eh >= 0) { \\
      if (g_try_sp > try_base) { \\
        g_try_sp--; \\
        g_sp = g_trys[g_try_sp].saved_sp; \\
        BASE_REQUIRE_STK(1u); \\
        g_stk[g_sp++] = _eh; \\
        ip = g_trys[g_try_sp].catch_ip; \\
        goto next_op; \\
      } \\
      h_err_set(_eh); \\
      g_sp = sp_base; \\
      g_try_sp = try_base; \\
      return -1; \\
    } \\
  } while (0)

  while (ip < clen) {
    next_op:;
    if (ip >= clen) break;
    uint8_t op = code[ip++];
    if (op == JSC_OP_CONST) {
      uint16_t idx = ru16(code + ip); ip += 2;
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = h_const(idx);
${fusedBaselineBranches}    } else if (op == JSC_OP_GET_LOC) {
      uint16_t s = ru16(code + ip); ip += 2;
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = h_get_slot(env_h, 0, s);
    } else if (op == JSC_OP_SET_LOC) {
      uint16_t s = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP(1u);
      h_set_slot(env_h, 0, s, g_stk[g_sp - 1]);
    } else if (op == JSC_OP_GET_UP) {
      uint16_t d = ru16(code + ip); ip += 2;
      uint16_t s = ru16(code + ip); ip += 2;
      int32_t r = h_get_slot(env_h, d, s);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_SET_UP) {
      uint16_t d = ru16(code + ip); ip += 2;
      uint16_t s = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP(1u);
      h_set_slot(env_h, d, s, g_stk[g_sp - 1]);
      CHECK_WERR();
    } else if (op == JSC_OP_GET_GLOBAL) {
      uint16_t idx = ru16(code + ip); ip += 2;
      int32_t r = h_global(0, idx, 0);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_SET_GLOBAL) {
      uint16_t idx = ru16(code + ip); ip += 2;
      uint8_t is_strict = code[ip++];
      BASE_REQUIRE_POP(1u);
      h_global(is_strict ? 3 : 1, idx, g_stk[g_sp - 1]);
      CHECK_WERR();
    } else if (op == JSC_OP_TYPEOF_GLOBAL) {
      uint16_t idx = ru16(code + ip); ip += 2;
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = h_global(2, idx, 0);
    } else if (op == JSC_OP_GET_THIS) {
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = this_h;
    } else if (op == JSC_OP_GET_CTX) {
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = ctx_h;
    } else if (op == JSC_OP_GET_ARGS) {
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = args_h;
    } else if (op == JSC_OP_GET_SELF) {
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = self_h;
    } else if (op == JSC_OP_POP) { BASE_REQUIRE_POP(1u); g_sp--; }
    else if (op == JSC_OP_DUP) { BASE_REQUIRE_POP(1u); BASE_REQUIRE_STK(1u); g_stk[g_sp] = g_stk[g_sp - 1]; g_sp++; }
    else if (op == JSC_OP_DUP2) { BASE_REQUIRE_POP(2u); BASE_REQUIRE_STK(2u); g_stk[g_sp] = g_stk[g_sp - 2]; g_stk[g_sp + 1] = g_stk[g_sp - 1]; g_sp += 2; }
    else if (op == JSC_OP_SWAP) { BASE_REQUIRE_POP(2u); int32_t t = g_stk[g_sp - 1]; g_stk[g_sp - 1] = g_stk[g_sp - 2]; g_stk[g_sp - 2] = t; }
    else if (op == JSC_OP_NEW_OBJ) { BASE_REQUIRE_STK(1u); g_stk[g_sp++] = h_obj(); }
    else if (op == JSC_OP_NEW_ARR) {
      uint16_t cnt = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP(cnt);
      int32_t ah = h_arr((uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
      g_sp -= cnt;
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = ah;
    } else if (op == JSC_OP_GET_PROP) {
      BASE_REQUIRE_POP(2u);
      int32_t k = g_stk[--g_sp], o = g_stk[--g_sp];
      int32_t r = h_prop(0, o, k, 0);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_SET_PROP) {
      BASE_REQUIRE_POP(3u);
      int32_t v = g_stk[--g_sp], k = g_stk[--g_sp], o = g_stk[--g_sp];
      int32_t r = h_prop(1, o, k, v);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_DEL_PROP) {
      BASE_REQUIRE_POP(2u);
      int32_t k = g_stk[--g_sp], o = g_stk[--g_sp];
      int32_t r = h_prop(2, o, k, 0);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_NEW_REGEX) {
      BASE_REQUIRE_POP(2u);
      int32_t f = g_stk[--g_sp], p = g_stk[--g_sp];
      int32_t r = h_regex(p, f);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_NEG || op == JSC_OP_POS || op == JSC_OP_NOT || op == JSC_OP_BIT_NOT || op == JSC_OP_TYPEOF || op == JSC_OP_VOID) {
      BASE_REQUIRE_POP(1u);
      uint32_t ucode = (op == JSC_OP_NEG) ? 0 : (op == JSC_OP_POS) ? 1 : (op == JSC_OP_NOT) ? 2 : (op == JSC_OP_BIT_NOT) ? 3 : (op == JSC_OP_TYPEOF) ? 4 : 5;
      int32_t a = g_stk[--g_sp];
      int32_t r = h_un(ucode, a);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (
      op == JSC_OP_ADD || op == JSC_OP_SUB || op == JSC_OP_MUL || op == JSC_OP_DIV || op == JSC_OP_MOD || op == JSC_OP_POW ||
      op == JSC_OP_BIT_AND || op == JSC_OP_BIT_OR || op == JSC_OP_BIT_XOR || op == JSC_OP_SHL || op == JSC_OP_SHR || op == JSC_OP_USHR ||
      op == JSC_OP_EQ || op == JSC_OP_NEQ || op == JSC_OP_SEQ || op == JSC_OP_SNEQ ||
      op == JSC_OP_LT || op == JSC_OP_LTE || op == JSC_OP_GT || op == JSC_OP_GTE ||
      op == JSC_OP_IN || op == JSC_OP_INSTANCEOF
    ) {
      BASE_REQUIRE_POP(2u);
      uint32_t bcode =
        (op == JSC_OP_ADD) ? 0 : (op == JSC_OP_SUB) ? 1 : (op == JSC_OP_MUL) ? 2 : (op == JSC_OP_DIV) ? 3 :
        (op == JSC_OP_MOD) ? 4 : (op == JSC_OP_POW) ? 5 : (op == JSC_OP_BIT_AND) ? 6 : (op == JSC_OP_BIT_OR) ? 7 :
        (op == JSC_OP_BIT_XOR) ? 8 : (op == JSC_OP_SHL) ? 9 : (op == JSC_OP_SHR) ? 10 : (op == JSC_OP_USHR) ? 11 :
        (op == JSC_OP_EQ) ? 12 : (op == JSC_OP_NEQ) ? 13 : (op == JSC_OP_SEQ) ? 14 : (op == JSC_OP_SNEQ) ? 15 :
        (op == JSC_OP_LT) ? 16 : (op == JSC_OP_LTE) ? 17 : (op == JSC_OP_GT) ? 18 : (op == JSC_OP_GTE) ? 19 :
        (op == JSC_OP_IN) ? 20 : 21;
      int32_t r = g_stk[--g_sp], l = g_stk[--g_sp];
      int32_t res = h_bin(bcode, l, r);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = res;
    } else if (op == JSC_OP_JMP) {
      int32_t rel = ri32(code + ip); ip += 4 + rel;
    } else if (op == JSC_OP_JMP_FALSE || op == JSC_OP_JMP_TRUE) {
      BASE_REQUIRE_POP(1u);
      int32_t rel = ri32(code + ip); ip += 4;
      int32_t b = h_truthy(g_stk[--g_sp]);
      if ((op == JSC_OP_JMP_FALSE && !b) || (op == JSC_OP_JMP_TRUE && b)) ip += rel;
    } else if (op == JSC_OP_PUSH_TRY) {
      int32_t rel = ri32(code + ip); ip += 4;
      BASE_REQUIRE_TRYS();
      g_trys[g_try_sp].catch_ip = (uint32_t)((int32_t)ip + rel);
      g_trys[g_try_sp].saved_sp = g_sp;
      g_try_sp++;
    } else if (op == JSC_OP_POP_TRY) {
      if (g_try_sp > try_base) g_try_sp--;
    } else if (op == JSC_OP_THROW) {
      BASE_REQUIRE_POP(1u);
      int32_t ex = g_stk[--g_sp];
      if (g_try_sp > try_base) {
        g_try_sp--;
        g_sp = g_trys[g_try_sp].saved_sp;
        BASE_REQUIRE_STK(1u);
        g_stk[g_sp++] = ex;
        ip = g_trys[g_try_sp].catch_ip;
        continue;
      }
      h_err_set(ex);
      g_sp = sp_base;
      g_try_sp = try_base;
      return -1;
    } else if (op == JSC_OP_RET) {
      BASE_REQUIRE_POP(1u);
      int32_t rv = g_stk[--g_sp];
      g_sp = sp_base;
      g_try_sp = try_base;
      return rv;
    } else if (op == JSC_OP_CALL) {
      uint16_t cnt = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP((uint32_t)cnt + 1u);
      int32_t fn_h = g_stk[g_sp - cnt - 1];
      int32_t r = h_call(0, fn_h, 0, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
      g_sp -= (cnt + 1);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_CALL_METHOD) {
      uint16_t cnt = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP((uint32_t)cnt + 2u);
      int32_t o_h = g_stk[g_sp - cnt - 2];
      int32_t k_h = g_stk[g_sp - cnt - 1];
      int32_t r = h_call(1, o_h, k_h, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
      g_sp -= (cnt + 2);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_NEW) {
      uint16_t cnt = ru16(code + ip); ip += 2;
      BASE_REQUIRE_POP((uint32_t)cnt + 1u);
      int32_t ctor_h = g_stk[g_sp - cnt - 1];
      int32_t r = h_call(2, ctor_h, 0, (uint32_t)(uintptr_t)&g_stk[g_sp - cnt], cnt);
      g_sp -= (cnt + 1);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else if (op == JSC_OP_CLOSURE) {
      uint16_t cidx = ru16(code + ip); ip += 2;
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = h_closure(cidx, env_h);
    } else if (op == JSC_OP_FOR_IN_KEYS) {
      BASE_REQUIRE_POP(1u);
      int32_t o = g_stk[--g_sp];
      int32_t r = h_forin(o);
      CHECK_WERR();
      BASE_REQUIRE_STK(1u);
      g_stk[g_sp++] = r;
    } else {
      g_sp = sp_base;
      g_try_sp = try_base;
      return -1;
    }
  }
  g_sp = sp_base;
  g_try_sp = try_base;
  #undef BASE_REQUIRE_STK
  #undef BASE_REQUIRE_POP
  #undef BASE_REQUIRE_TRYS
  return 0;
}
`;
}

function buildWasmCSource(vmImageBuf, opcodes, rng, options = {}) {
  const level = normalizeHardeningLevel(options.vmHardening);
  const intense = level === "intense";
  const hardened = level !== "off";
  const externalProof = options.externalProof || null;
  const imp = options.importMap || createWasmImportMap(rng);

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

  const dispPacked = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) {
    dispPacked[i] = (plan.dispMap[i] ^ dispXor) & 0xff;
  }

  const permMain = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(permMain);
  const sboxMain = Buffer.from(permMain);
  const invMain = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) invMain[sboxMain[i]] = i;

  const tblDigest = computeTableDigest(invMain, null);
  const km = buildMasterKeyMaterial(rng, externalProof, tblDigest);

  const mainMagic = (rng.nextU32() | 0x01010101) >>> 0;
  const mainCrc = crc32Buf(vmImageBuf);
  const mainSalt = rng.nextU32() >>> 0;

  const plainBuf = Buffer.allocUnsafe(16 + 256 + vmImageBuf.length);
  plainBuf.writeUInt32LE(mainMagic, 0);
  plainBuf.writeUInt32LE(mainCrc, 4);
  plainBuf.writeUInt32LE(vmImageBuf.length >>> 0, 8);
  plainBuf.writeUInt32LE(mainSalt, 12);
  dispPacked.copy(plainBuf, 16);
  vmImageBuf.copy(plainBuf, 16 + 256);

  const enc = Buffer.allocUnsafe(plainBuf.length);
  let prev = (km.masterKey[0] ^ km.masterKey[7] ^ km.masterKey[15] ^ km.masterKey[31]) & 0xff;
  for (let i = 0; i < plainBuf.length; i++) {
    const sub = sboxMain[plainBuf[i]];
    const c = (sub ^ km.masterKey[i & 31] ^ prev) & 0xff;
    enc[i] = c;
    prev = c;
  }

  const b = opcodes.nameToByte;
  const opDefs = Object.entries(b)
    .map(([name, val]) => `#define JSC_OP_${name} ${val}`)
    .join("\n");

  const execImpl = hardened
    ? emitHardenedWasmHandlers(plan, rng, activeFusedNames)
    : emitBaselineWasmExec(activeFusedNames);

  return `
#include <stdint.h>
#include <stddef.h>

${opDefs}

static const uint8_t JSC_KSB[32] = {
${formatCBytes(km.shareB)}
};

static const uint8_t JSC_INV[256] = {
${formatCBytes(invMain)}
};

static const uint8_t JSC_BLOB[${enc.length}] = {
${formatCBytes(enc)}
};

extern unsigned char __heap_base;
static uintptr_t heap_ptr = 0;

static void *w_alloc(uint32_t sz) {
  if (sz > UINT32_MAX - 7u) return 0;
  uint64_t aligned = ((uint64_t)sz + 7u) & ~7ull;
  if (heap_ptr == 0u) {
    uintptr_t base = (uintptr_t)&__heap_base;
    if (base > UINTPTR_MAX - 7u) return 0;
    heap_ptr = (base + 7u) & ~(uintptr_t)7u;
  }
  uint64_t end64 = (uint64_t)heap_ptr + aligned;
  if (end64 > (uint64_t)UINTPTR_MAX) return 0;
  uint64_t current_bytes = (uint64_t)__builtin_wasm_memory_size(0) * 65536ull;
  if (end64 > current_bytes) {
    uint64_t missing = end64 - current_bytes;
    uint64_t need_pages = (missing + 65535ull) / 65536ull;
    if (need_pages == 0u || need_pages > UINT32_MAX) return 0;
    size_t previous_pages = __builtin_wasm_memory_grow(0, (size_t)need_pages);
    if (previous_pages == (size_t)-1) return 0;
    current_bytes = (uint64_t)__builtin_wasm_memory_size(0) * 65536ull;
    if (end64 > current_bytes) return 0;
  }
  void *p = (void *)heap_ptr;
  heap_ptr = (uintptr_t)end64;
  return p;
}

static void w_memcpy(void *dst, const void *src, uint32_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (uint32_t i = 0; i < n; i++) d[i] = s[i];
}

static void w_memset(void *dst, uint8_t v, uint32_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  for (uint32_t i = 0; i < n; i++) d[i] = v;
}

${emitCrc32C()}
${emitSha256C()}

// Randomized host JS bridge imports
__attribute__((import_module("env"), import_name("${imp.h_c_prim}"))) extern void h_c_prim(uint32_t idx, uint32_t tag);
__attribute__((import_module("env"), import_name("${imp.h_c_num}"))) extern void h_c_num(uint32_t idx, double val);
__attribute__((import_module("env"), import_name("${imp.h_c_str}"))) extern void h_c_str(uint32_t idx, uint32_t ptr, uint32_t len);
__attribute__((import_module("env"), import_name("${imp.h_c_bigint}"))) extern void h_c_bigint(uint32_t idx, uint32_t ptr, uint32_t len);
__attribute__((import_module("env"), import_name("${imp.h_const}"))) extern int32_t h_const(uint32_t idx);
__attribute__((import_module("env"), import_name("${imp.h_new_env}"))) extern int32_t h_new_env(uint32_t nl, int32_t parent_h, int32_t args_h, uint32_t np);
__attribute__((import_module("env"), import_name("${imp.h_get_slot}"))) extern int32_t h_get_slot(int32_t env_h, uint32_t depth, uint32_t slot);
__attribute__((import_module("env"), import_name("${imp.h_set_slot}"))) extern void h_set_slot(int32_t env_h, uint32_t depth, uint32_t slot, int32_t val_h);
__attribute__((import_module("env"), import_name("${imp.h_global}"))) extern int32_t h_global(uint32_t mode, uint32_t str_idx, int32_t val_h);
__attribute__((import_module("env"), import_name("${imp.h_arr}"))) extern int32_t h_arr(uint32_t ptr, uint32_t cnt);
__attribute__((import_module("env"), import_name("${imp.h_obj}"))) extern int32_t h_obj(void);
__attribute__((import_module("env"), import_name("${imp.h_prop}"))) extern int32_t h_prop(uint32_t mode, int32_t o_h, int32_t k_h, int32_t v_h);
__attribute__((import_module("env"), import_name("${imp.h_regex}"))) extern int32_t h_regex(int32_t p_h, int32_t f_h);
__attribute__((import_module("env"), import_name("${imp.h_un}"))) extern int32_t h_un(uint32_t op, int32_t a_h);
__attribute__((import_module("env"), import_name("${imp.h_bin}"))) extern int32_t h_bin(uint32_t op, int32_t l_h, int32_t r_h);
__attribute__((import_module("env"), import_name("${imp.h_truthy}"))) extern int32_t h_truthy(int32_t h);
__attribute__((import_module("env"), import_name("${imp.h_call}"))) extern int32_t h_call(uint32_t mode, int32_t a_h, int32_t b_h, uint32_t args_ptr, uint32_t argc);
__attribute__((import_module("env"), import_name("${imp.h_closure}"))) extern int32_t h_closure(uint32_t fn_idx, int32_t env_h);
__attribute__((import_module("env"), import_name("${imp.h_forin}"))) extern int32_t h_forin(int32_t o_h);
__attribute__((import_module("env"), import_name("${imp.h_err_take}"))) extern int32_t h_err_take(void);
__attribute__((import_module("env"), import_name("${imp.h_err_set}"))) extern void h_err_set(int32_t ex_h);

typedef struct {
  uint16_t num_params;
  uint16_t num_locals;
  uint32_t code_len;
  uint8_t *code;
} WFunc;

typedef struct {
  uint32_t catch_ip;
  uint32_t saved_sp;
} WTry;

typedef struct {
  int32_t env_h;
  int32_t this_h;
  int32_t args_h;
  int32_t self_h;
  int32_t ctx_h;
  uint32_t sp_base;
  uint32_t try_base;
  const uint8_t *code;
  uint32_t clen;
  uint32_t ip;
  int32_t ret_h;
  uint8_t cur_op;
  uint32_t run_salt;
} WExecCtx;

static uint32_t num_funcs = 0;
static WFunc *funcs = 0;
static uint8_t w_disp_map[256];
static uint32_t w_disp_xor = 0;
static uint32_t w_run_salt = 0;
static uint32_t w_initialized = 0;

static int32_t *g_stk = 0;
static uint32_t g_stk_cap = 0;
static uint32_t g_sp = 0;

static WTry *g_trys = 0;
static uint32_t g_trys_cap = 0;
static uint32_t g_try_sp = 0;

static int ensure_stk(uint32_t need) {
  if (need > UINT32_MAX - g_sp) return -1;
  uint32_t required = g_sp + need;
  if (required <= g_stk_cap) return 0;
  uint32_t ncap = g_stk_cap ? g_stk_cap : 512u;
  while (ncap < required) {
    if (ncap > UINT32_MAX / 2u) { ncap = required; break; }
    ncap *= 2u;
  }
  if (ncap > UINT32_MAX / (uint32_t)sizeof(int32_t)) return -1;
  int32_t *nb = (int32_t *)w_alloc(ncap * (uint32_t)sizeof(int32_t));
  if (!nb) return -1;
  if (g_stk && g_sp > 0u) w_memcpy(nb, g_stk, g_sp * (uint32_t)sizeof(int32_t));
  g_stk = nb;
  g_stk_cap = ncap;
  return 0;
}

static int ensure_trys(void) {
  if (g_try_sp == UINT32_MAX) return -1;
  uint32_t required = g_try_sp + 1u;
  if (required <= g_trys_cap) return 0;
  uint32_t ncap = g_trys_cap ? g_trys_cap : 64u;
  while (ncap < required) {
    if (ncap > UINT32_MAX / 2u) { ncap = required; break; }
    ncap *= 2u;
  }
  if (ncap > UINT32_MAX / (uint32_t)sizeof(WTry)) return -1;
  WTry *nb = (WTry *)w_alloc(ncap * (uint32_t)sizeof(WTry));
  if (!nb) return -1;
  if (g_trys && g_try_sp > 0u) w_memcpy(nb, g_trys, g_try_sp * (uint32_t)sizeof(WTry));
  g_trys = nb;
  g_trys_cap = ncap;
  return 0;
}

static uint16_t ru16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t ru32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int32_t ri32(const uint8_t *p) { return (int32_t)ru32(p); }
static double rf64(const uint8_t *p) {
  double d;
  w_memcpy(&d, p, 8);
  return d;
}

static void put_u32_le(uint8_t *dst, uint32_t v) {
  dst[0] = (uint8_t)(v & 0xffu);
  dst[1] = (uint8_t)((v >> 8) & 0xffu);
  dst[2] = (uint8_t)((v >> 16) & 0xffu);
  dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

${buildCImageValidator({ wasm: true, fusedOpcodeNames: activeFusedOpcodeNames })}

__attribute__((export_name("jsc_init")))
int32_t jsc_init(uint32_t p0, uint32_t p1, uint32_t p2, uint32_t p3, uint32_t p4, uint32_t p5, uint32_t p6, uint32_t p7) {
  if (w_initialized) return 1;
  uint32_t len = (uint32_t)sizeof(JSC_BLOB);
  uint8_t *plain = (uint8_t *)w_alloc(len);
  if (!plain) return 0;

  volatile uint32_t _kva = p0 ^ 0x517cc1b7u;
  volatile uint32_t _kvb = p7 ^ 0x27220a95u;

  uint8_t kdf_in[72];
${emitShareAReconstructC(km.shareA, "_kva", "_kvb", rng, intense)}
  for (uint32_t i = 0; i < 32u; i++) {
    kdf_in[i] ^= JSC_KSB[i];
  }
  put_u32_le(kdf_in + 32u, p0);
  put_u32_le(kdf_in + 36u, p1);
  put_u32_le(kdf_in + 40u, p2);
  put_u32_le(kdf_in + 44u, p3);
  put_u32_le(kdf_in + 48u, p4);
  put_u32_le(kdf_in + 52u, p5);
  put_u32_le(kdf_in + 56u, p6);
  put_u32_le(kdf_in + 60u, p7);

  uint32_t tdig = jsc_crc32(JSC_INV, 256u);
  put_u32_le(kdf_in + 64u, tdig);
  put_u32_le(kdf_in + 68u, 0u);

  uint8_t mkey[32];
  jsc_sha256(kdf_in, 72u, mkey);
  w_memset(kdf_in, 0u, 72u);

  uint8_t prev = (mkey[0] ^ mkey[7] ^ mkey[15] ^ mkey[31]) & 0xffu;
  for (uint32_t i = 0; i < len; i++) {
    uint8_t c = JSC_BLOB[i];
    uint8_t sub = c ^ mkey[i & 31u] ^ prev;
    plain[i] = JSC_INV[sub];
    prev = c;
  }
  w_memset(mkey, 0u, 32u);

  uint32_t exp_mm = ${mbaConst32Expr(mainMagic, "_kva", "_kvb", rng, intense)};
  uint32_t exp_mc = ${mbaConst32Expr(mainCrc, "_kva", "_kvb", rng, intense)};
  uint32_t exp_ml = ${mbaConst32Expr(vmImageBuf.length, "_kva", "_kvb", rng, intense)};

  if (len < 16u + 256u + exp_ml) {
    w_memset(plain, 0u, len);
    return 0;
  }
  uint32_t got_m = ru32(plain + 0u);
  uint32_t got_c = ru32(plain + 4u);
  uint32_t got_l = ru32(plain + 8u);
  if (got_m != exp_mm || got_l != exp_ml || (16u + 256u + got_l) != len) {
    w_memset(plain, 0u, len);
    return 0;
  }
  if (got_c != exp_mc || jsc_crc32(plain + 16u + 256u, got_l) != exp_mc) {
    w_memset(plain, 0u, len);
    return 0;
  }

  uint32_t validated_nc = 0u, validated_nf = 0u;
  uint32_t validated_constants_off = 0u, validated_functions_off = 0u;
  if (!jsc_validate_vm_image(plain + 16u + 256u, exp_ml, &validated_nc, &validated_nf, &validated_constants_off, &validated_functions_off)) {
    w_memset(plain, 0u, len);
    return 0;
  }

  w_memcpy(w_disp_map, plain + 16u, 256u);
  w_disp_xor = ${mbaConst32Expr(dispXor, "_kva", "_kvb", rng, intense)} & 0xffu;
  w_run_salt = ${mbaConst32Expr(plan.runSalt, "_kva", "_kvb", rng, intense)};

  uint32_t off = 16u + 256u + validated_constants_off;
  uint32_t nc = validated_nc;
  for (uint32_t i = 0; i < nc; i++) {
    uint8_t tag = plain[off++];
    if (tag <= 3) {
      h_c_prim(i, tag);
    } else if (tag == 4) {
      double d = rf64(plain + off); off += 8;
      h_c_num(i, d);
    } else if (tag == 6) {
      uint32_t slen = ru32(plain + off); off += 4;
      h_c_bigint(i, (uint32_t)(uintptr_t)(plain + off), slen);
      off += slen;
    } else {
      uint32_t slen = ru32(plain + off); off += 4;
      h_c_str(i, (uint32_t)(uintptr_t)(plain + off), slen);
      off += slen;
    }
  }

  num_funcs = validated_nf;
  off = 16u + 256u + validated_functions_off;
  if (num_funcs > UINT32_MAX / (uint32_t)sizeof(WFunc)) {
    w_memset(plain, 0u, len);
    return 0;
  }
  funcs = (WFunc *)w_alloc(num_funcs * (uint32_t)sizeof(WFunc));
  if (num_funcs > 0u && !funcs) {
    w_memset(plain, 0u, len);
    return 0;
  }
  for (uint32_t i = 0; i < num_funcs; i++) {
    funcs[i].num_params = ru16(plain + off); off += 2u;
    funcs[i].num_locals = ru16(plain + off); off += 2u;
    uint32_t clen = ru32(plain + off); off += 4u;
    funcs[i].code_len = clen;
    if (clen > UINT32_MAX - 7u) {
      w_memset(plain, 0u, len);
      return 0;
    }
    funcs[i].code = (uint8_t *)w_alloc(clen ? clen : 1u);
    if (!funcs[i].code) {
      w_memset(plain, 0u, len);
      return 0;
    }
    if (clen) w_memcpy(funcs[i].code, plain + off, clen);
    off += clen;
  }
  w_memset(plain, 0u, len);
  w_initialized = 1u;
  return 1;
}

${execImpl}
`;
}

function buildWasmBridgeSource(fnName, importMap = null, options = {}) {
  const exposeStats = Boolean(options.exposeStats);
  const imp = importMap || {
    h_c_prim: "h_c_prim",
    h_c_num: "h_c_num",
    h_c_str: "h_c_str",
    h_c_bigint: "h_c_bigint",
    h_const: "h_const",
    h_new_env: "h_new_env",
    h_get_slot: "h_get_slot",
    h_set_slot: "h_set_slot",
    h_global: "h_global",
    h_arr: "h_arr",
    h_obj: "h_obj",
    h_prop: "h_prop",
    h_regex: "h_regex",
    h_un: "h_un",
    h_bin: "h_bin",
    h_truthy: "h_truthy",
    h_call: "h_call",
    h_closure: "h_closure",
    h_forin: "h_forin",
    h_err_take: "h_err_take",
    h_err_set: "h_err_set",
  };
  const statsHook = exposeStats
    ? `
  _retFn._wdbg = {
    stats: function() {
      var live = 0;
      for (var _k = 4; _k < _vals.length; _k++) if (_vals[_k] !== undefined) live++;
      return { valsLen: _vals.length, freeLen: _free.length, live: live };
    },
    releaseSlot: _releaseSlot,
    releaseEnv: _releaseEnv,
    releaseClosure: function(fn) {
      var _meta = _clsMeta ? _clsMeta.get(fn) : null;
      if (!_meta) return false;
      if (_finReg && _meta.tok) { try { _finReg.unregister(_meta.tok); } catch (_) {} _meta.tok = null; }
      return _releaseEnv(_meta.s, _meta.g);
    },
    getClosureEnv: function(fn) {
      var _meta = _clsMeta ? _clsMeta.get(fn) : null;
      return _meta ? { s: _meta.s, g: _meta.g } : null;
    }
  };`
    : "";
  const clsTrackDecl = exposeStats ? `var _clsMeta = typeof WeakMap === "function" ? new WeakMap() : null;` : "";
  const clsTrackSet = exposeStats ? `if (_clsMeta && _eo) _clsMeta.set(_wf, { s: envH, g: _eg, tok: _tok });` : "";

  return `
function ${fnName}(_wasmBytes, _hostGlobals, _proofBytes) {
  "use strict";
  var _mod = new WebAssembly.Module(_wasmBytes);
  var _vals = [undefined, null, false, true];
  var _gens = [1, 1, 1, 1];
  var _free = [];
  var _tempLog = [];
  var _tempGens = [];
  var _activeEnvStack = [];
  var _consts = [];
  var _err = -1;
  var _td = new TextDecoder("utf-8", { ignoreBOM: true });
  var _mem = null;
  var _inst = null;
  ${clsTrackDecl}

  function _allocSlot(v) {
    var i = _free.length > 0 ? _free.pop() : _vals.length;
    var g = ((_gens[i] || 0) + 1) >>> 0;
    if (g === 0) g = 1;
    _gens[i] = g;
    _vals[i] = v;
    return i;
  }

  function _put(v) {
    if (v === undefined) return 0;
    if (v === null) return 1;
    if (v === false) return 2;
    if (v === true) return 3;
    var i = _allocSlot(v);
    _tempLog.push(i);
    _tempGens.push(_gens[i]);
    return i;
  }

  function _releaseSlot(slot, gen) {
    if (slot < 4 || slot >= _vals.length) return false;
    if (_gens[slot] !== gen) return false;
    var ng = (_gens[slot] + 1) >>> 0;
    if (ng === 0) ng = 1;
    _gens[slot] = ng;
    _vals[slot] = undefined;
    _free.push(slot);
    return true;
  }

  function _releaseEnv(slot, gen) {
    while (slot >= 4) {
      if (_gens[slot] !== gen) return false;
      var e = _vals[slot];
      if (!e || e.refs <= 0) return false;
      e.refs--;
      if (e.refs > 0) return true;
      var ps = e.pH;
      var pg = e.pGen;
      e.p = null;
      e.pH = 0;
      e.pGen = 0;
      e.sl = null;
      _releaseSlot(slot, gen);
      slot = ps;
      gen = pg;
    }
    return true;
  }

  var _finReg = typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry(function(_held) {
        _releaseEnv(_held.s, _held.g);
      })
    : null;

  function _readArgs(ptr, cnt) {
    var a = new Array(cnt);
    if (cnt > 0) {
      var iv = new Int32Array(_mem.buffer, ptr, cnt);
      for (var i = 0; i < cnt; i++) a[i] = _vals[iv[i]];
    }
    return a;
  }
  var _imports = {
    env: {
      ${imp.h_c_prim}: function(idx, tag) { _consts[idx] = tag === 0 ? undefined : tag === 1 ? null : tag === 2 ? false : true; },
      ${imp.h_c_num}: function(idx, val) { _consts[idx] = val; },
      ${imp.h_c_str}: function(idx, ptr, len) { _consts[idx] = _td.decode(new Uint8Array(_mem.buffer, ptr, len)); },
      ${imp.h_c_bigint}: function(idx, ptr, len) { _consts[idx] = BigInt(_td.decode(new Uint8Array(_mem.buffer, ptr, len))); },
      ${imp.h_const}: function(idx) { return _put(_consts[idx]); },
      ${imp.h_new_env}: function(nl, pH, argsH, np) {
        var sl = new Array(nl);
        var aa = _vals[argsH];
        if (aa) {
          var cn = Math.min(np, aa.length);
          for (var i = 0; i < cn; i++) sl[i] = aa[i];
        }
        var pObj = pH >= 4 ? _vals[pH] : null;
        var pGen = pH >= 4 ? _gens[pH] : 0;
        if (pObj && pObj.refs > 0) pObj.refs++;
        var eh = _allocSlot(null);
        var eg = _gens[eh];
        _vals[eh] = { sl: sl, p: pObj, pH: pObj ? pH : 0, pGen: pObj ? pGen : 0, refs: 1, s: eh, g: eg };
        if (_activeEnvStack.length > 0) {
          _activeEnvStack[_activeEnvStack.length - 1] = { s: eh, g: eg };
        }
        return eh;
      },
      ${imp.h_get_slot}: function(envH, d, s) {
        try {
          var e = _vals[envH];
          while (d-- > 0 && e) e = e.p;
          if (!e || !e.sl || s >= e.sl.length) throw new Error("E0");
          return _put(e.sl[s]);
        } catch (_) {
          _err = _put(new Error("E0"));
          return 0;
        }
      },
      ${imp.h_set_slot}: function(envH, d, s, vH) {
        try {
          var e = _vals[envH];
          while (d-- > 0 && e) e = e.p;
          if (!e || !e.sl || s >= e.sl.length) throw new Error("E0");
          e.sl[s] = _vals[vH];
        } catch (_) {
          _err = _put(new Error("E0"));
        }
      },
      ${imp.h_global}: function(mode, strIdx, vH) {
        try {
          var n = _consts[strIdx];
          if (mode === 2) {
            return _put((_hostGlobals && Object.prototype.hasOwnProperty.call(_hostGlobals, n)) ? typeof _hostGlobals[n] : typeof globalThis[n]);
          }
          if (mode === 3) {
            if (!(n in globalThis)) { _err = _put(new ReferenceError(n + " is not defined")); return 0; }
            globalThis[n] = _vals[vH];
            return vH;
          }
          if (mode === 1) { Reflect.set(globalThis, n, _vals[vH]); return vH; }
          if (_hostGlobals && Object.prototype.hasOwnProperty.call(_hostGlobals, n)) return _put(_hostGlobals[n]);
          if (n in globalThis) return _put(globalThis[n]);
          _err = _put(new ReferenceError(n + " is not defined"));
          return 0;
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_arr}: function(ptr, cnt) { return _put(_readArgs(ptr, cnt)); },
      ${imp.h_obj}: function() { return _put({}); },
      ${imp.h_prop}: function(mode, oH, kH, vH) {
        try {
          if (mode === 0) return _put(_vals[oH][_vals[kH]]);
          if (mode === 1) { var v = _vals[vH]; _vals[oH][_vals[kH]] = v; return _put(v); }
          return _put(delete _vals[oH][_vals[kH]]);
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_regex}: function(pH, fH) {
        try { return _put(new RegExp(_vals[pH], _vals[fH])); }
        catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_un}: function(op, aH) {
        try {
          var a = _vals[aH];
          if (op === 0) return _put(-a);
          if (op === 1) return _put(+a);
          if (op === 2) return _put(!a);
          if (op === 3) return _put(~a);
          if (op === 4) return _put(typeof a);
          return 0;
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_bin}: function(op, lH, rH) {
        try {
          var l = _vals[lH], r = _vals[rH];
          if (op === 0) return _put(l + r);
          if (op === 1) return _put(l - r);
          if (op === 2) return _put(l * r);
          if (op === 3) return _put(l / r);
          if (op === 4) return _put(l % r);
          if (op === 5) return _put(l ** r);
          if (op === 6) return _put(l & r);
          if (op === 7) return _put(l | r);
          if (op === 8) return _put(l ^ r);
          if (op === 9) return _put(l << r);
          if (op === 10) return _put(l >> r);
          if (op === 11) return _put(l >>> r);
          if (op === 12) return _put(l == r);
          if (op === 13) return _put(l != r);
          if (op === 14) return _put(l === r);
          if (op === 15) return _put(l !== r);
          if (op === 16) return _put(l < r);
          if (op === 17) return _put(l <= r);
          if (op === 18) return _put(l > r);
          if (op === 19) return _put(l >= r);
          if (op === 20) return _put(l in r);
          return _put(l instanceof r);
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_truthy}: function(h) { return _vals[h] ? 1 : 0; },
      ${imp.h_call}: function(mode, aH, bH, ptr, cnt) {
        try {
          var args = _readArgs(ptr, cnt);
          if (mode === 0) return _put(Reflect.apply(_vals[aH], undefined, args));
          if (mode === 1) { var o = _vals[aH]; return _put(Reflect.apply(o[_vals[bH]], o, args)); }
          return _put(Reflect.construct(_vals[aH], args));
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_closure}: function(fnIdx, envH) {
        var _eo = envH >= 4 ? _vals[envH] : null;
        var _eg = envH >= 4 ? _gens[envH] : 0;
        if (_eo) _eo.refs++;
        var _tok = null;
        function _wf() {
          var r = _runW(fnIdx, this, arguments, envH, _wf, null);
          if (new.target) return (r !== null && (typeof r === "object" || typeof r === "function")) ? r : this;
          return r;
        }
        if (_eo && _finReg) {
          _tok = {};
          _finReg.register(_wf, { s: envH, g: _eg }, _tok);
        }
        ${clsTrackSet}
        return _put(_wf);
      },
      ${imp.h_forin}: function(oH) {
        try {
          var o = _vals[oH], ks = [];
          for (var k in o) ks.push(k);
          return _put(ks);
        } catch (e) { _err = _put(e); return 0; }
      },
      ${imp.h_err_take}: function() { var e = _err; _err = -1; return e; },
      ${imp.h_err_set}: function(exH) { _err = exH; }
    }
  };
  _inst = new WebAssembly.Instance(_mod, _imports);
  _mem = _inst.exports.memory;
  var _pw = [0, 0, 0, 0, 0, 0, 0, 0];
  if (_proofBytes && _proofBytes.length >= 32) {
    for (var _pi = 0; _pi < 8; _pi++) {
      var _bo = _pi * 4;
      _pw[_pi] = (_proofBytes[_bo] | (_proofBytes[_bo + 1] << 8) | (_proofBytes[_bo + 2] << 16) | (_proofBytes[_bo + 3] << 24)) >>> 0;
    }
  }
  if (!_inst.exports.jsc_init(_pw[0], _pw[1], _pw[2], _pw[3], _pw[4], _pw[5], _pw[6], _pw[7])) {
    throw new Error("E0");
  }

  var _runDepth = 0;
  function _runW(fnIdx, thisVal, argsArr, parentEnvH, selfFn, ctxObj) {
    if (_runDepth >= 256) throw new RangeError("Maximum call stack size exceeded");
    _runDepth++;
    var tempBase = _tempLog.length;
    _activeEnvStack.push(null);
    try {
      var th = _put(thisVal);
      var ah = _put(argsArr ? Array.prototype.slice.call(argsArr) : []);
      var sh = _put(selfFn);
      var ch = _put(ctxObj);
      var rh = _inst.exports.jsc_exec(fnIdx, th, ah, parentEnvH, sh, ch);
      if (rh < 0) {
        var eh = _err;
        _err = -1;
        if (eh < 0 || eh >= _vals.length) throw new Error("E0");
        throw _vals[eh];
      }
      return _vals[rh];
    } finally {
      _runDepth--;
      var ownedEnv = _activeEnvStack.pop();
      while (_tempLog.length > tempBase) {
        var _ts = _tempLog.pop();
        var _tg = _tempGens.pop();
        _releaseSlot(_ts, _tg);
      }
      if (ownedEnv) {
        _releaseEnv(ownedEnv.s, ownedEnv.g);
      }
    }
  }

  var _retFn = function(_fnIdx, _thisVal, _argsArr, _modCtx) {
    return _runW(_fnIdx, _thisVal, _argsArr, 0, null, _modCtx);
  };
  ${statsHook}
  return _retFn;
}
`.trim();
}

module.exports = { buildWasmCSource, buildWasmBridgeSource, createWasmImportMap };
