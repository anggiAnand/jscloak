"use strict";

const ANTI_DEBUG_POLICIES = new Set(["off", "observe", "enforce"]);

function normalizeAntiDebugPolicy(policy = "off", legacyAntiDebug = false) {
  if (legacyAntiDebug) {
    if (
      policy !== null &&
      policy !== undefined &&
      String(policy).trim() !== "" &&
      String(policy).trim().toLowerCase() !== "off"
    ) {
      throw new Error("Use either --anti-debug or --anti-debug-policy, not both.");
    }
    return "enforce";
  }
  if (policy === null || policy === undefined || policy === "") return "off";
  const normalized = String(policy).trim().toLowerCase();
  if (!ANTI_DEBUG_POLICIES.has(normalized)) {
    throw new Error("Invalid anti-debug policy '" + policy + "'. Expected: off, observe, or enforce.");
  }
  return normalized;
}

function classifyAntiDebugObservation(observation = {}) {
  const signals = Number(observation.signals || 0) >>> 0;
  const unavailable = Number(observation.unavailable || 0) >>> 0;
  if (signals !== 0) return "signal";
  if (unavailable !== 0) return "unavailable";
  return "clear";
}

function evaluateAntiDebugPolicy(policy, observation = {}) {
  const normalized = normalizeAntiDebugPolicy(policy);
  const status = classifyAntiDebugObservation(observation);
  const reject = normalized === "enforce" && status !== "clear";
  return {
    policy: normalized,
    status,
    decision: reject ? "reject" : "continue",
    signals: Number(observation.signals || 0) >>> 0,
    unavailable: Number(observation.unavailable || 0) >>> 0,
  };
}

function emitAntiDebugC(policy, isWasm, rng = null) {
  const normalized = isWasm ? "off" : normalizeAntiDebugPolicy(policy);
  const policyMode = normalized === "enforce" ? 2 : normalized === "observe" ? 1 : 0;
  const c = [];
  c.push(
    "typedef struct { uint32_t signals; uint32_t unavailable; } JSCEnvObservation;",
    "enum {",
    "  JSC_AD_SIGNAL_TRACER = 0x00000001u,",
    "  JSC_AD_SIGNAL_INSTRUMENTATION = 0x00000002u,",
    "  JSC_AD_UNAVAILABLE_TRACE = 0x00000001u,",
    "  JSC_AD_UNAVAILABLE_ENV = 0x00000002u",
    "};"
  );

  if (normalized === "off") {
    c.push(
      "#define JSC_AD_POLICY_MODE 0u",
      "static JSCEnvObservation jsc_runtime_tracer_check(void) { JSCEnvObservation r = {0u, 0u}; return r; }",
      "static JSCEnvObservation jsc_env_probe(void) { JSCEnvObservation r = {0u, 0u}; return r; }",
      "static int jsc_ad_policy_rejects(JSCEnvObservation r) { (void)r; return 0; }",
      "static void jsc_ad_diagnostic(JSCEnvObservation r) { (void)r; }"
    );
    return c.join("\n") + "\n";
  }

  let state = 0x9e3779b9;
  const pickByte = (lo, hi) => {
    if (rng && typeof rng.int === "function") return rng.int(lo, hi);
    state = (Math.imul(state ^ (state >>> 15), 0x85ebca6b) + 0xc2b2ae35) >>> 0;
    return lo + (state % (hi - lo + 1));
  };
  const makeProbe = (value) => {
    const k0 = pickByte(19, 239) & 0xff;
    const step = (pickByte(3, 29) | 1) & 0xff;
    const raw = Buffer.concat([Buffer.from(value, "ascii"), Buffer.from([0])]);
    const encoded = Array.from(raw, (byte, index) =>
      (byte ^ ((k0 + index * step) & 0xff)) & 0xff
    );
    return { k0, step, bytes: encoded.join(",") };
  };
  const pDyld = makeProbe("DYLD_INSERT_LIBRARIES");
  const pLdp = makeProbe("LD_PRELOAD");
  const pStat = makeProbe("/proc/self/status");
  const pRmode = makeProbe("r");
  const pTr = makeProbe("TracerPid:");

  c.push(
    "#define JSC_AD_POLICY_MODE " + policyMode + "u",
    "#if defined(__APPLE__)",
    "#include <sys/types.h>",
    "#include <sys/sysctl.h>",
    "#include <unistd.h>",
    "#endif",
    "static volatile uint32_t jsc_ad_anchor = 0u;",
    "static void jsc_decode_probe_str(char *dst, const uint8_t *src, uint32_t n, uint8_t k0, uint8_t step) {",
    "  uint8_t dyn = (uint8_t)(k0 ^ (uint8_t)(jsc_ad_anchor & 0xffu));",
    "  volatile const uint8_t *vsrc = (volatile const uint8_t *)src;",
    "  volatile char *vdst = (volatile char *)dst;",
    "  for (uint32_t i = 0u; i < n; i++) {",
    "    uint8_t dec = (uint8_t)(vsrc[i] ^ (uint8_t)(dyn + (uint8_t)(i * step)));",
    "    vdst[i] = (char)dec;",
    "  }",
    "}",
    "static JSCEnvObservation jsc_runtime_tracer_check(void) {",
    "  JSCEnvObservation result = {0u, 0u};",
    "#if defined(_WIN32)",
    "  if (IsDebuggerPresent()) result.signals |= JSC_AD_SIGNAL_TRACER;",
    "#elif defined(__APPLE__)",
    "  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };",
    "  struct kinfo_proc info;",
    "  size_t sz = sizeof(info);",
    "  memset(&info, 0, sizeof(info));",
    "  if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0) {",
    "    if ((info.kp_proc.p_flag & P_TRACED) != 0) result.signals |= JSC_AD_SIGNAL_TRACER;",
    "  } else { result.unavailable |= JSC_AD_UNAVAILABLE_TRACE; }",
    "#elif defined(__linux__) || defined(__ANDROID__)",
    "  static const uint8_t e_stat[] = {" + pStat.bytes + "};",
    "  static const uint8_t e_rmode[] = {" + pRmode.bytes + "};",
    "  static const uint8_t e_tr[] = {" + pTr.bytes + "};",
    "  char s_stat[24], s_rmode[4], s_tr[16];",
    "  jsc_decode_probe_str(s_stat, e_stat, (uint32_t)sizeof(e_stat), " + pStat.k0 + "u, " + pStat.step + "u);",
    "  jsc_decode_probe_str(s_rmode, e_rmode, (uint32_t)sizeof(e_rmode), " + pRmode.k0 + "u, " + pRmode.step + "u);",
    "  jsc_decode_probe_str(s_tr, e_tr, (uint32_t)sizeof(e_tr), " + pTr.k0 + "u, " + pTr.step + "u);",
    "  FILE *fp = fopen(s_stat, s_rmode);",
    "  if (!fp) { result.unavailable |= JSC_AD_UNAVAILABLE_TRACE; }",
    "  else {",
    "    char line[256];",
    "    int found = 0;",
    "    while (fgets(line, sizeof(line), fp)) {",
    "      if (strncmp(line, s_tr, 10) == 0) {",
    "        char *end = NULL;",
    "        long tpid = strtol(line + 10, &end, 10);",
    "        found = (end != line + 10);",
    "        if (!found) result.unavailable |= JSC_AD_UNAVAILABLE_TRACE;",
    "        else if (tpid != 0) result.signals |= JSC_AD_SIGNAL_TRACER;",
    "        break;",
    "      }",
    "    }",
    "    if (!found || ferror(fp)) result.unavailable |= JSC_AD_UNAVAILABLE_TRACE;",
    "    jsc_memzero(line, sizeof(line));",
    "    fclose(fp);",
    "  }",
    "  jsc_memzero(s_stat, sizeof(s_stat));",
    "  jsc_memzero(s_rmode, sizeof(s_rmode));",
    "  jsc_memzero(s_tr, sizeof(s_tr));",
    "#else",
    "  result.unavailable |= JSC_AD_UNAVAILABLE_TRACE;",
    "#endif",
    "  return result;",
    "}",
    "static JSCEnvObservation jsc_env_probe(void) {",
    "  JSCEnvObservation result = jsc_runtime_tracer_check();",
    "#if defined(__APPLE__)",
    "  static const uint8_t e_dyld[] = {" + pDyld.bytes + "};",
    "  char s_dyld[24];",
    "  jsc_decode_probe_str(s_dyld, e_dyld, (uint32_t)sizeof(e_dyld), " + pDyld.k0 + "u, " + pDyld.step + "u);",
    "  if (getenv(s_dyld) != NULL) result.signals |= JSC_AD_SIGNAL_INSTRUMENTATION;",
    "  jsc_memzero(s_dyld, sizeof(s_dyld));",
    "#elif defined(__linux__) || defined(__ANDROID__)",
    "  static const uint8_t e_ldp[] = {" + pLdp.bytes + "};",
    "  char s_ldp[16];",
    "  jsc_decode_probe_str(s_ldp, e_ldp, (uint32_t)sizeof(e_ldp), " + pLdp.k0 + "u, " + pLdp.step + "u);",
    "  if (getenv(s_ldp) != NULL) result.signals |= JSC_AD_SIGNAL_INSTRUMENTATION;",
    "  jsc_memzero(s_ldp, sizeof(s_ldp));",
    "#endif",
    "  return result;",
    "}",
    "static int jsc_ad_policy_rejects(JSCEnvObservation result) {",
    "  return JSC_AD_POLICY_MODE == 2u && (result.signals != 0u || result.unavailable != 0u);",
    "}",
    "static void jsc_ad_diagnostic(JSCEnvObservation result) {",
    "#if JSC_AD_POLICY_MODE == 1u",
    "  if (getenv(\"JSCLOAK_AD_DIAGNOSTICS\") != NULL && (result.signals != 0u || result.unavailable != 0u)) {",
    "    fprintf(stderr, \"[jscloak:anti-debug] signals=0x%08x unavailable=0x%08x\\n\", result.signals, result.unavailable);",
    "  }",
    "#else",
    "  (void)result;",
    "#endif",
    "}"
  );

  return c.join("\n") + "\n";
}

module.exports = {
  normalizeAntiDebugPolicy,
  classifyAntiDebugObservation,
  evaluateAntiDebugPolicy,
  emitAntiDebugC,
};
