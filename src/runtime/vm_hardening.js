"use strict";

const crypto = require("node:crypto");
const { NameFactory } = require("../ast_obf");

const HARDENING_LEVELS = new Set(["off", "standard", "intense"]);

function normalizeHardeningLevel(level) {
  if (level === undefined || level === null || level === "") return "standard";
  const norm = String(level).trim().toLowerCase();
  if (!HARDENING_LEVELS.has(norm)) {
    throw new Error(`Invalid --vm-hardening level '${level}'. Expected: off, standard, or intense.`);
  }
  return norm;
}

function crc32Buf(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let b = 0; b < 8; b++) {
      const m = (crc & 1) ? 0xffffffff : 0;
      crc = ((crc >>> 1) ^ (0xedb88320 & m)) >>> 0;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function rotl32(v, r) {
  return (((v << r) | (v >>> (32 - r))) >>> 0);
}

function computeTableDigest(invSbox, extraBytes = null) {
  const c1 = crc32Buf(invSbox);
  if (!extraBytes || extraBytes.length === 0) return c1 >>> 0;
  const c2 = crc32Buf(extraBytes);
  return (c1 ^ rotl32(c2, 13)) >>> 0;
}

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function formatCBytes(buf, cols = 24) {
  if (!buf || buf.length === 0) return "  0";
  const lines = [];
  for (let i = 0; i < buf.length; i += cols) {
    lines.push("  " + Array.from(buf.subarray(i, i + cols)).join(","));
  }
  return lines.join(",\n");
}

function emitCrc32C() {
  return `
static uint32_t jsc_rotl32(uint32_t v, uint32_t r) {
  return (v << r) | (v >> (32u - r));
}

static uint32_t jsc_crc32(const uint8_t *p, uint32_t n) {
  uint32_t crc = 0xffffffffu;
  for (uint32_t i = 0; i < n; i++) {
    crc ^= (uint32_t)p[i];
    for (uint32_t b = 0; b < 8u; b++) {
      uint32_t m = 0u - (crc & 1u);
      crc = (crc >> 1) ^ (0xedb88320u & m);
    }
  }
  return crc ^ 0xffffffffu;
}
`;
}

function emitSha256C() {
  return `
static void jsc_sha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
  static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
  };
  uint32_t st[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  uint64_t bitlen = (uint64_t)len * 8ull;
  uint32_t total = ((len + 9u + 63u) / 64u) * 64u;
  uint8_t blk[64];
  uint32_t w[64];
  for (uint32_t off = 0; off < total; off += 64u) {
    for (uint32_t i = 0; i < 64u; i++) {
      uint32_t idx = off + i;
      if (idx < len) blk[i] = data[idx];
      else if (idx == len) blk[i] = 0x80u;
      else if (idx >= total - 8u) {
        uint32_t sh = (uint32_t)((total - 1u - idx) * 8u);
        blk[i] = (uint8_t)((bitlen >> sh) & 0xffu);
      } else {
        blk[i] = 0u;
      }
    }
    for (uint32_t i = 0; i < 16u; i++) {
      w[i] = ((uint32_t)blk[i * 4u] << 24) | ((uint32_t)blk[i * 4u + 1u] << 16) |
             ((uint32_t)blk[i * 4u + 2u] << 8) | (uint32_t)blk[i * 4u + 3u];
    }
    for (uint32_t i = 16u; i < 64u; i++) {
      uint32_t s0 = ((w[i - 15u] >> 7) | (w[i - 15u] << 25)) ^
                    ((w[i - 15u] >> 18) | (w[i - 15u] << 14)) ^ (w[i - 15u] >> 3);
      uint32_t s1 = ((w[i - 2u] >> 17) | (w[i - 2u] << 15)) ^
                    ((w[i - 2u] >> 19) | (w[i - 2u] << 13)) ^ (w[i - 2u] >> 10);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (uint32_t i = 0; i < 64u; i++) {
      uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = h + S1 + ch + K[i] + w[i];
      uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      h = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
  }
  for (uint32_t i = 0; i < 8u; i++) {
    out[i * 4u + 0u] = (uint8_t)((st[i] >> 24) & 0xffu);
    out[i * 4u + 1u] = (uint8_t)((st[i] >> 16) & 0xffu);
    out[i * 4u + 2u] = (uint8_t)((st[i] >> 8) & 0xffu);
    out[i * 4u + 3u] = (uint8_t)(st[i] & 0xffu);
  }
}
`;
}

function mbaZeroExpr(va, vb, variant) {
  switch (variant % 3) {
    case 0:
      return `(((uint32_t)(${va}) ^ (uint32_t)(${vb})) - (((uint32_t)(${va}) | (uint32_t)(${vb})) - ((uint32_t)(${va}) & (uint32_t)(${vb}))))`;
    case 1:
      return `((((uint32_t)(${va}) & (~(uint32_t)(${vb}))) + ((uint32_t)(${va}) & (uint32_t)(${vb}))) - (uint32_t)(${va}))`;
    default:
      return `((((uint32_t)(${va}) ^ (uint32_t)(${vb})) + 2u * ((uint32_t)(${va}) & (uint32_t)(${vb}))) - ((uint32_t)(${va}) + (uint32_t)(${vb})))`;
  }
}

function mbaConst32Expr(val, va, vb, rng, intense = false) {
  const target = val >>> 0;
  const s1 = rng.nextU32() >>> 0;
  const s2 = rng.nextU32() >>> 0;
  const s3 = (target - ((s1 ^ s2) >>> 0)) >>> 0;
  const z1 = mbaZeroExpr(va, vb, rng.int(0, 2));
  const z2 = mbaZeroExpr(vb, va, rng.int(0, 2));
  const z3 = mbaZeroExpr(va, `(${vb} + 1u)`, rng.int(0, 2));
  if (!intense) {
    return `((uint32_t)(((${s1}u ^ ${z1}) ^ (${s2}u + ${z2})) + (${s3}u ^ ${z3})))`;
  }
  const s4 = rng.nextU32() >>> 0;
  const s3a = (s3 ^ s4) >>> 0;
  const z4 = mbaZeroExpr(`(${va} ^ 0x5au)`, `(${vb} ^ 0xa5u)`, rng.int(0, 2));
  return `((uint32_t)((((${s1}u ^ ${z1}) ^ (${s2}u + ${z2})) + (((${s3a}u + ${z3}) ^ (${s4}u ^ ${z4}))))))`;
}

const OPAQUE_MOD3_PRIMES = [11, 19, 23, 31, 43, 47, 59, 67, 71, 79, 83, 103, 107, 127, 131, 139, 151, 163, 167, 179, 191, 199];
const OPAQUE_NR_PAIRS = [
  [13, 2], [17, 3], [29, 2], [37, 2], [41, 3], [53, 2], [61, 2],
  [73, 5], [89, 3], [97, 5], [101, 2], [109, 6], [113, 3], [137, 3],
  [149, 2], [157, 5], [173, 2], [181, 2], [193, 5], [197, 2],
];

function emitOpaquePred(va, vb, truthy, rng) {
  const which = rng.int(0, 3);
  if (which === 0) {
    // Variant 0: For M = 4*k (< 2000), a^2 + 1 === 1 or 2 (mod 4) while 7*b^2 === 0 or 3 (mod 4),
    // holding unconditionally without bitmasks or overflow.
    const m = 4 * rng.int(120, 450);
    const lhs = `((((uint32_t)(${va}) % ${m}u) * ((uint32_t)(${va}) % ${m}u)) + 1u)`;
    const rhs = `(7u * ((uint32_t)(${vb}) % ${m}u) * ((uint32_t)(${vb}) % ${m}u))`;
    return `(${lhs} ${truthy ? "!=" : "=="} ${rhs})`;
  }
  if (which === 1) {
    // Variant 1: For p === 3 (mod 4), -1 is a quadratic non-residue mod p: x^2 + 1 !== 0 (mod p).
    const p = OPAQUE_MOD3_PRIMES[rng.int(0, OPAQUE_MOD3_PRIMES.length - 1)];
    const x = `(((uint32_t)(${va}) ^ (uint32_t)(${vb})) % ${p}u)`;
    return `(((((${x}) * (${x})) + 1u) % ${p}u) ${truthy ? "!=" : "=="} 0u)`;
  }
  if (which === 2) {
    // Variant 2: Known quadratic non-residue c modulo odd prime p: x^2 % p !== c.
    const [p, c] = OPAQUE_NR_PAIRS[rng.int(0, OPAQUE_NR_PAIRS.length - 1)];
    const x = `(((uint32_t)(${va}) + (uint32_t)(${vb})) % ${p}u)`;
    return `(((((${x}) * (${x})) % ${p}u) ${truthy ? "!=" : "=="} ${c}u))`;
  }
  // Variant 3: Three consecutive integers x*(x+1)*(x+2) are always divisible by 6 (64-bit safe).
  const k = 6 * rng.int(110, 320);
  const x = `((uint64_t)(((uint32_t)(${va}) ^ (uint32_t)(${vb})) % ${k}u))`;
  return `((((${x}) * ((${x}) + 1ULL) * ((${x}) + 2ULL)) % 6ULL) ${truthy ? "==" : "!="} 0ULL)`;
}

function encryptEnvelopeBlob(rawBuf, key32, rng, extraHeaderBytes = null) {
  const magic = (rng.nextU32() | 0x01010101) >>> 0;
  const crc = crc32Buf(rawBuf);
  const salt = rng.nextU32() >>> 0;
  const extraLen = extraHeaderBytes ? extraHeaderBytes.length : 0;

  const plain = Buffer.allocUnsafe(16 + extraLen + rawBuf.length);
  plain.writeUInt32LE(magic, 0);
  plain.writeUInt32LE(crc, 4);
  plain.writeUInt32LE(rawBuf.length >>> 0, 8);
  plain.writeUInt32LE(salt, 12);
  if (extraLen > 0) extraHeaderBytes.copy(plain, 16);
  rawBuf.copy(plain, 16 + extraLen);

  const perm = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(perm);
  const sbox = Buffer.from(perm);
  const invSbox = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) invSbox[sbox[i]] = i;

  const enc = Buffer.allocUnsafe(plain.length);
  let prev = (key32[0] ^ key32[7] ^ key32[15] ^ key32[31]) & 0xff;
  for (let i = 0; i < plain.length; i++) {
    const sub = sbox[plain[i]];
    const c = (sub ^ key32[i & 31] ^ prev) & 0xff;
    enc[i] = c;
    prev = c;
  }

  return {
    enc,
    invSbox,
    magic,
    crc,
    rawLen: rawBuf.length >>> 0,
    salt,
  };
}

function buildMasterKeyMaterial(rng, externalProof, tblDigest, expectedProbe = 0) {
  const shareA = Buffer.alloc(32);
  const shareB = Buffer.alloc(32);
  const seed = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    shareA[i] = rng.int(1, 255);
    shareB[i] = rng.int(1, 255);
    seed[i] = shareA[i] ^ shareB[i];
  }

  const proof =
    Buffer.isBuffer(externalProof) && externalProof.length === 32
      ? externalProof
      : Buffer.alloc(32);

  const kdfIn = Buffer.allocUnsafe(72);
  seed.copy(kdfIn, 0);
  proof.copy(kdfIn, 32);
  kdfIn.writeUInt32LE(tblDigest >>> 0, 64);
  kdfIn.writeUInt32LE(expectedProbe >>> 0, 68);
  const masterKey = sha256Buf(kdfIn);

  return { shareA, shareB, masterKey, proof };
}

function emitShareAReconstructC(shareA, va, vb, rng, intense) {
  const lines = [];
  for (let i = 0; i < 8; i++) {
    const w = shareA.readUInt32LE(i * 4);
    const expr = mbaConst32Expr(w, va, vb, rng, intense);
    lines.push(
      `  { uint32_t _w = ${expr}; kdf_in[${i * 4}]=_w&0xffu; kdf_in[${i * 4 + 1}]=(_w>>8)&0xffu; kdf_in[${i * 4 + 2}]=(_w>>16)&0xffu; kdf_in[${i * 4 + 3}]=(_w>>24)&0xffu; }`
    );
  }
  return lines.join("\n");
}

function createWasmImportMap(rng) {
  const nf = new NameFactory(rng);
  const keys = [
    "h_c_prim",
    "h_c_num",
    "h_c_str",
    "h_c_bigint",
    "h_const",
    "h_new_env",
    "h_get_slot",
    "h_set_slot",
    "h_global",
    "h_arr",
    "h_obj",
    "h_prop",
    "h_regex",
    "h_un",
    "h_bin",
    "h_truthy",
    "h_call",
    "h_closure",
    "h_forin",
    "h_err_take",
    "h_err_set",
  ];
  const map = {};
  for (const k of keys) {
    map[k] = nf.fresh("_w");
  }
  return map;
}

function buildDispatchPlan(opcodeNames, opcodes, rng, level) {
  const intense = level === "intense";
  const trapCount = intense ? 12 : 8;
  const runSalt = rng.int(1, 254);

  const slotPool = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(slotPool);

  const slotEntries = new Array(256);
  const opPrimarySlot = {};
  const cloneOpcodes = new Set(
    intense
      ? ["CONST", "GET_LOC", "SET_LOC", "ADD", "JMP", "JMP_FALSE", "CALL", "CALL_METHOD", "GET_PROP", "SET_PROP", "RET"]
      : []
  );

  let cursor = 0;
  for (const opName of opcodeNames) {
    const slot = slotPool[cursor++];
    opPrimarySlot[opName] = slot;
    slotEntries[slot] = { kind: "op", opName, cloneIdx: 0 };
  }

  const opCloneSlots = {};
  for (const opName of cloneOpcodes) {
    if (cursor < 256 - trapCount) {
      const slot = slotPool[cursor++];
      opCloneSlots[opName] = slot;
      slotEntries[slot] = { kind: "op", opName, cloneIdx: 1 };
    }
  }

  let trapSeq = 0;
  while (cursor < 256) {
    const slot = slotPool[cursor++];
    slotEntries[slot] = { kind: "trap", trapIdx: trapSeq % trapCount };
    trapSeq++;
  }

  // dispMap maps runtime encoded byte idx -> slot in dispatch_tbl[256]
  const dispMap = Buffer.alloc(256);
  const usedTrapSlots = [];
  for (let i = 0; i < 256; i++) {
    if (slotEntries[i].kind === "trap") usedTrapSlots.push(i);
  }
  for (let b = 0; b < 256; b++) {
    const opName = opcodes.byteToName[b];
    if (opName) {
      const useClone = intense && opCloneSlots[opName] !== undefined && rng.int(0, 1) === 1;
      dispMap[b] = useClone ? opCloneSlots[opName] : opPrimarySlot[opName];
    } else {
      dispMap[b] = usedTrapSlots[rng.int(0, usedTrapSlots.length - 1)];
    }
  }

  // Generate randomized 32-bit state IDs for the flattened dispatcher
  const stateNames = [
    "S_CHECK",
    "S_FETCH",
    "S_DISP",
    "S_UNWIND",
    "S_RET",
    "S_ERR",
    "S_TRAP",
  ];
  const decoyCount = intense ? 5 : 2;
  for (let i = 0; i < decoyCount; i++) stateNames.push(`S_DECOY_${i}`);

  const usedIds = new Set();
  const stateIds = {};
  for (const name of stateNames) {
    let id;
    do {
      id = (rng.nextU32() | 1) >>> 0;
    } while (usedIds.has(id) || id === 0);
    usedIds.add(id);
    stateIds[name] = id;
  }

  return {
    level,
    intense,
    trapCount,
    runSalt,
    slotEntries,
    dispMap,
    stateIds,
    decoyCount,
  };
}

function emitAntiDebugC(antiDebug, isWasm, rng = null) {
  if (!antiDebug || isWasm) {
    return `
static uint32_t jsc_env_probe(void) {
  return 0u;
}
static uint32_t jsc_runtime_tracer_check(void) {
  return 0u;
}
`;
  }
  let state = 0x9e3779b9;
  const pickByte = (lo, hi) => {
    if (rng && typeof rng.int === "function") return rng.int(lo, hi);
    state = (Math.imul(state ^ (state >>> 15), 0x85ebca6b) + 0xc2b2ae35) >>> 0;
    return lo + (state % (hi - lo + 1));
  };
  const makeProbe = (str) => {
    const k0 = pickByte(19, 239) & 0xff;
    const step = (pickByte(3, 29) | 1) & 0xff;
    const raw = Buffer.concat([Buffer.from(str, "ascii"), Buffer.from([0])]);
    const enc = Array.from(raw, (b, i) => (b ^ ((k0 + i * step) & 0xff)) & 0xff);
    return { k0, step, bytes: enc.join(",") };
  };
  const pDyld = makeProbe("DYLD_INSERT_LIBRARIES");
  const pLdp = makeProbe("LD_PRELOAD");
  const pStat = makeProbe("/proc/self/status");
  const pRmode = makeProbe("r");
  const pTr = makeProbe("TracerPid:");

  return `
#if defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#include <unistd.h>
#endif

static volatile uint32_t jsc_ad_anchor = 0u;

static void jsc_decode_probe_str(char *dst, const uint8_t *src, uint32_t n, uint8_t k0, uint8_t step) {
  uint8_t dyn = (uint8_t)(k0 ^ (uint8_t)(jsc_ad_anchor & 0xffu));
  volatile const uint8_t *vsrc = (volatile const uint8_t *)src;
  volatile char *vdst = (volatile char *)dst;
  for (uint32_t i = 0u; i < n; i++) {
    uint8_t dec = (uint8_t)(vsrc[i] ^ (uint8_t)(dyn + (uint8_t)(i * step)));
    vdst[i] = (char)dec;
  }
}

static uint32_t jsc_runtime_tracer_check(void) {
  uint32_t mask = 0u;
#if defined(_WIN32)
  if (IsDebuggerPresent()) mask |= 0x41a3u;
#elif defined(__APPLE__)
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };
  struct kinfo_proc info;
  size_t sz = sizeof(info);
  memset(&info, 0, sizeof(info));
  if (sysctl(mib, 4, &info, &sz, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0) {
    mask |= 0x41a3u;
  }
#else
  static const uint8_t e_stat[] = {${pStat.bytes}};
  static const uint8_t e_rmode[] = {${pRmode.bytes}};
  static const uint8_t e_tr[] = {${pTr.bytes}};
  char s_stat[24], s_rmode[4], s_tr[16];
  jsc_decode_probe_str(s_stat, e_stat, (uint32_t)sizeof(e_stat), ${pStat.k0}u, ${pStat.step}u);
  jsc_decode_probe_str(s_rmode, e_rmode, (uint32_t)sizeof(e_rmode), ${pRmode.k0}u, ${pRmode.step}u);
  jsc_decode_probe_str(s_tr, e_tr, (uint32_t)sizeof(e_tr), ${pTr.k0}u, ${pTr.step}u);
  FILE *fp = fopen(s_stat, s_rmode);
  if (fp) {
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
      if (strncmp(line, s_tr, 10) == 0) {
        long tpid = strtol(line + 10, NULL, 10);
        if (tpid != 0) mask |= 0x41a3u;
        break;
      }
    }
    jsc_memzero(line, sizeof(line));
    fclose(fp);
  }
  jsc_memzero(s_stat, sizeof(s_stat));
  jsc_memzero(s_rmode, sizeof(s_rmode));
  jsc_memzero(s_tr, sizeof(s_tr));
#endif
  return mask;
}

static uint32_t jsc_env_probe(void) {
  volatile uint32_t mask = jsc_runtime_tracer_check();
#if defined(_WIN32)
  /* IsDebuggerPresent covered by jsc_runtime_tracer_check */
#elif defined(__APPLE__)
  static const uint8_t e_dyld[] = {${pDyld.bytes}};
  char s_dyld[24];
  jsc_decode_probe_str(s_dyld, e_dyld, (uint32_t)sizeof(e_dyld), ${pDyld.k0}u, ${pDyld.step}u);
  if (getenv(s_dyld) != NULL) mask |= 0x2081u;
  jsc_memzero(s_dyld, sizeof(s_dyld));
#else
  static const uint8_t e_ldp[] = {${pLdp.bytes}};
  char s_ldp[16];
  jsc_decode_probe_str(s_ldp, e_ldp, (uint32_t)sizeof(e_ldp), ${pLdp.k0}u, ${pLdp.step}u);
  if (getenv(s_ldp) != NULL) mask |= 0x2081u;
  jsc_memzero(s_ldp, sizeof(s_ldp));
#endif
  return mask;
}
`;
}

module.exports = {
  normalizeHardeningLevel,
  crc32Buf,
  rotl32,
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
  emitShareAReconstructC,
  createWasmImportMap,
  buildDispatchPlan,
  emitAntiDebugC,
};
