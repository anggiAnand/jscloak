"use strict";

const crypto = require("node:crypto");
const zlib = require("node:zlib");
const {
  NameFactory,
  renameModuleAST,
  encryptModuleConstants,
  flattenModuleControlFlow,
} = require("./ast_obf");
const { CLOAK_MARKER } = require("./bundler");
const { buildJsVmSource } = require("./runtime/vm_fallback");
const { buildWasmBridgeSource } = require("./runtime/vm_wasm_tpl");
const { buildMinimalCryptoLoader } = require("./runtime/minimal_crypto_loader");
const { buildPortableMinimalCryptoLoader } = require("./runtime/minimal_crypto_loader_portable");
const { parseVmImage, getVmFusedOpcodeNames } = require("./vm_image");

function makeCipherParams(rng) {
  const key = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) key[i] = rng.int(0, 255);
  const perm = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(perm);
  const sbox = Buffer.from(perm);
  const inv = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) inv[sbox[i]] = i;
  return { key, sbox, inv };
}

function ctrStream(key, len) {
  const out = Buffer.allocUnsafe(len);
  let pos = 0;
  let ctr = 0;
  while (pos < len) {
    const ctrBuf = Buffer.allocUnsafe(4);
    ctrBuf.writeUInt32LE(ctr >>> 0, 0);
    const blk = crypto.createHash("sha256").update(key).update(ctrBuf).digest();
    const copyLen = Math.min(blk.length, len - pos);
    blk.copy(out, pos, 0, copyLen);
    pos += copyLen;
    ctr++;
  }
  return out;
}

function encryptPayload(rawBuf, key, sbox) {
  if (!Buffer.isBuffer(rawBuf) || rawBuf.length > MAX_DECOMPRESSED_PAYLOAD_BYTES) {
    throw new Error("E0");
  }
  const comp = zlib.deflateSync(rawBuf, { level: 9 });
  if (comp.length > MAX_DECOMPRESSED_PAYLOAD_BYTES) throw new Error("E0");
  const sub = Buffer.allocUnsafe(comp.length);
  for (let i = 0; i < comp.length; i++) sub[i] = sbox[comp[i]];
  const stream = ctrStream(key, sub.length);
  const xored = Buffer.allocUnsafe(sub.length);
  for (let i = 0; i < sub.length; i++) xored[i] = sub[i] ^ stream[i];
  return xored.toString("base64").split("").reverse().join("");
}

const MAX_DECOMPRESSED_PAYLOAD_BYTES = 64 * 1024 * 1024;
const MAX_ENCODED_PAYLOAD_CHARS = 96 * 1024 * 1024;

function decryptPayload(encoded, key, inverseSbox, maxOutputBytes = MAX_DECOMPRESSED_PAYLOAD_BYTES) {
  try {
    if (
      typeof encoded !== "string" ||
      encoded.length > MAX_ENCODED_PAYLOAD_CHARS ||
      !Buffer.isBuffer(key) ||
      key.length !== 32 ||
      !Buffer.isBuffer(inverseSbox) ||
      inverseSbox.length !== 256 ||
      !Number.isSafeInteger(maxOutputBytes) ||
      maxOutputBytes < 1 ||
      maxOutputBytes > MAX_DECOMPRESSED_PAYLOAD_BYTES
    ) {
      throw new Error("E0");
    }
    const reversed = encoded.split("").reverse().join("");
    const cipher = Buffer.from(reversed, "base64");
    if (cipher.length > MAX_DECOMPRESSED_PAYLOAD_BYTES) throw new Error("E0");
    const stream = ctrStream(key, cipher.length);
    const substituted = Buffer.allocUnsafe(cipher.length);
    for (let i = 0; i < cipher.length; i++) {
      substituted[i] = inverseSbox[cipher[i] ^ stream[i]];
    }
    return zlib.inflateSync(substituted, { maxOutputLength: maxOutputBytes });
  } catch (_) {
    throw new Error("E0");
  }
}

function chunkString(str, width = 100) {
  if (!str) return '""';
  const lines = [];
  for (let i = 0; i < str.length; i += width) {
    lines.push("  " + JSON.stringify(str.slice(i, i + width)));
  }
  return "(\n" + lines.join(" +\n") + "\n)";
}

function createBundleMeta(params) {
  const {
    entryId,
    modules,
    profile = "native",
    preset = "standard",
    nativeOnly = profile === "native",
    target = null,
    keyEnv = null,
    hasPrecheck = false,
    vmCapabilities = null,
    rng,
  } = params;

  const metaObj = {
    entryId,
    preset: String(preset),
    profile: String(profile),
    nativeOnly: Boolean(nativeOnly),
    target: target || null,
    vmCapabilities: vmCapabilities ? {
      architecture: String(vmCapabilities.architecture),
      imageFormat: String(vmCapabilities.imageFormat),
      imageFormatVersion: Number(vmCapabilities.imageFormatVersion),
      instructionSchema: String(vmCapabilities.instructionSchema),
      operandEncoding: String(vmCapabilities.operandEncoding),
      supportedBackends: Array.isArray(vmCapabilities.supportedBackends)
        ? vmCapabilities.supportedBackends.map(String)
        : [],
    } : null,
    hasKeyCheck: Boolean(keyEnv),
    keyEnv: keyEnv || null,
    hasPrecheck: Boolean(hasPrecheck),
    modules: modules.map((m) => ({
      id: m.id,
      vmEntryFnId: m.vmEntryFnId,
      isJson: Boolean(m.isJson),
    })),
  };

  const cMeta = makeCipherParams(rng);
  const encMeta = encryptPayload(
    Buffer.from(JSON.stringify(metaObj), "utf8"),
    cMeta.key,
    cMeta.sbox
  );
  const metaDigest = crypto
    .createHash("sha256")
    .update(encMeta, "utf8")
    .update("|", "ascii")
    .update(cMeta.key.toString("base64"), "ascii")
    .update("|", "ascii")
    .update(cMeta.inv.toString("base64"), "ascii")
    .digest();

  return { metaObj, cMeta, encMeta, metaDigest };
}

function buildExternalProof({ metaDigest, keySecret = null, precheckExpected = null }) {
  const ukh =
    keySecret !== null && keySecret !== undefined
      ? crypto.createHash("sha256").update("jsc_uk:" + String(keySecret), "utf8").digest()
      : Buffer.alloc(32);
  const pch =
    precheckExpected !== null && precheckExpected !== undefined
      ? crypto.createHash("sha256").update("jsc_pc:" + String(precheckExpected), "utf8").digest()
      : Buffer.alloc(32);
  const dom = Buffer.from("jsc_proof_v1", "ascii");
  const externalProof = crypto
    .createHash("sha256")
    .update(metaDigest)
    .update(ukh)
    .update(pch)
    .update(dom)
    .digest();
  return { ukh, pch, externalProof };
}

function obfuscateLauncherSnippet(code, filename, rng, factory, preserveNames, opts) {
  let out = code;
  if (opts.enableRename) {
    out = renameModuleAST(out, filename, rng, factory, new Set(preserveNames));
  }
  let skipFlat = new Set();
  if (opts.enableConstEnc) {
    const res = encryptModuleConstants(out, filename, rng, factory);
    out = res.source;
    skipFlat = res.skipFnNames;
  }
  if (opts.enableFlatten) {
    out = flattenModuleControlFlow(out, filename, rng, factory, skipFlat);
  }
  return out;
}

function assertCompleteVmPackageInputs(modules, vmResult, entryId) {
  const errors = [];
  if (!Array.isArray(modules) || modules.length === 0) {
    errors.push("<bundle> — VM package must contain at least one module");
  }
  if (!vmResult || !Buffer.isBuffer(vmResult.vmImage) || vmResult.vmImage.length < 8) {
    errors.push("<bundle> — VM package is missing a serialized VM image");
  }
  if (!vmResult || !Number.isSafeInteger(vmResult.numFunctions) || vmResult.numFunctions < 1) {
    errors.push("<bundle> — VM package has no valid function table");
  }
  if (!vmResult || !Array.isArray(vmResult.vmModules)) {
    errors.push("<bundle> — VM compiler did not provide its fully-virtualized module list");
  }

  let parsedImage = null;
  if (vmResult && Buffer.isBuffer(vmResult.vmImage) && vmResult.vmImage.length >= 8) {
    try {
      parsedImage = parseVmImage(vmResult.vmImage, vmResult.opcodes);
    } catch {
      errors.push("<bundle> — serialized VM image failed structural and bytecode validation");
    }
  }
  if (parsedImage && Number.isSafeInteger(vmResult.numFunctions) &&
      parsedImage.functionCount !== vmResult.numFunctions) {
    errors.push("<bundle> — compiler function count does not match the serialized VM image");
  }

  if (Array.isArray(modules) && vmResult && Array.isArray(vmResult.vmModules)) {
    const expectedIds = new Set();
    const compiledIds = new Set(vmResult.vmModules);
    if (compiledIds.size !== vmResult.vmModules.length) {
      errors.push("<bundle> — VM compiler returned duplicate module identifiers");
    }
    for (const mod of modules) {
      const file = mod.relPath || mod.filePath || ("module#" + String(mod.id));
      if (!Number.isSafeInteger(mod.id) || expectedIds.has(mod.id)) {
        errors.push(file + " — module identifier is invalid or duplicated");
      }
      expectedIds.add(mod.id);
      if (!Number.isSafeInteger(mod.vmEntryFnId) || mod.vmEntryFnId < 0 ||
          !parsedImage || mod.vmEntryFnId >= parsedImage.functionCount) {
        errors.push(file + " — module does not reference a valid serialized VM function entry");
      }
      if (!compiledIds.has(mod.id)) {
        errors.push(file + " — module is absent from the compiler's fully-virtualized module list");
      }
      if (mod.patchedSource != null || mod.obfuscatedSource != null || mod.astSources != null) {
        errors.push(file + " — residual executable JavaScript is present in VM package input");
      }
    }
    for (const id of compiledIds) {
      if (!expectedIds.has(id)) errors.push("module#" + String(id) + " — compiler reported an unknown VM module");
    }
    if (!expectedIds.has(entryId)) {
      errors.push("<bundle> — entry module does not exist in the packaged module table");
    }
  }

  if (errors.length > 0) {
    throw new Error("VM package invariant failed:\n" + errors.map((item) => " - " + item).join("\n"));
  }
}

function buildStandardBundleStub(params) {
  const {
    entryId,
    modules,
    vmResult,
    nativeResult,
    wasmResult,
    rng,
    factory = new NameFactory(rng),
    profile = "native",
    antiDebugPolicy = "off",
    bundleMeta = null,
    proofBundle = null,
    precheckLowered = null,
    keyEnv = null,
    enableRename = true,
    enableConstEnc = true,
    enableFlatten = true,
    debugTelemetry = false,
  } = params;

  const nativeOnly = profile === "native";
  const astOnly = profile === "ast";
  if (!astOnly) assertCompleteVmPackageInputs(modules, vmResult, entryId);
  const observationBypassNotice = !nativeOnly && antiDebugPolicy === "observe"
    ? `  if (!_vmExec) {
    try { process.stderr.write("[jscloak] Notice: anti-debug observation is native-tier only; this portable execution path is not observed.\\n"); } catch (_) {}
  }
`
    : "";

  if (nativeOnly) {
    if (!nativeResult) throw new Error("native profile requires a compiled .node binary");
    const nonVm = modules.filter((m) => m.vmEntryFnId === null);
    if (nonVm.length > 0) {
      throw new Error(
        `The native profile requires all modules to compile into the native VM; ` +
          `uncompilable module(s): ${nonVm.map((m) => m.relPath).join(", ")}`
      );
    }
  }

  const nf = factory;
  const vCtr = nf.fresh("_c");
  const vDec = nf.fresh("_d");
  const vRun = nf.fresh("_R");
  const vReq = nf.fresh("_q");
  const vLoad = nf.fresh("_Ln");
  const vJsVm = nf.fresh("_Jv");
  const vWasmVm = nf.fresh("_Wv");
  const vPrecheckFn = nf.fresh("_Pc");
  const vGuard = nf.fresh("_Gs");

  const meta =
    bundleMeta ||
    createBundleMeta({
      entryId,
      modules,
      profile,
      nativeOnly,
      target: nativeResult ? [nativeResult.platform, nativeResult.arch] : null,
      keyEnv,
      hasPrecheck: Boolean(precheckLowered),
      rng,
    });

  const cMeta = meta.cMeta;
  const encMeta = meta.encMeta;
  const hasKeyCheck = Boolean(meta.metaObj.hasKeyCheck);
  const hasPrecheck = Boolean(meta.metaObj.hasPrecheck);

  let encNode = "";
  let cNode = { key: Buffer.alloc(0), inv: Buffer.alloc(0) };
  if (nativeResult && nativeResult.nodeBytes) {
    cNode = makeCipherParams(rng);
    encNode = encryptPayload(nativeResult.nodeBytes, cNode.key, cNode.sbox);
  }

  let encWasm = "";
  let cWasm = { key: Buffer.alloc(0), inv: Buffer.alloc(0) };
  if (!nativeOnly && wasmResult && wasmResult.wasmBytes) {
    cWasm = makeCipherParams(rng);
    encWasm = encryptPayload(wasmResult.wasmBytes, cWasm.key, cWasm.sbox);
  }

  let encFallback = "";
  let cFb = { key: Buffer.alloc(0), inv: Buffer.alloc(0) };
  if (!nativeOnly) {
    let fbObj;
    if (astOnly) {
      const astSources = {};
      for (const m of modules) {
        astSources[m.id] = m.obfuscatedSource || m.renamedSource || m.loweredSource;
      }
      fbObj = { astSources };
    } else {
      fbObj = {
        vmImageB64: vmResult.vmImage.toString("base64"),
      };
    }
    cFb = makeCipherParams(rng);
    let fbKey = cFb.key;
    if (proofBundle && (hasKeyCheck || hasPrecheck)) {
      fbKey = crypto
        .createHash("sha256")
        .update(cFb.key)
        .update(proofBundle.ukh)
        .update(proofBundle.pch)
        .digest();
    }
    encFallback = encryptPayload(Buffer.from(JSON.stringify(fbObj), "utf8"), fbKey, cFb.sbox);
  }

  let precheckSnippet = "";
  if (precheckLowered) {
    const rawPrecheck = `
function ${vPrecheckFn}() {
  var module = { exports: {} }, exports = module.exports;
  ${precheckLowered}
  var _e = module.exports;
  if (_e && typeof _e === "object" && Object.prototype.hasOwnProperty.call(_e, "default") && Object.keys(_e).length === 1) {
    _e = _e.default;
  }
  return typeof _e === "function" ? _e() : _e;
}
`;
    precheckSnippet = obfuscateLauncherSnippet(
      rawPrecheck,
      "__jsc_precheck.js",
      rng,
      nf,
      [vPrecheckFn],
      { enableRename, enableConstEnc, enableFlatten }
    );
  }

  let wasmBridgeCode = "";
  if (encWasm) {
    const rawBridge = buildWasmBridgeSource(vWasmVm, wasmResult ? wasmResult.importMap : null);
    wasmBridgeCode = obfuscateLauncherSnippet(
      rawBridge,
      "__jsc_wasm_bridge.js",
      rng,
      nf,
      [vWasmVm],
      { enableRename, enableConstEnc, enableFlatten: false }
    );
  }

  const fbDeclarations = nativeOnly
    ? ""
    : `
var _D_W = ${chunkString(encWasm)};
var _K_W = Buffer.from(${JSON.stringify(cWasm.key.toString("base64"))}, "base64");
var _I_W = Buffer.from(${JSON.stringify(cWasm.inv.toString("base64"))}, "base64");

var _D_F = ${chunkString(encFallback)};
var _K_F = Buffer.from(${JSON.stringify(cFb.key.toString("base64"))}, "base64");
var _I_F = Buffer.from(${JSON.stringify(cFb.inv.toString("base64"))}, "base64");
`;

  const failHookDecl = debugTelemetry
    ? `function _failHook(why) {
    if (typeof process !== "undefined" && process.env && process.env.JSCLOAK_DEBUG === "1") {
      try { process.stderr.write("[jscloak:telemetry] hook-reject:" + why + "\\n"); } catch (_) {}
    }
    throw new Error("E0");
  }`
    : `function _failHook() { throw new Error("E0"); }`;
  const fh = (tag) => (debugTelemetry ? `_failHook(${JSON.stringify(tag)})` : "_failHook()");
  const fhKey = debugTelemetry ? `_failHook(key)` : "_failHook()";

  const vmRuntimeHelpers = nativeOnly
    ? precheckSnippet
    : `
${precheckSnippet}
${wasmBridgeCode}
${vmResult && vmResult.numFunctions > 0 ? buildJsVmSource(vmResult.opcodes, vJsVm, { fusedOpcodeNames: getVmFusedOpcodeNames(vmResult.vmImage, vmResult.opcodes) }) : ""}
`;

  const buildProofBlock = `
  var _mDig = _cr.createHash("sha256").update(_D_M, "utf8").update("|", "ascii").update(_K_M.toString("base64"), "ascii").update("|", "ascii").update(_I_M.toString("base64"), "ascii").digest();
  var _ukh = Buffer.alloc(32);
  if (_meta.hasKeyCheck) {
    var _kv = process.env[_meta.keyEnv || "JSCLOAK_KEY"];
    _ukh = (_kv !== undefined) ? _cr.createHash("sha256").update("jsc_uk:" + String(_kv), "utf8").digest() : _cr.randomBytes(32);
  }
  var _pch = Buffer.alloc(32);
  if (_meta.hasPrecheck) {
    if (typeof ${vPrecheckFn} === "function") {
      try {
        var _pv = ${vPrecheckFn}();
        _pch = _cr.createHash("sha256").update("jsc_pc:" + String(_pv), "utf8").digest();
      } catch (_pce) {
        _pch = _cr.randomBytes(32);
      }
    } else {
      _pch = _cr.randomBytes(32);
    }
  }
  var _atBad = 0;
  ${vGuard}();
  try {
    var _fStr = Function.prototype.toString;
    if (_fStr.call(process.dlopen).indexOf("[native code]") < 0) _atBad |= 1;
    if (_fStr.call(_fStr).indexOf("[native code]") < 0) _atBad |= 2;
    if (typeof WebAssembly === "object" && _fStr.call(WebAssembly.Instance).indexOf("[native code]") < 0) _atBad |= 4;
    if (_fStr.call(Proxy).indexOf("[native code]") < 0) _atBad |= 16;
  } catch (_atErr) {
    _atBad |= 8;
  }
  var _proof = (_atBad === 0)
    ? _cr.createHash("sha256").update(_mDig).update(_ukh).update(_pch).update(Buffer.from("jsc_proof_v1", "ascii")).digest()
    : _cr.randomBytes(32);
`;

  const nativeLoaderFn = `
var ${vLoad} = (function() {
  var _q = [];
  var _hooked = false;
  function _sched(_d, _f) {
    _q.push([_d, _f]);
    if (!_hooked) {
      _hooked = true;
      process.once("exit", function() {
        for (var _k = 0; _k < _q.length; _k++) {
          var _it = _q[_k];
          try { if (_it[1] && _fs.existsSync(_it[1])) _fs.unlinkSync(_it[1]); } catch (_) {}
          try { if (_it[0] && _fs.existsSync(_it[0])) _fs.rmdirSync(_it[0]); } catch (_) {}
        }
      });
    }
  }
  function _cancel(_d, _f) {
    for (var _k = _q.length - 1; _k >= 0; _k--) {
      if (_q[_k][1] === _f && _q[_k][0] === _d) _q.splice(_k, 1);
    }
  }
  return function(_nodeBytes, _hgObj, _proofBuf) {
    var _sDir;
    try { _sDir = _fs.mkdtempSync(_path.join(_os.tmpdir(), ".jsc_")); }
    catch (_mkErr) { return null; }
    var _sFile = _path.join(_sDir, "m.node");
    var _dlOk = false;
    _sched(_sDir, _sFile);
    try {
      _fs.writeFileSync(_sFile, _nodeBytes, { mode: 0o600, flag: "wx" });
      var _addon = { exports: {} };
      try {
        process.dlopen(_addon, _sFile);
        _dlOk = true;
      } finally {
        if (process.platform !== "win32" || !_dlOk) {
          var _okRm = true;
          try { if (_fs.existsSync(_sFile)) _fs.unlinkSync(_sFile); } catch (_ue) { _okRm = false; }
          try { if (_fs.existsSync(_sDir)) _fs.rmdirSync(_sDir); } catch (_de) { _okRm = false; }
          if (_okRm) _cancel(_sDir, _sFile);
        }
      }
      ${vGuard}();
      return _addon.exports(_hgObj, _proofBuf);
    } catch (_err) {
      if (process.platform !== "win32" || !_dlOk) {
        var _okRm2 = true;
        try { if (_fs.existsSync(_sFile)) _fs.unlinkSync(_sFile); } catch (_u2) { _okRm2 = false; }
        try { if (_fs.existsSync(_sDir)) _fs.rmdirSync(_sDir); } catch (_d2) { _okRm2 = false; }
        if (_okRm2) _cancel(_sDir, _sFile);
      }
      if (!_dlOk) return null;
      throw _err;
    }
  };
})();
`;

  const runBody = nativeOnly
    ? `
${nativeLoaderFn}
function ${vRun}() {
  var _meta = JSON.parse(${vDec}(_D_M, _K_M, _I_M).toString("utf8"));
  if (process.env.JSCLOAK_FALLBACK === "1" || process.env.JSCLOAK_FORCE_WASM === "1") {
    throw new Error("E0");
  }
  var _cur = [process.platform, process.arch];
  if (!_meta.target || _meta.target[0] !== _cur[0] || _meta.target[1] !== _cur[1]) {
    throw new Error("E0");
  }
${buildProofBlock}
  var _vmExec = ${vLoad}(${vDec}(_D_N, _K_N, _I_N), { require: require, process: process, Buffer: Buffer, console: console, __jsc_vm: null }, _proof);
  if (typeof _vmExec !== "function") throw new Error("E0");

  var _modMap = {};
  for (var _i = 0; _i < _meta.modules.length; _i++) {
    _modMap[_meta.modules[_i].id] = _meta.modules[_i];
  }
  var _cache = {};
  function ${vReq}(_id) {
    if (Object.prototype.hasOwnProperty.call(_cache, _id)) return _cache[_id].exports;
    var _rec = _modMap[_id];
    if (!_rec) throw new Error("E0");
    var _m = (_id === _meta.entryId) ? module : { exports: {}, id: String(_id), filename: __filename, loaded: false };
    _cache[_id] = _m;
    _vmExec(_rec.vmEntryFnId, _m.exports, [_m.exports, ${vReq}, _m, __filename, __dirname]);
    _m.loaded = true;
    return _m.exports;
  }
  return ${vReq}(_meta.entryId);
}
`
    : astOnly
    ? `
function ${vRun}() {
  var _meta = JSON.parse(${vDec}(_D_M, _K_M, _I_M).toString("utf8"));
${buildProofBlock}
  var _astFb = JSON.parse(${vDec}(_D_F, _K_F, _I_F).toString("utf8"));
  if (!_astFb || !_astFb.astSources || typeof _astFb.astSources !== "object") throw new Error("E0");
  var _modMap = {};
  for (var _i = 0; _i < _meta.modules.length; _i++) {
    _modMap[_meta.modules[_i].id] = _meta.modules[_i];
  }
  var _cache = {};
  function ${vReq}(_id) {
    if (Object.prototype.hasOwnProperty.call(_cache, _id)) return _cache[_id].exports;
    if (!_modMap[_id]) throw new Error("E0");
    var _m = (_id === _meta.entryId) ? module : { exports: {}, id: String(_id), filename: __filename, loaded: false };
    _cache[_id] = _m;
    var _code = _astFb.astSources[String(_id)];
    if (typeof _code !== "string") throw new Error("E0");
    var _fn = new Function("exports", "__jsc_req", "module", "__filename", "__dirname", "__jsc_vm", _code);
    _fn(_m.exports, ${vReq}, _m, __filename, __dirname, null);
    _m.loaded = true;
    return _m.exports;
  }
  return ${vReq}(_meta.entryId);
}
`
    : `
${nativeLoaderFn}
function ${vRun}() {
  var _meta = JSON.parse(${vDec}(_D_M, _K_M, _I_M).toString("utf8"));
${buildProofBlock}
  var _vmExec = null;
  var _fbObj = null;
  function _getFb() {
    if (_fbObj === null) {
      var _fk = (_atBad !== 0)
        ? _cr.randomBytes(32)
        : (_meta.hasKeyCheck || _meta.hasPrecheck)
        ? _cr.createHash("sha256").update(_K_F).update(_ukh).update(_pch).digest()
        : _K_F;
      _fbObj = JSON.parse(${vDec}(_D_F, _fk, _I_F).toString("utf8"));
    }
    return _fbObj;
  }

  var _hg = { require: require, process: process, Buffer: Buffer, console: console };
  var _skipNative = process.env.JSCLOAK_FALLBACK === "1" || process.env.JSCLOAK_FORCE_WASM === "1";

  if (!_skipNative && _D_N && _meta.target && _meta.target[0] === process.platform && _meta.target[1] === process.arch) {
    _vmExec = ${vLoad}(${vDec}(_D_N, _K_N, _I_N), _hg, _proof);
  }

${observationBypassNotice}
  if (!_vmExec && process.env.JSCLOAK_FALLBACK !== "1" && _D_W && typeof WebAssembly === "object") {
    var _wasmBytes = ${vDec}(_D_W, _K_W, _I_W);
    _vmExec = ${vWasmVm}(_wasmBytes, _hg, _proof);
  }

  if (!_vmExec) {
    if (_meta.profile === "portable" && process.env.JSCLOAK_SUPPRESS_FALLBACK_WARNING !== "1") {
      try { process.stderr.write("[jscloak] Warning: executing the JavaScript fallback tier from this portable artifact.\\n"); } catch (_) {}
    }
    var _f = _getFb();
    _vmExec = ${vJsVm}(Buffer.from(_f.vmImageB64, "base64"), _hg);
  }
  if (typeof _vmExec !== "function") throw new Error("E0");

  var _modMap = {};
  for (var _i = 0; _i < _meta.modules.length; _i++) {
    _modMap[_meta.modules[_i].id] = _meta.modules[_i];
  }
  var _cache = {};
  function ${vReq}(_id) {
    if (Object.prototype.hasOwnProperty.call(_cache, _id)) return _cache[_id].exports;
    var _rec = _modMap[_id];
    if (!_rec) throw new Error("E0");
    var _m = (_id === _meta.entryId) ? module : { exports: {}, id: String(_id), filename: __filename, loaded: false };
    _cache[_id] = _m;
    _vmExec(_rec.vmEntryFnId, _m.exports, [_m.exports, ${vReq}, _m, __filename, __dirname]);
    _m.loaded = true;
    return _m.exports;
  }
  return ${vReq}(_meta.entryId);
}
`;

  return `#!/usr/bin/env node
${CLOAK_MARKER}
"use strict";
var _cr = require("node:crypto"), _fs = require("node:fs"), _os = require("node:os"), _path = require("node:path"), _zl = require("node:zlib"), _ut = require("node:util");
var _gopd = Object.getOwnPropertyDescriptor, _gpof = Object.getPrototypeOf, _fnStr0 = Function.prototype.toString, _hop0 = Object.prototype.hasOwnProperty;
var _isPxy0 = _ut && _ut.types && _ut.types.isProxy;

function ${vGuard}() {
  ${failHookDecl}
  try {
    if (typeof _isPxy0 !== "function" || typeof _gopd !== "function" || typeof _gpof !== "function" || typeof _fnStr0 !== "function") ${fh("prim")};
    if (_fnStr0.call(_isPxy0).indexOf("[native code]") < 0) ${fh("isPxy_str")};
    if (_fnStr0.call(_gopd).indexOf("[native code]") < 0) ${fh("gopd_str")};
    if (_fnStr0.call(_gpof).indexOf("[native code]") < 0) ${fh("gpof_str")};
    if (_fnStr0.call(_fnStr0).indexOf("[native code]") < 0) ${fh("fnStr_str")};
    if (_isPxy0(_isPxy0) || _isPxy0(_gopd) || _isPxy0(_gpof) || _isPxy0(_fnStr0) || _isPxy0(_ut) || _isPxy0(_ut.types)) ${fh("prim_pxy")};
    if (_isPxy0({}) !== false) ${fh("obj_pxy")};
    var _chk = function(obj, key, mustNative) {
      if (obj === null || (typeof obj !== "object" && typeof obj !== "function")) ${fhKey};
      if (obj !== globalThis && _isPxy0(obj)) ${fhKey};
      var cur = obj;
      while (cur !== null) {
        if (cur !== globalThis && _isPxy0(cur)) ${fhKey};
        var d = _gopd(cur, key);
        if (d) {
          if (!_hop0.call(d, "value") || _hop0.call(d, "get") || _hop0.call(d, "set")) ${fhKey};
          var val = d.value;
          if (_isPxy0(val)) ${fhKey};
          if (mustNative && (typeof val !== "function" || _fnStr0.call(val).indexOf("[native code]") < 0)) ${fhKey};
          return val;
        }
        cur = _gpof(cur);
      }
      ${fhKey};
    };
    var _gp = _chk(globalThis, "Proxy", true);
    if (_isPxy0(new _gp({}, {})) !== true) ${fh("pxy_rt")};
    if (new _gp({}, { get: function() { return 42; } }).k !== 42) ${fh("pxy_get")};
    _chk(Function.prototype, "toString", true);
    _chk(process, "dlopen", false);
    if (typeof WebAssembly !== "undefined") {
      var _wa = _chk(globalThis, "WebAssembly", false);
      _chk(_wa, "Instance", true);
    }
    _chk(_fs, "mkdtempSync", false);
    _chk(_fs, "writeFileSync", false);
    _chk(_fs, "readFileSync", false);
    _chk(_fs, "unlinkSync", false);
    _chk(_fs, "rmdirSync", false);
    _chk(_fs, "existsSync", false);
    _chk(_cr, "createHash", false);
    _chk(_cr, "randomBytes", false);
    _chk(_zl, "inflateSync", false);
  } catch (_e) {
    if (_e && _e.message === "E0") throw _e;
    ${fh("exc")};
  }
}

function ${vCtr}(_k, _n) {
  var _out = Buffer.allocUnsafe(_n), _p = 0, _i = 0, _c = Buffer.allocUnsafe(4);
  while (_p < _n) {
    _c.writeUInt32LE(_i >>> 0, 0);
    var _b = _cr.createHash("sha256").update(_k).update(_c).digest();
    var _take = Math.min(_b.length, _n - _p);
    _b.copy(_out, _p, 0, _take);
    _p += _take;
    _i++;
  }
  return _out;
}

function ${vDec}(_txt, _k, _inv) {
  try {
    if (typeof _txt !== "string" || _txt.length > ${MAX_ENCODED_PAYLOAD_CHARS}) throw new Error("E0");
    var _rev = _txt.split("").reverse().join("");
    var _x = Buffer.from(_rev, "base64");
    if (_x.length > ${MAX_DECOMPRESSED_PAYLOAD_BYTES}) throw new Error("E0");
    var _st = ${vCtr}(_k, _x.length);
    var _sub = Buffer.allocUnsafe(_x.length);
    for (var _i = 0; _i < _x.length; _i++) _sub[_i] = _inv[_x[_i] ^ _st[_i]];
    return _zl.inflateSync(_sub, { maxOutputLength: ${MAX_DECOMPRESSED_PAYLOAD_BYTES} });
  } catch (_) {
    throw new Error("E0");
  }
}

var _D_M = ${chunkString(encMeta)};
var _K_M = Buffer.from(${JSON.stringify(cMeta.key.toString("base64"))}, "base64");
var _I_M = Buffer.from(${JSON.stringify(cMeta.inv.toString("base64"))}, "base64");

var _D_N = ${chunkString(encNode)};
var _K_N = Buffer.from(${JSON.stringify(cNode.key.toString("base64"))}, "base64");
var _I_N = Buffer.from(${JSON.stringify(cNode.inv.toString("base64"))}, "base64");
${fbDeclarations}
${vmRuntimeHelpers}
${runBody}
module.exports = ${vRun}();
`;
}

function buildBundleStub(params) {
  // One explicit packaging decision: locked artifacts never flow through the
  // standard self-decrypting launcher or its fallback machinery.
  if (params && params.locked) {
    return params.locked.runtimeProfile === "portable"
      ? buildPortableMinimalCryptoLoader(params.locked)
      : buildMinimalCryptoLoader(params.locked);
  }
  return buildStandardBundleStub(params);
}

module.exports = {
  createBundleMeta,
  buildExternalProof,
  buildBundleStub,
  encryptPayload,
  decryptPayload,
  makeCipherParams,
  assertCompleteVmPackageInputs,
};
