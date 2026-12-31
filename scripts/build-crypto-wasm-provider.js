"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const HACL = path.join(ROOT, "vendor", "crypto", "hacl-packages");
const MONOCYPHER = path.join(ROOT, "vendor", "crypto", "monocypher");
const OUTPUT = path.join(ROOT, "build", "crypto_provider.wasm");
const HACL_SOURCES = [
  "Hacl_HPKE_Curve51_CP32_SHA256.c",
  "Hacl_Curve25519_51.c",
  "Hacl_AEAD_Chacha20Poly1305.c",
  "Hacl_Chacha20.c",
  "Hacl_MAC_Poly1305.c",
  "Hacl_Hash_SHA2.c",
];

function findTool(name, explicit = null) {
  const candidates = name === "clang"
    ? [explicit, process.env.WASM_CC, "clang"]
    : [explicit, process.env.WASM_LD, "wasm-ld"];
  for (const candidate of candidates.filter(Boolean)) {
    try {
      execFileSync(candidate, ["--version"], { stdio: "ignore" });
      return candidate;
    } catch { /* try next candidate */ }
  }
  throw new Error(name + " is required to build the portable cryptographic helper.");
}

function buildArgs(outputPath) {
  const files = [
    path.join(ROOT, "src", "crypto", "crypto_provider_wasm.c"),
    ...HACL_SOURCES.map((name) => path.join(HACL, "src", name)),
    path.join(ROOT, "src", "crypto", "hacl_sha256_hmac.c"),
    path.join(ROOT, "src", "crypto", "hacl_sha256_hkdf.c"),
    path.join(MONOCYPHER, "src", "monocypher.c"),
  ];
  return [
    "--target=wasm32", "-O2", "-DNDEBUG", "-D__EMSCRIPTEN__", "-DKRML_HOST_TIME=0",
    "-DKRML_HOST_MALLOC=jsc_wasm_malloc", "-DKRML_HOST_CALLOC=jsc_wasm_calloc", "-DKRML_HOST_FREE=jsc_wasm_free", "-fno-builtin", "-fvisibility=hidden",
    "-ffunction-sections", "-fdata-sections", "-nostdlib",
    "-I" + path.join(ROOT, "src", "crypto", "wasm_include"),
    "-I" + path.join(ROOT, "src", "crypto"),
    "-I" + path.join(HACL, "include"),
    "-I" + path.join(HACL, "karamel", "include"),
    "-I" + path.join(HACL, "karamel", "krmllib", "dist", "minimal"),
    "-I" + path.join(MONOCYPHER, "src"),
    ...files,
    "-Wl,--no-entry", "-Wl,--export-memory", "-Wl,--stack-first", "-Wl,--gc-sections", "-Wl,--strip-all",
    "-Wl,--initial-memory=2097152", "-Wl,--max-memory=536870912",
    "-Wl,-z,stack-size=1048576",
    "-Wl,--export=w_alloc", "-Wl,--export=w_reset",
    "-Wl,--export=w_aead_encrypt", "-Wl,--export=w_aead_decrypt",
    "-Wl,--export=w_argon2id", "-Wl,--export=w_hpke_seal",
    "-Wl,--export=w_hpke_open", "-Wl,--export=w_x25519_public",
    "-Wl,--export=__stack_pointer", "-Wl,--export=__heap_base",
    "-o", outputPath,
  ];
}

function buildEnvironmentForLinker(linkerPath, baseEnv = process.env) {
  const linkerDir = path.dirname(linkerPath);
  return {
    ...baseEnv,
    PATH: linkerDir === "."
      ? (baseEnv.PATH || "")
      : linkerDir + path.delimiter + (baseEnv.PATH || ""),
  };
}

function buildCryptoWasmProvider(options = {}) {
  const outputPath = path.resolve(options.outputPath || OUTPUT);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  const compiler = options.compiler || findTool("clang");
  const linker = options.linker || findTool("wasm-ld");
  const env = buildEnvironmentForLinker(linker);
  execFileSync(compiler, buildArgs(outputPath), { stdio: "inherit", cwd: ROOT, env });
  return outputPath;
}

function ensureCryptoWasmProvider(options = {}) {
  const outputPath = path.resolve(options.outputPath || OUTPUT);
  try {
    const stat = fs.statSync(outputPath);
    if (stat.isFile() && stat.size > 0) return outputPath;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const outputDir = path.dirname(outputPath);
  fs.mkdirSync(outputDir, { recursive: true });
  const tempDir = fs.mkdtempSync(path.join(outputDir, ".jscloak-wasm-provider-"));
  const tempOutput = path.join(tempDir, path.basename(outputPath));
  try {
    buildCryptoWasmProvider({ ...options, outputPath: tempOutput });
    try {
      fs.renameSync(tempOutput, outputPath);
    } catch (error) {
      // Windows rename does not replace an existing destination; another
      // builder may have atomically published the same deterministic helper.
      try {
        const existing = fs.statSync(outputPath);
        if (!existing.isFile() || existing.size === 0) throw error;
      } catch {
        throw error;
      }
    }
    return outputPath;
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

if (require.main === module) {
  try {
    const output = buildCryptoWasmProvider();
    process.stdout.write("Built " + output + os.EOL);
  } catch (error) {
    process.stderr.write(error.message + os.EOL);
    process.exitCode = 1;
  }
}

module.exports = { buildCryptoWasmProvider, ensureCryptoWasmProvider, findTool, buildArgs, buildEnvironmentForLinker, OUTPUT };
