"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const HACL = path.join(ROOT, "vendor", "crypto", "hacl-packages");
const MONOCYPHER = path.join(ROOT, "vendor", "crypto", "monocypher");
const OUTPUT = path.join(ROOT, "build", "crypto_provider.node");

const HACL_SOURCES = [
  "Hacl_HPKE_Curve51_CP32_SHA256.c",
  "Hacl_Curve25519_51.c",
  "Hacl_AEAD_Chacha20Poly1305.c",
  "Hacl_Chacha20.c",
  "Hacl_MAC_Poly1305.c",
  "Hacl_Hash_SHA2.c",
];

function findNodeIncludeDir() {
  const execDir = path.dirname(process.execPath);
  const candidates = [
    process.env.NODE_INCLUDE_DIR,
    path.join(execDir, "include", "node"),
    path.join(execDir, "include"),
    path.join(path.resolve(execDir, ".."), "include", "node"),
    "/usr/include/node",
    "/usr/local/include/node",
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "node_api.h"))) return dir;
  }
  throw new Error("node_api.h was not found; install Node development headers or set NODE_INCLUDE_DIR.");
}

function findCompiler() {
  const compiler = process.env.CC || (process.platform === "win32" ? "clang" : "cc");
  try {
    execFileSync(compiler, ["--version"], { stdio: "ignore" });
  } catch {
    throw new Error("C compiler not available: " + compiler);
  }
  return compiler;
}

function buildLinkArgs(platform, nodeLibFile = null) {
  if (platform === "darwin") {
    return ["-bundle", "-undefined", "dynamic_lookup", "-Wl,-dead_strip",
      "-framework", "Security", "-framework", "CoreFoundation"];
  }
  if (platform === "win32") {
    if (!nodeLibFile) throw new Error("node.lib was not found; set NODE_LIB_FILE or NODE_LIB_DIR.");
    return ["-shared", "-Wl,--gc-sections", "-Wl,--exclude-all-symbols", nodeLibFile, "-ladvapi32"];
  }
  return ["-shared", "-fPIC", "-Wl,--gc-sections", "-Wl,-s"];
}

function buildArgs(compiler, outputPath, options = {}) {
  const platform = options.platform || process.platform;
  const nodeInclude = options.nodeInclude || findNodeIncludeDir();
  const sourceFiles = [
    path.join(ROOT, "src", "crypto", "provider_napi.c"),
    ...HACL_SOURCES.map((name) => path.join(HACL, "src", name)),
    path.join(ROOT, "src", "crypto", "hacl_sha256_hmac.c"),
    path.join(ROOT, "src", "crypto", "hacl_sha256_hkdf.c"),
    path.join(MONOCYPHER, "src", "monocypher.c"),
  ];
  const args = [
    "-O2",
    "-DNDEBUG",
    "-DNAPI_VERSION=8",
    "-DNODE_GYP_MODULE_NAME=jscloak_crypto_provider",
    "-fvisibility=hidden",
    "-ffunction-sections",
    "-fdata-sections",
    "-I" + nodeInclude,
    "-I" + path.join(ROOT, "src", "crypto"),
    "-I" + path.join(HACL, "include"),
    "-I" + path.join(HACL, "karamel", "include"),
    "-I" + path.join(HACL, "karamel", "krmllib", "dist", "minimal"),
    "-I" + path.join(MONOCYPHER, "src"),
    ...sourceFiles,
  ];

  let nodeLib = options.nodeLibFile || null;
  if (platform === "win32" && !nodeLib) {
    const nodeLibCandidates = [
      process.env.NODE_LIB_FILE,
      process.env.NODE_LIB_DIR ? path.join(process.env.NODE_LIB_DIR, "node.lib") : null,
      path.join(path.dirname(process.execPath), "node.lib"),
      path.join(path.resolve(path.dirname(process.execPath), ".."), "node.lib"),
    ].filter(Boolean);
    nodeLib = nodeLibCandidates.find((candidate) => fs.existsSync(candidate));
  }
  args.push(...buildLinkArgs(platform, nodeLib));

  args.push("-o", outputPath);
  return args;
}

function buildCryptoProvider(options = {}) {
  const outputPath = path.resolve(options.outputPath || OUTPUT);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  const compiler = options.compiler || findCompiler();
  const args = buildArgs(compiler, outputPath);
  execFileSync(compiler, args, { stdio: "inherit", cwd: ROOT });
  return outputPath;
}

if (require.main === module) {
  try {
    const output = buildCryptoProvider();
    process.stdout.write("Built " + output + os.EOL);
  } catch (error) {
    process.stderr.write(error.message + os.EOL);
    process.exitCode = 1;
  }
}

module.exports = { buildCryptoProvider, buildArgs, buildLinkArgs, OUTPUT };
