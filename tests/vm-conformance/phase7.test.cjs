"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { emitSha256C } = require("../../src/runtime/vm_hardening");

function findCompiler() {
  for (const candidate of ["clang", "gcc", "cc"]) {
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8" });
    if (probe.status === 0) return candidate;
  }
  return null;
}

test("[PHASE-7][CRYPTO-01] emitted C SHA-256 matches Node.js reference vectors", (t) => {
  const compiler = findCompiler();
  if (!compiler) {
    t.skip("A C compiler (clang, gcc, or cc) is required to validate the emitted runtime hash");
    return;
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "jscloak_phase7_sha256_"));
  try {
    const source = path.join(dir, "sha256_vectors.c");
    const binary = path.join(dir, process.platform === "win32" ? "sha256_vectors.exe" : "sha256_vectors");
    const harness = [
      "#include <stdint.h>",
      "#include <stdio.h>",
      "#include <stdlib.h>",
      ...(process.platform === "win32" ? ["#include <fcntl.h>", "#include <io.h>"] : []),
      emitSha256C(),
      "int main(void) {",
      ...(process.platform === "win32" ? ["  _setmode(_fileno(stdin), _O_BINARY);"] : []),
      "  uint8_t header[4], input[4096], output[32];",
      "  for (;;) {",
      "    if (fread(header, 1, 4, stdin) != 4) break;",
      "    uint32_t n = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);",
      "    if (n > sizeof(input)) return 2;",
      "    if (n && fread(input, 1, n, stdin) != n) return 3;",
      "    jsc_sha256(input, n, output);",
      "    for (uint32_t i = 0; i < 32; i++) printf(\"%02x\", output[i]);",
      "    putchar('\\n');",
      "  }",
      "  return 0;",
      "}",
      "",
    ].join("\n");
    fs.writeFileSync(source, harness, "utf8");

    const built = spawnSync(compiler, ["-std=c11", "-O2", source, "-o", binary], {
      encoding: "utf8",
      timeout: 30000,
    });
    assert.equal(built.status, 0, "C SHA-256 harness compilation failed:\n" + built.stderr);

    const lengths = [0, 1, 3, 31, 32, 55, 56, 63, 64, 65, 71, 72, 73, 119, 120, 127, 128, 255, 1024, 4096];
    const vectors = lengths.map((length) =>
      Buffer.from(Array.from({ length }, (_, i) => (i * 31 + length * 17) & 0xff))
    );
    vectors.splice(2, 0, Buffer.from("abc", "ascii"));

    const framed = [];
    for (const vector of vectors) {
      const header = Buffer.alloc(4);
      header.writeUInt32LE(vector.length, 0);
      framed.push(header, vector);
    }

    const executed = spawnSync(binary, [], {
      input: Buffer.concat(framed),
      encoding: "utf8",
      timeout: 10000,
    });
    assert.equal(executed.status, 0, "C SHA-256 harness execution failed:\n" + executed.stderr);

    const actual = executed.stdout.trim().split(/\r?\n/);
    const expected = vectors.map((vector) =>
      crypto.createHash("sha256").update(vector).digest("hex")
    );
    assert.deepEqual(actual, expected);
    assert.equal(actual.length, vectors.length);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
