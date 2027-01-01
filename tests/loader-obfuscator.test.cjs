"use strict";

const assert = require("node:assert/strict");
const { Script } = require("node:vm");
const test = require("node:test");
const { TextDecoder } = require("node:util");
const { createRng, NameFactory } = require("../src/ast_obf");
const {
  normalizeLoaderObfuscation,
  obfuscateLoaderArtifact,
} = require("../src/runtime/loader_obfuscator");
const { finalizeJavaScriptArtifact } = require("../src/runtime/finalizer");

const SOURCE = `#!/usr/bin/env node
/* Protected by JSCloak */
"use strict";
var first = "LOADER_SECRET_ALPHA_123456789";
var second = "LOADER_SECRET_BETA_987654321";
module.exports = first + ":" + second;
`;
const EXPECTED = "LOADER_SECRET_ALPHA_123456789:LOADER_SECRET_BETA_987654321";

function transform(level, seed = 12345n) {
  const rng = createRng(seed);
  return obfuscateLoaderArtifact(SOURCE, {
    level,
    rng,
    factory: new NameFactory(rng),
    filename: "loader-obfuscator-test.js",
  });
}

function execute(source) {
  const module = { exports: undefined };
  new Script(source, { filename: "loader-obfuscator-test.js" }).runInNewContext({ module, TextDecoder });
  return module.exports;
}

test("loader obfuscation validates levels and off preserves source exactly", () => {
  assert.equal(normalizeLoaderObfuscation(), "standard");
  assert.equal(normalizeLoaderObfuscation("AGGRESSIVE"), "aggressive");
  assert.throws(() => normalizeLoaderObfuscation("maximum"), /Loader obfuscation must be/);
  assert.equal(transform("off"), SOURCE);
});

test("standard conceals and splits eligible strings while preserving execution", () => {
  const output = transform("standard");
  assert.ok(output.startsWith("#!/usr/bin/env node\n/* Protected by JSCloak */\n"));
  assert.ok(!output.includes("LOADER_SECRET_ALPHA_123456789"));
  assert.ok(!output.includes("LOADER_SECRET_BETA_987654321"));
  assert.ok(output.includes("Array.isArray"), "split pool entries should use the lazy fragment resolver");
  assert.equal(execute(output), EXPECTED);
});

test("standard handles deeply chunked payload literals without recursive visitor overflow", () => {
  const payload = Array.from({ length: 12000 }, (_, index) => `chunk_${String(index).padStart(5, "0")}`).join("");
  const chunks = Array.from({ length: 12000 }, (_, index) => JSON.stringify(`chunk_${String(index).padStart(5, "0")}`));
  const source = `#!/usr/bin/env node\n/* Protected by JSCloak */\n"use strict";\nvar payload = (${chunks.join(" + ")});\nmodule.exports = payload.length;\n`;
  const rng = createRng(991n);
  const output = obfuscateLoaderArtifact(source, {
    level: "standard",
    rng,
    factory: new NameFactory(rng),
    filename: "large-loader-obfuscator-test.js",
  });

  assert.equal(execute(output), payload.length);
  assert.ok(!output.includes(" + "), "large static string concatenations should be flattened before printing");
});

test("aggressive flattens the generated decoder and preserves execution", () => {
  const standard = transform("standard");
  const aggressive = transform("aggressive");
  assert.notEqual(aggressive, standard);
  assert.ok(aggressive.includes("while ("), "aggressive output should contain decoder dispatch control flow");
  assert.equal(execute(aggressive), EXPECTED);
});

test("seeded output is repeatable and --no-minify finalization keeps loader transforms", () => {
  const first = transform("standard", 77n);
  const repeat = transform("standard", 77n);
  const otherSeed = transform("standard", 78n);
  assert.equal(first, repeat);
  assert.notEqual(first, otherSeed);

  const finalized = finalizeJavaScriptArtifact(first, { minify: false });
  assert.ok(finalized.includes("LOADER_SECRET_ALPHA_123456789") === false);
  assert.equal(execute(finalized), EXPECTED);
});
