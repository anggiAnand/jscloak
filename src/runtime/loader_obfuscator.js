"use strict";

const {
  encryptModuleConstants,
  flattenModuleControlFlow,
} = require("../ast_obf");

const HEADER_PATTERN = /^(#![^\r\n]*\r?\n)(\/\* Protected by JSCloak \*\/\r?\n)([\s\S]*)$/;
const LEVELS = new Set(["off", "standard", "aggressive"]);

function normalizeLoaderObfuscation(value = "standard") {
  const normalized = String(value).toLowerCase();
  if (!LEVELS.has(normalized)) {
    throw new TypeError("Loader obfuscation must be 'off', 'standard', or 'aggressive'.");
  }
  return normalized;
}

function obfuscateLoaderArtifact(source, options = {}) {
  if (typeof source !== "string" || source.length === 0) {
    throw new TypeError("Loader obfuscation requires a non-empty JavaScript artifact.");
  }
  if (!options.rng || typeof options.rng.int !== "function" || typeof options.rng.shuffle !== "function") {
    throw new TypeError("Loader obfuscation requires the build PRNG.");
  }
  if (!options.factory || typeof options.factory.fresh !== "function") {
    throw new TypeError("Loader obfuscation requires the build name factory.");
  }

  const level = normalizeLoaderObfuscation(options.level);
  if (level === "off") return source;

  const match = HEADER_PATTERN.exec(source);
  if (!match) {
    throw new Error("Loader obfuscation requires the generated hashbang and JSCloak marker.");
  }

  const [, hashbang, marker, body] = match;
  const filename = options.filename || "<jscloak-loader>.js";
  const transformed = encryptModuleConstants(
    body,
    filename,
    options.rng,
    options.factory,
    {
      stringsOnly: true,
      splitPoolEntries: true,
      shouldEncodeString(value) {
        const byteLength = Buffer.byteLength(value, "utf8");
        // Large literal blobs commonly hold embedded providers or payloads.
        // Keeping them intact avoids extra table and decoder overhead.
        return byteLength >= 8 && byteLength <= 256;
      },
    }
  );

  let outputBody = transformed.source;
  if (level === "aggressive" && transformed.decoderName) {
    const skip = new Set(transformed.skipFnNames);
    skip.delete(transformed.decoderName);
    outputBody = flattenModuleControlFlow(
      outputBody,
      filename,
      options.rng,
      options.factory,
      skip,
      new Set([transformed.decoderName])
    );
  }

  return hashbang + marker + outputBody;
}

module.exports = {
  normalizeLoaderObfuscation,
  obfuscateLoaderArtifact,
};
