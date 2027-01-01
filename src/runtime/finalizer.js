"use strict";

const { Script } = require("node:vm");
const { minify_sync } = require("terser");
const { CLOAK_MARKER } = require("../bundler");

const RESERVED_IDENTIFIERS = Object.freeze([
  "require",
  "module",
  "exports",
  "process",
  "Buffer",
  "__filename",
  "__dirname",
  "global",
  "globalThis",
  "WebAssembly",
  "console",
  "setImmediate",
  "clearImmediate",
  "setTimeout",
  "clearTimeout",
  "setInterval",
  "clearInterval",
  "URL",
  "TextDecoder",
  "Uint8Array",
  "DataView",
  "BigInt",
  "Proxy",
  "Reflect",
  "Function",
  "Object",
  "Array",
  "Error",
  "TypeError",
  "RangeError",
  "Promise",
  "Symbol",
  "Math",
  "JSON",
  "RegExp",
  "Map",
  "Set",
  "WeakMap",
  "WeakSet",
  "Date",
  "String",
  "Number",
  "Boolean",
  "parseInt",
  "parseFloat",
  "isNaN",
  "Infinity",
  "NaN",
  "undefined",
  "_sealed",
  "_opcodeSchema",
]);

function getArtifactHeader(source) {
  const match = source.match(/^(#![^\r\n]*)(\r?\n)/);
  if (!match) throw new Error("Generated artifact is missing its executable hashbang.");
  if (!source.includes(CLOAK_MARKER)) {
    throw new Error("Generated artifact is missing the required JSCloak marker.");
  }
  const markerLine = source.slice(match[0].length).split(/\r?\n/, 1)[0];
  if (markerLine !== CLOAK_MARKER) {
    throw new Error("Generated artifact must place the JSCloak marker immediately after its hashbang.");
  }
  return { hashbang: match[1] };
}

function assertFinalizedHeader(code, header) {
  const lines = code.split(/\r?\n/);
  if (lines[0] !== header.hashbang || lines[1] !== CLOAK_MARKER) {
    throw new Error("JavaScript finalization did not preserve the executable hashbang and JSCloak marker.");
  }
  let directiveIndex = 2;
  while (directiveIndex < lines.length && /^\s*\/\*[\s\S]*\*\/\s*$/.test(lines[directiveIndex])) {
    directiveIndex++;
  }
  const directiveLine = lines[directiveIndex] || "";
  if (!/^\s*(["'])use strict\1\s*;/.test(directiveLine)) {
    throw new Error("JavaScript finalization did not preserve the strict-mode directive prologue.");
  }
}

/**
 * Finalize a complete generated launcher as one JavaScript program.
 *
 * Property mangling and unsafe compression transforms are deliberately absent:
 * public object keys, module protocol fields, Node built-ins, and reflective
 * interfaces must retain their existing names and semantics.
 */
function finalizeJavaScriptArtifact(source, options = {}) {
  if (typeof source !== "string" || source.length === 0) {
    throw new TypeError("JavaScript finalization requires a non-empty source string.");
  }
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("JavaScript finalization options must be an object.");
  }
  const minify = options.minify !== false;
  const header = getArtifactHeader(source);
  const result = minify ? minify_sync(source, {
    parse: {
      shebang: true,
    },
    // Preserve top-level package payload declarations as stable inspection
    // points. Local parameters and bindings are mangled; compression is
    // disabled to avoid changing initializer/guard sequencing in the launcher.
    compress: false,
    mangle: {
      toplevel: false,
      keep_fnames: true,
      keep_classnames: true,
      reserved: RESERVED_IDENTIFIERS,
      properties: false,
    },
    keep_fnames: true,
    keep_classnames: true,
    ecma: 2020,
    format: {
      comments: (_node, comment) => comment.value.includes("Protected by JSCloak"),
      semicolons: true,
    },
  }) : { code: source };
  if (!result || typeof result.code !== "string" || result.code.length === 0) {
    throw new Error("JavaScript finalization produced an empty artifact.");
  }
  assertFinalizedHeader(result.code, header);
  // Parse the emitted launcher without executing it; this is the final syntax
  // gate before protectProject() writes the artifact to disk, including when
  // callers deliberately retain readable formatting for diagnostics.
  new Script(result.code, { filename: "<jscloak-finalized-artifact>" });
  return result.code.endsWith("\n") ? result.code : result.code + "\n";
}

module.exports = {
  RESERVED_IDENTIFIERS,
  finalizeJavaScriptArtifact,
};
