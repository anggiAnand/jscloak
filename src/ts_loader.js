"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");

class MissingDependencyError extends Error {
  constructor(message) {
    super(message);
    this.name = "MissingDependencyError";
  }
}

let cachedTs = null;

/**
 * Lazily locate and load the TypeScript compiler API without requiring it at CLI startup.
 */
function getTypeScript() {
  if (cachedTs) return cachedTs;

  const localReq = createRequire(__filename);
  const candidates = ["typescript"];

  // Also probe standard global locations (e.g. Arch/Linux /usr/lib/node_modules)
  const globalDirs = [
    "/usr/lib/node_modules/typescript",
    "/usr/local/lib/node_modules/typescript",
  ];
  if (process.env.NODE_PATH) {
    for (const dir of process.env.NODE_PATH.split(path.delimiter)) {
      if (dir) globalDirs.push(path.join(dir, "typescript"));
    }
  }
  for (const dir of globalDirs) {
    if (fs.existsSync(dir)) candidates.push(dir);
  }

  for (const cand of candidates) {
    try {
      cachedTs = localReq(cand);
      return cachedTs;
    } catch {
      // Try next candidate
    }
  }

  throw new MissingDependencyError(
    "TypeScript compiler API not found. Install it with: npm install typescript (or npm install -g typescript)"
  );
}

module.exports = { getTypeScript, MissingDependencyError };
