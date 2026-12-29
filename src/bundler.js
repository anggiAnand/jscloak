"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { getTypeScript } = require("./ts_loader");

const JS_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json"];
const CLOAK_MARKER = "/* Protected by JSCloak */";

function resolveLocalImport(fromFile, spec, rootDir) {
  if (!spec || (!spec.startsWith("./") && !spec.startsWith("../") && spec !== "." && spec !== "..")) {
    return null;
  }

  const baseDir = path.dirname(fromFile);
  const rawTarget = path.resolve(baseDir, spec);
  const candidates = [rawTarget];

  // Handle TypeScript ESM convention: import './foo.js' when './foo.ts' exists on disk
  const ext = path.extname(rawTarget);
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
    const stem = rawTarget.slice(0, -ext.length);
    for (const tsExt of [".ts", ".tsx", ".mts", ".cts"]) {
      candidates.push(stem + tsExt);
    }
  }

  for (const e of JS_EXTS) {
    candidates.push(rawTarget + e);
  }
  for (const e of JS_EXTS) {
    candidates.push(path.join(rawTarget, "index" + e));
  }

  const resolvedRoot = path.resolve(rootDir);
  for (const cand of candidates) {
    try {
      const st = fs.statSync(cand);
      if (st.isFile()) {
        const abs = fs.realpathSync(cand);
        // Only bundle files within rootDir (allow entry's tree)
        if (abs === resolvedRoot || abs.startsWith(resolvedRoot + path.sep)) {
          return abs;
        }
      }
    } catch {
      // Continue searching
    }
  }
  return null;
}

function collectSpecifiers(source, filePath) {
  const ts = getTypeScript();
  const specs = new Set();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);

  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        specs.add(node.moduleSpecifier.text);
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "require" &&
      node.arguments.length === 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      specs.add(node.arguments[0].text);
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length === 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      specs.add(node.arguments[0].text);
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return [...specs];
}

function collectBundle(entryFile, options = {}) {
  const absEntry = fs.realpathSync(path.resolve(entryFile));
  if (!fs.statSync(absEntry).isFile()) {
    throw new Error(`Entry file not found: ${entryFile}`);
  }
  const rootDir = options.rootDir
    ? fs.realpathSync(path.resolve(options.rootDir))
    : path.dirname(absEntry);
  const forceRecloak = Boolean(options.forceRecloak);

  const visited = new Map(); // absPath -> moduleRecord
  const ordered = [];

  function walk(absPath, isEntry) {
    if (visited.has(absPath)) return visited.get(absPath);

    const source = fs.readFileSync(absPath, "utf8");
    if (!forceRecloak && source.includes(CLOAK_MARKER)) {
      throw new Error(
        `Input '${path.basename(absPath)}' is already protected by JSCloak. ` +
          "Recursive obfuscation bloats output without adding real security against dynamic hooks; " +
          "pass --force-recloak if you intentionally want to re-wrap it."
      );
    }

    const isJson = path.extname(absPath).toLowerCase() === ".json";
    const modRec = {
      id: -1,
      filePath: absPath,
      relPath: path.relative(rootDir, absPath) || path.basename(absPath),
      source,
      isJson,
      isEntry,
      depMap: new Map(), // spec -> resolvedAbsPath
    };
    visited.set(absPath, modRec);

    if (!isJson) {
      const specs = collectSpecifiers(source, absPath);
      for (const spec of specs) {
        const target = resolveLocalImport(absPath, spec, rootDir);
        if (target) {
          modRec.depMap.set(spec, target);
          walk(target, false);
        }
      }
    }

    ordered.push(modRec);
    return modRec;
  }

  const entryRec = walk(absEntry, true);

  // Assign stable numeric IDs in dependency-first post-order
  for (let i = 0; i < ordered.length; i++) {
    ordered[i].id = i;
  }

  const pathToId = new Map(ordered.map((m) => [m.filePath, m.id]));
  for (const m of ordered) {
    const resolvedDeps = {};
    for (const [spec, targetPath] of m.depMap.entries()) {
      resolvedDeps[spec] = pathToId.get(targetPath);
    }
    m.resolvedDeps = resolvedDeps;
  }

  return {
    entryId: entryRec.id,
    rootDir,
    modules: ordered,
  };
}

module.exports = { collectBundle, resolveLocalImport, CLOAK_MARKER };
