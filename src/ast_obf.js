"use strict";

const crypto = require("node:crypto");
const { getTypeScript } = require("./ts_loader");

const BASE_PROTECTED = new Set([
  "arguments", "this", "super", "undefined", "NaN", "Infinity",
  "eval", "isNaN", "isFinite", "parseInt", "parseFloat",
  "encodeURI", "decodeURI", "encodeURIComponent", "decodeURIComponent",
  "Object", "Function", "Boolean", "Symbol", "Error", "EvalError",
  "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError",
  "AggregateError", "Number", "BigInt", "Math", "Date", "String", "RegExp",
  "Array", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array",
  "Uint16Array", "Int32Array", "Uint32Array", "Float32Array", "Float64Array",
  "BigInt64Array", "BigUint64Array", "Map", "Set", "WeakMap", "WeakSet",
  "ArrayBuffer", "SharedArrayBuffer", "DataView", "JSON", "Promise",
  "Reflect", "Proxy", "FinalizationRegistry", "WeakRef", "Intl", "WebAssembly", "TextEncoder", "TextDecoder",
  "URL", "URLSearchParams", "AbortController", "AbortSignal",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval",
  "setImmediate", "clearImmediate", "queueMicrotask", "fetch", "atob", "btoa",
  "console", "process", "Buffer", "global", "globalThis",
  "require", "module", "exports", "__filename", "__dirname",
  "__jsc_req", "__jsc_vm", "__jsc_scope",
  // JS keywords
  "break", "case", "catch", "class", "const", "continue", "debugger",
  "default", "delete", "do", "else", "enum", "export", "extends", "false",
  "finally", "for", "function", "if", "import", "in", "instanceof", "new",
  "null", "return", "switch", "throw", "true", "try", "typeof", "var",
  "void", "while", "with", "as", "implements", "interface", "let",
  "package", "private", "protected", "public", "static", "yield", "async",
  "await", "of",
]);

function createRng(seed) {
  let s = BigInt.asUintN(64, BigInt(seed !== undefined && seed !== null ? seed : crypto.randomBytes(8).readBigUInt64LE()));
  if (s === 0n) s = 0x9e3779b97f4a7c15n;
  return {
    nextU32() {
      s ^= s >> 12n;
      s ^= (s << 25n) & 0xffffffffffffffffn;
      s ^= s >> 27n;
      const out = (s * 0x2545f4914f6cdd1dn) & 0xffffffffffffffffn;
      return Number((out >> 32n) & 0xffffffffn);
    },
    int(min, maxInclusive) {
      return min + (this.nextU32() % (maxInclusive - min + 1));
    },
    choice(arr) {
      return arr[this.int(0, arr.length - 1)];
    },
    shuffle(arr) {
      for (let i = arr.length - 1; i > 0; i--) {
        const j = this.int(0, i);
        [arr[i], arr[j]] = [arr[j], arr[i]];
      }
      return arr;
    },
  };
}

class NameFactory {
  constructor(rng) {
    this.rng = rng;
    this.used = new Set();
  }

  fresh(prefix = "_l") {
    const chars = "l1I0Oo";
    while (true) {
      let body = "";
      for (let i = 0; i < 6; i++) body += chars[this.rng.int(0, chars.length - 1)];
      const tail = this.rng.int(0x100, 0xfff).toString(16);
      const name = `${prefix}${body}_${tail}`;
      if (!this.used.has(name) && !BASE_PROTECTED.has(name)) {
        this.used.add(name);
        return name;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Pass 1: Smart Safe Identifier Renaming
// ---------------------------------------------------------------------------

function collectBindingTargetNames(ts, pattern, out) {
  if (!pattern) return;
  if (ts.isIdentifier(pattern)) {
    out.add(pattern.text);
  } else if (ts.isObjectBindingPattern(pattern) || ts.isArrayBindingPattern(pattern)) {
    for (const el of pattern.elements) {
      if (ts.isBindingElement(el)) {
        collectBindingTargetNames(ts, el.name, out);
      }
    }
  }
}

function collectScopeBindings(ts, statements, isFunctionBody) {
  const hoistedVars = new Set();
  const blockLexicals = new Set();
  let hasDirectDynamic = false;

  function scanHoisted(node, inBlock) {
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isClassDeclaration(node) ||
      ts.isClassExpression(node)
    ) {
      if (ts.isFunctionDeclaration(node) && node.name && !inBlock) {
        hoistedVars.add(node.name.text);
      } else if (ts.isClassDeclaration(node) && node.name && !inBlock) {
        blockLexicals.add(node.name.text);
      }
      return;
    }

    if (ts.isWithStatement(node)) {
      hasDirectDynamic = true;
    }
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "eval"
    ) {
      hasDirectDynamic = true;
    }

    if (ts.isVariableDeclarationList(node)) {
      const isLexical = Boolean(node.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const));
      for (const decl of node.declarations) {
        if (isLexical) {
          if (!inBlock) collectBindingTargetNames(ts, decl.name, blockLexicals);
        } else {
          collectBindingTargetNames(ts, decl.name, hoistedVars);
        }
      }
    }

    if (ts.isBlock(node)) {
      ts.forEachChild(node, (c) => scanHoisted(c, true));
      return;
    }
    ts.forEachChild(node, (c) => scanHoisted(c, inBlock));
  }

  for (const stmt of statements) {
    scanHoisted(stmt, false);
  }
  void isFunctionBody;
  return { hoistedVars, blockLexicals, hasDirectDynamic };
}

function renameModuleAST(source, filePath, rng, factory, preserveSet, modRec) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  const protectedSet = new Set([...BASE_PROTECTED, ...(preserveSet || [])]);

  const topInfo = collectScopeBindings(ts, sf.statements, false);
  const topMap = new Map();
  if (!topInfo.hasDirectDynamic) {
    for (const name of [...topInfo.hoistedVars, ...topInfo.blockLexicals]) {
      if (!protectedSet.has(name)) {
        topMap.set(name, factory.fresh("_g"));
      }
    }
  }

  // Keep selective pragma sets synchronized with renamed top-level identifiers
  if (modRec) {
    const revMap = new Map();
    for (const [orig, ren] of topMap.entries()) revMap.set(ren, orig);
    modRec.origNameMap = revMap;
    if (modRec.vmTagged) {
      const nextVm = new Set();
      for (const n of modRec.vmTagged) nextVm.add(topMap.get(n) || n);
      modRec.vmTagged = nextVm;
    }
    if (modRec.astTagged) {
      const nextAst = new Set();
      for (const n of modRec.astTagged) nextAst.add(topMap.get(n) || n);
      modRec.astTagged = nextAst;
    }
  }

  const scopeStack = [topMap];

  function lookup(name) {
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      if (scopeStack[i].has(name)) return scopeStack[i].get(name);
    }
    return name;
  }

  function buildBlockLexicalMap(blockStmts) {
    const map = new Map();
    for (const stmt of blockStmts) {
      if (ts.isVariableStatement(stmt)) {
        const list = stmt.declarationList;
        if (list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) {
          const names = new Set();
          for (const d of list.declarations) collectBindingTargetNames(ts, d.name, names);
          for (const n of names) {
            if (!protectedSet.has(n)) map.set(n, factory.fresh("_b"));
          }
        }
      } else if (ts.isClassDeclaration(stmt) && stmt.name) {
        if (!protectedSet.has(stmt.name.text)) map.set(stmt.name.text, factory.fresh("_c"));
      } else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
        if (!protectedSet.has(stmt.name.text)) map.set(stmt.name.text, factory.fresh("_bf"));
      }
    }
    return map;
  }

  const transformer = (context) => {
    const { factory: f } = context;

    function visitFunctionLike(node) {
      const bodyStmts =
        node.body && ts.isBlock(node.body) ? node.body.statements : [];
      const info = collectScopeBindings(ts, bodyStmts, true);
      const fnMap = new Map();

      if (!info.hasDirectDynamic) {
        const paramNames = new Set();
        for (const p of node.parameters) collectBindingTargetNames(ts, p.name, paramNames);
        for (const n of paramNames) {
          if (!protectedSet.has(n)) fnMap.set(n, factory.fresh("_p"));
        }
        for (const n of [...info.hoistedVars, ...info.blockLexicals]) {
          if (!protectedSet.has(n) && !fnMap.has(n)) {
            fnMap.set(n, factory.fresh("_v"));
          }
        }
      }

      // Named FunctionExpression binds its own name inside itself only
      let selfNameMap = null;
      if (
        ts.isFunctionExpression(node) &&
        node.name &&
        !protectedSet.has(node.name.text) &&
        !info.hasDirectDynamic
      ) {
        selfNameMap = new Map([[node.name.text, factory.fresh("_fn")]]);
      }

      if (ts.isFunctionDeclaration(node) && node.name) {
        // FunctionDeclaration name is resolved in enclosing scope
        const newDeclName = lookup(node.name.text);
        scopeStack.push(fnMap);
        const visited = visitEachChildCustom(node, newDeclName);
        scopeStack.pop();
        return visited;
      }

      if (selfNameMap) scopeStack.push(selfNameMap);
      scopeStack.push(fnMap);
      const visited = visitEachChildCustom(
        node,
        selfNameMap && node.name ? selfNameMap.get(node.name.text) : undefined
      );
      scopeStack.pop();
      if (selfNameMap) scopeStack.pop();
      return visited;
    }

    function visitEachChildCustom(fnNode, newNameText) {
      const updated = ts.visitEachChild(fnNode, visit, context);
      if (newNameText && updated.name && ts.isIdentifier(updated.name)) {
        if (ts.isFunctionDeclaration(updated)) {
          return f.updateFunctionDeclaration(
            updated,
            updated.modifiers,
            updated.asteriskToken,
            f.createIdentifier(newNameText),
            updated.typeParameters,
            updated.parameters,
            updated.type,
            updated.body
          );
        }
        if (ts.isFunctionExpression(updated)) {
          return f.updateFunctionExpression(
            updated,
            updated.modifiers,
            updated.asteriskToken,
            f.createIdentifier(newNameText),
            updated.typeParameters,
            updated.parameters,
            updated.type,
            updated.body
          );
        }
      }
      return updated;
    }

    function visit(node) {
      if (
        ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isArrowFunction(node)
      ) {
        return visitFunctionLike(node);
      }

      if (ts.isBlock(node) && !ts.isFunctionLike(node.parent)) {
        const bmap = buildBlockLexicalMap(node.statements);
        if (bmap.size > 0) {
          scopeStack.push(bmap);
          const res = ts.visitEachChild(node, visit, context);
          scopeStack.pop();
          return res;
        }
        return ts.visitEachChild(node, visit, context);
      }

      if (ts.isCatchClause(node)) {
        const cmap = new Map();
        if (node.variableDeclaration) {
          const names = new Set();
          collectBindingTargetNames(ts, node.variableDeclaration.name, names);
          for (const n of names) {
            if (!protectedSet.has(n)) cmap.set(n, factory.fresh("_e"));
          }
        }
        scopeStack.push(cmap);
        const res = ts.visitEachChild(node, visit, context);
        scopeStack.pop();
        return res;
      }

      // Preserve property keys on member access and object literals
      if (ts.isPropertyAccessExpression(node)) {
        return f.updatePropertyAccessExpression(
          node,
          ts.visitNode(node.expression, visit),
          node.name
        );
      }

      if (ts.isPropertyAssignment(node)) {
        const newName = ts.isComputedPropertyName(node.name)
          ? ts.visitNode(node.name, visit)
          : node.name;
        return f.updatePropertyAssignment(
          node,
          newName,
          ts.visitNode(node.initializer, visit)
        );
      }

      if (ts.isShorthandPropertyAssignment(node)) {
        const mapped = lookup(node.name.text);
        if (mapped !== node.name.text) {
          return f.createPropertyAssignment(node.name, f.createIdentifier(mapped));
        }
        return node;
      }

      if (ts.isBindingElement(node)) {
        // { propName: localName } -> preserve propName, rename localName!
        const newName = ts.visitNode(node.name, visit);
        const newInit = node.initializer ? ts.visitNode(node.initializer, visit) : undefined;
        let propName = node.propertyName;
        if (!propName && ts.isObjectBindingPattern(node.parent) && ts.isIdentifier(node.name)) {
          if (newName !== node.name && ts.isIdentifier(newName)) {
            propName = f.createIdentifier(node.name.text);
          }
        }
        return f.updateBindingElement(node, node.dotDotDotToken, propName, newName, newInit);
      }

      if (
        (ts.isMethodDeclaration(node) ||
          ts.isPropertyDeclaration(node) ||
          ts.isGetAccessorDeclaration(node) ||
          ts.isSetAccessorDeclaration(node)) &&
        !ts.isComputedPropertyName(node.name)
      ) {
        // Keep class method/property name intact; transform params & body
        return ts.visitEachChild(node, (child) => (child === node.name ? child : visit(child)), context);
      }

      if (ts.isLabeledStatement(node)) {
        return f.updateLabeledStatement(node, node.label, ts.visitNode(node.statement, visit));
      }
      if ((ts.isBreakStatement(node) || ts.isContinueStatement(node)) && node.label) {
        return node;
      }

      if (ts.isIdentifier(node)) {
        const mapped = lookup(node.text);
        if (mapped !== node.text) {
          return f.createIdentifier(mapped);
        }
        return node;
      }

      return ts.visitEachChild(node, visit, context);
    }

    return (root) => ts.visitNode(root, visit);
  };

  const result = ts.transform(sf, [transformer]);
  const printer = ts.createPrinter({ removeComments: true });
  const text = printer.printFile(result.transformed[0]);
  result.dispose();
  return text;
}

function renameBlockScopedFunctionsOnly(source, filePath, rng, factory) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  const preserve = new Set();
  const blockFunctionNames = new Set();
  function scan(node) {
    if (ts.isIdentifier(node)) preserve.add(node.text);
    if (ts.isBlock(node) && !ts.isFunctionLike(node.parent)) {
      for (const statement of node.statements) {
        if (ts.isFunctionDeclaration(statement) && statement.name) {
          blockFunctionNames.add(statement.name.text);
        }
      }
    }
    ts.forEachChild(node, scan);
  }
  scan(sf);
  for (const name of blockFunctionNames) preserve.delete(name);
  if (blockFunctionNames.size === 0) return source;
  return renameModuleAST(source, filePath, rng, factory, preserve);
}

// ---------------------------------------------------------------------------
// Pass 2: Constant Encryption (strings, template fragments, numbers, regexes)
// ---------------------------------------------------------------------------

function encryptBlob(rawBytes, key, mul, add) {
  const out = Buffer.allocUnsafe(rawBytes.length);
  const klen = key.length;
  let prev = key[0];
  for (let i = 0; i < rawBytes.length; i++) {
    const v = (((rawBytes[i] * mul + add) & 0xff) ^ key[i % klen] ^ prev) & 0xff;
    out[i] = v;
    prev = v;
  }
  return out;
}

function modInverse256(a) {
  for (let x = 1; x < 256; x += 2) {
    if (((a * x) & 0xff) === 1) return x;
  }
  throw new Error("No inverse mod 256");
}

function encryptModuleConstants(source, filePath, rng, factory, options = {}) {
  const ts = getTypeScript();
  const shouldEncodeString = typeof options.shouldEncodeString === "function"
    ? options.shouldEncodeString
    : () => true;
  const stringsOnly = options.stringsOnly === true;
  const splitPoolEntries = options.splitPoolEntries === true;
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);

  const fnName = factory.fresh("_dec");
  const tblName = factory.fresh("_tbl");
  const cacheName = factory.fresh("_cch");

  const key = Buffer.alloc(24);
  for (let i = 0; i < 24; i++) key[i] = rng.int(1, 255);
  const mul = rng.int(1, 127) * 2 + 1;
  const invMul = modInverse256(mul);
  const add = rng.int(1, 254);

  const hexItems = [];
  const seen = new Map();

  function addBlob(kind, rawBuf) {
    const cacheKey = `${kind}:${rawBuf.toString("hex")}`;
    let idx = seen.get(cacheKey);
    if (idx === undefined) {
      idx = hexItems.length;
      seen.set(cacheKey, idx);
      hexItems.push(encryptBlob(rawBuf, key, mul, add).toString("hex"));
    }
    return { idx, kind };
  }

  function makeDecCall(f, kind, rawBuf) {
    const { idx } = addBlob(kind, rawBuf);
    return f.createCallExpression(f.createIdentifier(fnName), undefined, [
      f.createNumericLiteral(idx),
      f.createNumericLiteral(kind),
    ]);
  }

  function encodePoolEntry(hex) {
    if (!splitPoolEntries || hex.length < 32) return JSON.stringify(hex);
    const maxParts = Math.min(4, Math.floor(hex.length / 8));
    const partCount = rng.int(2, Math.max(2, maxParts));
    const boundaries = [0];
    for (let i = 1; i < partCount; i++) {
      const minCut = boundaries[i - 1] + 8;
      const maxCut = hex.length - (partCount - i) * 8;
      boundaries.push(rng.int(minCut, Math.max(minCut, maxCut)));
    }
    boundaries.push(hex.length);
    const fragments = [];
    for (let i = 0; i < partCount; i++) {
      fragments.push([i, hex.slice(boundaries[i], boundaries[i + 1])]);
    }
    rng.shuffle(fragments);
    return "[" + fragments.map(([index, fragment]) => `[${index},${JSON.stringify(fragment)}]`).join(",") + "]";
  }

  function foldLargeStringConcatenation(node) {
    if (!ts.isParenthesizedExpression(node) && !ts.isBinaryExpression(node)) return null;
    const pending = [node];
    const parts = [];
    let byteLength = 0;
    while (pending.length > 0) {
      const current = pending.pop();
      if (ts.isParenthesizedExpression(current)) {
        pending.push(current.expression);
      } else if (ts.isBinaryExpression(current) && current.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        pending.push(current.right);
        pending.push(current.left);
      } else if (ts.isStringLiteral(current)) {
        parts.push(current.text);
        byteLength += Buffer.byteLength(current.text, "utf8");
      } else {
        return null;
      }
    }
    if (byteLength <= 256) return null;
    return parts.join("");
  }

  function isDirectiveString(node) {
    return (
      ts.isExpressionStatement(node.parent) &&
      (node.text === "use strict" || node.text === "use vm" || node.text === "use ast")
    );
  }

  function isExternalRequireArg(node) {
    const p = node.parent;
    return (
      ts.isCallExpression(p) &&
      ts.isIdentifier(p.expression) &&
      p.expression.text === "require" &&
      p.arguments[0] === node
    );
  }

  const transformer = (context) => {
    const { factory: f } = context;

    function visit(node) {
      if (stringsOnly) {
        const folded = foldLargeStringConcatenation(node);
        if (folded !== null) return f.createStringLiteral(folded);
      }

      if (ts.isPropertyAssignment(node)) {
        const nameNode = ts.isComputedPropertyName(node.name)
          ? ts.visitNode(node.name, visit)
          : node.name;
        return f.updatePropertyAssignment(node, nameNode, ts.visitNode(node.initializer, visit));
      }

      if (
        (ts.isMethodDeclaration(node) ||
          ts.isGetAccessorDeclaration(node) ||
          ts.isSetAccessorDeclaration(node) ||
          ts.isPropertyDeclaration(node)) &&
        !ts.isComputedPropertyName(node.name)
      ) {
        // Non-computed member names are syntax-level property keys, not constants.
        // Encrypting numeric/string names would replace a PropertyName with a call expression.
        return ts.visitEachChild(node, (child) => (child === node.name ? child : visit(child)), context);
      }

      if (ts.isCaseClause(node)) {
        // Keep switch case literals intact so switch dispatch stays valid
        return f.updateCaseClause(
          node,
          node.expression,
          ts.visitNodes(node.statements, visit)
        );
      }

      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "__jsc_req"
      ) {
        return node;
      }

      if (ts.isStringLiteral(node)) {
        if (
          isDirectiveString(node) ||
          isExternalRequireArg(node) ||
          !shouldEncodeString(node.text, node)
        ) return node;
        return makeDecCall(f, 0, Buffer.from(node.text, "utf8"));
      }

      if (ts.isNoSubstitutionTemplateLiteral(node)) {
        if (!shouldEncodeString(node.text, node)) return node;
        return makeDecCall(f, 0, Buffer.from(node.text, "utf8"));
      }

      if (ts.isTemplateExpression(node)) {
        if (stringsOnly) return ts.visitEachChild(node, visit, context);
        // Convert `a${x}b` into _dec(...) + String(x) + _dec(...)
        const parts = [];
        if (node.head.text.length > 0) {
          parts.push(makeDecCall(f, 0, Buffer.from(node.head.text, "utf8")));
        } else {
          parts.push(f.createStringLiteral(""));
        }
        for (const span of node.templateSpans) {
          parts.push(
            f.createCallExpression(f.createIdentifier("String"), undefined, [
              ts.visitNode(span.expression, visit),
            ])
          );
          if (span.literal.text.length > 0) {
            parts.push(makeDecCall(f, 0, Buffer.from(span.literal.text, "utf8")));
          }
        }
        return parts.reduce((acc, cur) => f.createBinaryExpression(acc, ts.SyntaxKind.PlusToken, cur));
      }

      if (ts.isNumericLiteral(node)) {
        if (stringsOnly) return node;
        const val = Number(node.text);
        if (Number.isFinite(val) && (!Number.isInteger(val) || Math.abs(val) > 15)) {
          const buf = Buffer.allocUnsafe(8);
          buf.writeDoubleBE(val, 0);
          return makeDecCall(f, 1, buf);
        }
        return node;
      }

      if (ts.isRegularExpressionLiteral(node)) {
        if (stringsOnly) return node;
        const raw = node.text;
        const lastSlash = raw.lastIndexOf("/");
        const pat = raw.slice(1, lastSlash);
        const flags = raw.slice(lastSlash + 1);
        return f.createNewExpression(f.createIdentifier("RegExp"), undefined, [
          makeDecCall(f, 0, Buffer.from(pat, "utf8")),
          makeDecCall(f, 0, Buffer.from(flags, "utf8")),
        ]);
      }

      return ts.visitEachChild(node, visit, context);
    }

    return (root) => ts.visitNode(root, visit);
  };

  const result = ts.transform(sf, [transformer]);
  const printer = ts.createPrinter({ removeComments: true });
  const bodyCode = printer.printFile(result.transformed[0]);
  result.dispose();

  if (hexItems.length === 0) {
    return { source: bodyCode, skipFnNames: new Set() };
  }

  const keyArr = `[${Array.from(key).join(",")}]`;
  const tableCode = "[" + hexItems.map(encodePoolEntry).join(",") + "]";
  const decoderHeader = `
var ${tblName} = ${tableCode};
var ${cacheName} = {};
function ${fnName}(_i, _knd) {
  if (Object.prototype.hasOwnProperty.call(${cacheName}, _i)) return ${cacheName}[_i];
  var _hx = ${tblName}[_i];
  if (Array.isArray(_hx)) {
    var _parts = [];
    for (var _pi = 0; _pi < _hx.length; _pi++) _parts[_hx[_pi][0]] = _hx[_pi][1];
    _hx = _parts.join("");
  }
  var _n = _hx.length >> 1;
  var _raw = new Uint8Array(_n);
  var _k = ${keyArr};
  var _kl = _k.length;
  var _p = _k[0];
  for (var _j = 0; _j < _n; _j++) {
    var _c = parseInt(_hx.substr(_j << 1, 2), 16);
    var _t = _c ^ _k[_j % _kl] ^ _p;
    _raw[_j] = ((_t - ${add}) * ${invMul}) & 255;
    _p = _c;
  }
  var _res;
  if (_knd === 0) {
    _res = new TextDecoder("utf-8", { ignoreBOM: true }).decode(_raw);
  } else {
    _res = new DataView(_raw.buffer, _raw.byteOffset, _raw.byteLength).getFloat64(0, false);
  }
  ${cacheName}[_i] = _res;
  return _res;
}
`.trim();

  // Keep "use strict"; at very top if present
  const lines = bodyCode.split("\n");
  if (lines[0] && (lines[0].trim() === '"use strict";' || lines[0].trim() === "'use strict';")) {
    return {
      source: lines[0] + "\n" + decoderHeader + "\n" + lines.slice(1).join("\n"),
      skipFnNames: new Set([fnName]),
      decoderName: fnName,
    };
  }
  return {
    source: decoderHeader + "\n" + bodyCode,
    skipFnNames: new Set([fnName]),
    decoderName: fnName,
  };
}

// ---------------------------------------------------------------------------
// Pass 3: AST Control-Flow Flattening (ES5-safe hoisting + shuffled dispatcher)
// ---------------------------------------------------------------------------

function hoistFunctionDeclsAndVars(ts, f, context, statements) {
  const hoistedVars = new Set();
  const hoistedFns = [];

  function stripVarDecls(node) {
    if (
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isClassDeclaration(node) ||
      ts.isClassExpression(node)
    ) {
      return node;
    }

    if (ts.isFunctionDeclaration(node)) {
      if (node.name) {
        hoistedVars.add(node.name.text);
        const fnExpr = f.createFunctionExpression(
          node.modifiers,
          node.asteriskToken,
          node.name,
          node.typeParameters,
          node.parameters,
          node.type,
          node.body
        );
        return f.createExpressionStatement(
          f.createBinaryExpression(
            f.createIdentifier(node.name.text),
            ts.SyntaxKind.EqualsToken,
            fnExpr
          )
        );
      }
      return node;
    }

    if (ts.isVariableStatement(node)) {
      const list = node.declarationList;
      if (!(list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const))) {
        const assigns = [];
        for (const decl of list.declarations) {
          collectBindingTargetNames(ts, decl.name, hoistedVars);
          if (decl.initializer && ts.isIdentifier(decl.name)) {
            assigns.push(
              f.createBinaryExpression(
                f.createIdentifier(decl.name.text),
                ts.SyntaxKind.EqualsToken,
                decl.initializer
              )
            );
          }
        }
        if (assigns.length === 0) return f.createEmptyStatement();
        const combined = assigns.reduce((a, b) =>
          f.createBinaryExpression(a, ts.SyntaxKind.CommaToken, b)
        );
        return f.createExpressionStatement(combined);
      }
    }

    if (ts.isForStatement(node) && node.initializer && ts.isVariableDeclarationList(node.initializer)) {
      const list = node.initializer;
      if (!(list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const))) {
        const assigns = [];
        for (const decl of list.declarations) {
          collectBindingTargetNames(ts, decl.name, hoistedVars);
          if (decl.initializer && ts.isIdentifier(decl.name)) {
            assigns.push(
              f.createBinaryExpression(
                f.createIdentifier(decl.name.text),
                ts.SyntaxKind.EqualsToken,
                decl.initializer
              )
            );
          }
        }
        const newInit =
          assigns.length > 0
            ? assigns.reduce((a, b) => f.createBinaryExpression(a, ts.SyntaxKind.CommaToken, b))
            : undefined;
        return f.updateForStatement(
          node,
          newInit,
          node.condition,
          node.incrementor,
          ts.visitNode(node.statement, stripVarDecls)
        );
      }
    }

    if (ts.isForInStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const list = node.initializer;
      if (!(list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) && list.declarations.length === 1) {
        const decl = list.declarations[0];
        if (ts.isIdentifier(decl.name)) {
          hoistedVars.add(decl.name.text);
          return f.updateForInStatement(
            node,
            f.createIdentifier(decl.name.text),
            node.expression,
            ts.visitNode(node.statement, stripVarDecls)
          );
        }
      }
    }

    return ts.visitEachChild(node, stripVarDecls, context);
  }

  const cleaned = [];
  for (const stmt of statements) {
    if (ts.isFunctionDeclaration(stmt)) {
      hoistedFns.push(stmt);
      continue;
    }
    const s = stripVarDecls(stmt);
    if (!ts.isEmptyStatement(s)) cleaned.push(s);
  }

  const varDeclStmt =
    hoistedVars.size > 0
      ? [
          f.createVariableStatement(
            undefined,
            f.createVariableDeclarationList(
              [...hoistedVars].map((n) => f.createVariableDeclaration(f.createIdentifier(n))),
              ts.NodeFlags.None
            )
          ),
        ]
      : [];

  return { hoistedDecls: [...varDeclStmt, ...hoistedFns], cleaned };
}

function hasGuardJump(ts, node) {
  let found = false;
  function scan(n, inTryOrSwitch) {
    if (found) return;
    if (
      ts.isFunctionDeclaration(n) ||
      ts.isFunctionExpression(n) ||
      ts.isArrowFunction(n) ||
      ts.isWhileStatement(n) ||
      ts.isDoStatement(n) ||
      ts.isForStatement(n) ||
      ts.isForInStatement(n) ||
      ts.isForOfStatement(n)
    ) {
      return;
    }
    if ((ts.isBreakStatement(n) || ts.isContinueStatement(n)) && !n.label && inTryOrSwitch) {
      found = true;
      return;
    }
    if (ts.isLabeledStatement(n) || ts.isWithStatement(n)) {
      found = true;
      return;
    }
    const guarded =
      inTryOrSwitch || ts.isTryStatement(n) || ts.isSwitchStatement(n);
    ts.forEachChild(n, (c) => scan(c, guarded));
  }
  scan(node, false);
  return found;
}

function hasLexicalBlockDecls(ts, stmts) {
  return stmts.some(
    (s) =>
      (ts.isVariableStatement(s) &&
        Boolean(s.declarationList.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const))) ||
      ts.isClassDeclaration(s)
  );
}

function flattenModuleControlFlow(source, filePath, rng, factory, skipFnNames, includeFnNames) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  const skip = skipFnNames || new Set();
  const include = includeFnNames ? new Set(includeFnNames) : null;

  const transformer = (context) => {
    const { factory: f } = context;

    function flattenBody(stmts) {
      if (hasLexicalBlockDecls(ts, stmts)) return null;
      const { hoistedDecls, cleaned } = hoistFunctionDeclsAndVars(ts, f, context, stmts);
      if (cleaned.length === 0) return null;

      const stateVar = factory.fresh("_st");
      const mask = rng.int(0x10000, 0x3fffffff);
      const usedIds = new Set();
      const blocks = new Map();

      function newId() {
        while (true) {
          const id = rng.int(0x10000, 0x3fffffff);
          if (!usedIds.has(id)) {
            usedIds.add(id);
            return id;
          }
        }
      }

      function setState(targetId) {
        return f.createExpressionStatement(
          f.createBinaryExpression(
            f.createIdentifier(stateVar),
            ts.SyntaxKind.EqualsToken,
            f.createNumericLiteral(targetId ^ mask)
          )
        );
      }

      function toStmtList(stmt) {
        if (!stmt) return [];
        return ts.isBlock(stmt) ? [...stmt.statements] : [stmt];
      }

      function buildSeq(list, nextId, breakId, continueId) {
        if (!list || list.length === 0) return nextId;
        let fallthrough = nextId;
        for (let i = list.length - 1; i >= 0; i--) {
          const s = list[i];
          if (ts.isEmptyStatement(s)) continue;
          if (ts.isBlock(s) && !hasLexicalBlockDecls(ts, s.statements)) {
            fallthrough = buildSeq([...s.statements], fallthrough, breakId, continueId);
          } else if (ts.isIfStatement(s)) {
            const thenEntry = buildSeq(toStmtList(s.thenStatement), fallthrough, breakId, continueId);
            const elseEntry = s.elseStatement
              ? buildSeq(toStmtList(s.elseStatement), fallthrough, breakId, continueId)
              : fallthrough;
            const cid = newId();
            blocks.set(cid, [
              f.createIfStatement(
                s.expression,
                f.createBlock([setState(thenEntry)], true),
                f.createBlock([setState(elseEntry)], true)
              ),
            ]);
            fallthrough = cid;
          } else if (ts.isWhileStatement(s) && !hasGuardJump(ts, s.statement)) {
            const cid = newId();
            const bodyEntry = buildSeq(toStmtList(s.statement), cid, fallthrough, cid);
            blocks.set(cid, [
              f.createIfStatement(
                s.expression,
                f.createBlock([setState(bodyEntry)], true),
                f.createBlock([setState(fallthrough)], true)
              ),
            ]);
            fallthrough = cid;
          } else if (ts.isDoStatement(s) && !hasGuardJump(ts, s.statement)) {
            const cid = newId();
            const bodyEntry = buildSeq(toStmtList(s.statement), cid, fallthrough, cid);
            blocks.set(cid, [
              f.createIfStatement(
                s.expression,
                f.createBlock([setState(bodyEntry)], true),
                f.createBlock([setState(fallthrough)], true)
              ),
            ]);
            fallthrough = bodyEntry;
          } else if (ts.isForStatement(s) && !hasGuardJump(ts, s.statement)) {
            const cid = newId();
            let stepId = cid;
            if (s.incrementor) {
              stepId = newId();
              blocks.set(stepId, [f.createExpressionStatement(s.incrementor), setState(cid)]);
            }
            const bodyEntry = buildSeq(toStmtList(s.statement), stepId, fallthrough, stepId);
            blocks.set(cid, [
              s.condition
                ? f.createIfStatement(
                    s.condition,
                    f.createBlock([setState(bodyEntry)], true),
                    f.createBlock([setState(fallthrough)], true)
                  )
                : setState(bodyEntry),
            ]);
            if (s.initializer && !ts.isVariableDeclarationList(s.initializer)) {
              const initId = newId();
              blocks.set(initId, [f.createExpressionStatement(s.initializer), setState(cid)]);
              fallthrough = initId;
            } else {
              fallthrough = cid;
            }
          } else if (ts.isBreakStatement(s) && !s.label && breakId !== null) {
            const bid = newId();
            blocks.set(bid, [setState(breakId)]);
            fallthrough = bid;
          } else if (ts.isContinueStatement(s) && !s.label && continueId !== null) {
            const bid = newId();
            blocks.set(bid, [setState(continueId)]);
            fallthrough = bid;
          } else if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) {
            const bid = newId();
            blocks.set(bid, [s]);
            fallthrough = bid;
          } else {
            const bid = newId();
            blocks.set(bid, [s, setState(fallthrough)]);
            fallthrough = bid;
          }
        }
        return fallthrough;
      }

      const exitId = newId();
      const entryId = buildSeq(cleaned, exitId, null, null);
      if (blocks.size === 0) return null;

      const entries = rng.shuffle([...blocks.entries()]);
      let dispatchIf = null;
      for (let i = entries.length - 1; i >= 0; i--) {
        const [blkId, blkBody] = entries[i];
        const cond = f.createBinaryExpression(
          f.createParenthesizedExpression(
            f.createBinaryExpression(
              f.createIdentifier(stateVar),
              ts.SyntaxKind.CaretToken,
              f.createNumericLiteral(mask)
            )
          ),
          ts.SyntaxKind.EqualsEqualsEqualsToken,
          f.createNumericLiteral(blkId)
        );
        const elseStmt = dispatchIf || f.createBlock([setState(exitId)], true);
        dispatchIf = f.createIfStatement(cond, f.createBlock(blkBody, true), elseStmt);
      }

      const initStateVar = f.createVariableStatement(
        undefined,
        f.createVariableDeclarationList(
          [
            f.createVariableDeclaration(
              f.createIdentifier(stateVar),
              undefined,
              undefined,
              f.createNumericLiteral(entryId ^ mask)
            ),
          ],
          ts.NodeFlags.None
        )
      );

      const loop = f.createWhileStatement(
        f.createBinaryExpression(
          f.createParenthesizedExpression(
            f.createBinaryExpression(
              f.createIdentifier(stateVar),
              ts.SyntaxKind.CaretToken,
              f.createNumericLiteral(mask)
            )
          ),
          ts.SyntaxKind.ExclamationEqualsEqualsToken,
          f.createNumericLiteral(exitId)
        ),
        f.createBlock([dispatchIf], true)
      );

      return [...hoistedDecls, initStateVar, loop];
    }

    function visit(node) {
      const updated = ts.visitEachChild(node, visit, context);
      if (
        (ts.isFunctionDeclaration(updated) ||
          ts.isFunctionExpression(updated) ||
          ts.isArrowFunction(updated)) &&
        updated.body &&
        ts.isBlock(updated.body)
      ) {
        const fnName = updated.name && ts.isIdentifier(updated.name) ? updated.name.text : null;
        if (fnName && skip.has(fnName)) return updated;
        if (include && (!fnName || !include.has(fnName))) return updated;
        const stmts = updated.body.statements;
        const hasBranch = stmts.some(
          (s) =>
            ts.isIfStatement(s) ||
            ts.isWhileStatement(s) ||
            ts.isForStatement(s) ||
            ts.isDoStatement(s)
        );
        if (stmts.length < 2 && !hasBranch) return updated;

        const flattened = flattenBody(stmts);
        if (!flattened) return updated;
        const newBody = f.createBlock(flattened, true);

        if (ts.isFunctionDeclaration(updated)) {
          return f.updateFunctionDeclaration(
            updated,
            updated.modifiers,
            updated.asteriskToken,
            updated.name,
            updated.typeParameters,
            updated.parameters,
            updated.type,
            newBody
          );
        }
        if (ts.isFunctionExpression(updated)) {
          return f.updateFunctionExpression(
            updated,
            updated.modifiers,
            updated.asteriskToken,
            updated.name,
            updated.typeParameters,
            updated.parameters,
            updated.type,
            newBody
          );
        }
        return f.updateArrowFunction(
          updated,
          updated.modifiers,
          updated.typeParameters,
          updated.parameters,
          updated.type,
          updated.equalsGreaterThanToken,
          newBody
        );
      }
      return updated;
    }

    return (root) => ts.visitNode(root, visit);
  };

  const result = ts.transform(sf, [transformer]);
  const printer = ts.createPrinter({ removeComments: true });
  const text = printer.printFile(result.transformed[0]);
  result.dispose();
  return text;
}

function obfuscateModuleAST(modRec, options = {}, sharedState = {}) {
  if (modRec.isJson) {
    return { ...modRec, obfuscatedSource: modRec.loweredSource };
  }

  const rng = sharedState.rng || createRng(options.seed);
  const factory = sharedState.factory || new NameFactory(rng);

  let code = modRec.loweredSource;
  if (options.enableRename !== false) {
    code = renameModuleAST(code, modRec.filePath, rng, factory, options.preserve, modRec);
  }
  let skipFlatten = new Set();
  if (options.enableConstEnc !== false) {
    const res = encryptModuleConstants(code, modRec.filePath, rng, factory);
    code = res.source;
    skipFlatten = res.skipFnNames;
  }
  if (options.enableFlatten !== false) {
    code = flattenModuleControlFlow(code, modRec.filePath, rng, factory, skipFlatten);
  }

  return {
    ...modRec,
    obfuscatedSource: code,
  };
}

module.exports = {
  createRng,
  NameFactory,
  renameModuleAST,
  renameBlockScopedFunctionsOnly,
  encryptModuleConstants,
  flattenModuleControlFlow,
  obfuscateModuleAST,
};
