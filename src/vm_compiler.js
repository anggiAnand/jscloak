"use strict";

const { getTypeScript } = require("./ts_loader");
const {
  createVmOpcodeSchema,
  VM_IMAGE_MAGIC_V2,
  VM_FUSED_BINARY_OPS,
  VM_FUSED_BINARY_OPCODE_NAMES,
} = require("./vm_image");

// Canonical opcode names; mapped to a random shuffled 0..255 byte table per build.
const OPCODE_NAMES = [
  "CONST",
  "GET_LOC",
  "SET_LOC",
  "GET_UP",
  "SET_UP",
  "GET_GLOBAL",
  "SET_GLOBAL",
  "TYPEOF_GLOBAL",
  "GET_THIS",
  "GET_ARGS",
  "GET_SELF",
  "POP",
  "DUP",
  "DUP2",
  "SWAP",
  "NEW_OBJ",
  "NEW_ARR",
  "GET_PROP",
  "SET_PROP",
  "DEL_PROP",
  "NEW_REGEX",
  "NEG",
  "POS",
  "NOT",
  "BIT_NOT",
  "TYPEOF",
  "VOID",
  "ADD",
  "SUB",
  "MUL",
  "DIV",
  "MOD",
  "POW",
  "BIT_AND",
  "BIT_OR",
  "BIT_XOR",
  "SHL",
  "SHR",
  "USHR",
  "EQ",
  "NEQ",
  "SEQ",
  "SNEQ",
  "LT",
  "LTE",
  "GT",
  "GTE",
  "IN",
  "INSTANCEOF",
  ...VM_FUSED_BINARY_OPCODE_NAMES,
  "JMP",
  "JMP_FALSE",
  "JMP_TRUE",
  "PUSH_TRY",
  "POP_TRY",
  "THROW",
  "RET",
  "CALL",
  "CALL_METHOD",
  "NEW",
  "CLOSURE",
  "FOR_IN_KEYS",
  "GET_CTX",
];

const FUSED_BINARY_OP_IDS = new Map(VM_FUSED_BINARY_OPS.map((name, index) => [name, index]));

// Explicit binding policy for --selective / partial VM functions (AUDIT-06).
// Only "cjs" supplies the CJS module envelope; non-CJS target contexts fail loudly at build time.
const PARTIAL_VM_BINDINGS = Object.freeze({
  exports: { kind: "injected", context: "cjs", description: "CommonJS module exports object" },
  module: { kind: "injected", context: "cjs", description: "CommonJS module wrapper object" },
  __filename: { kind: "injected", context: "cjs", description: "Current module filename path" },
  __dirname: { kind: "injected", context: "cjs", description: "Current module directory path" },
  __jsc_req: { kind: "rewritten", context: "cjs", description: "Validated internal bundle require shim" },
});
const VALID_TARGET_CONTEXTS = new Set(["cjs", "esm", "browser", "stripped"]);

// Constant tag types in serialized constant pool
const CONST_TAG = {
  UNDEFINED: 0,
  NULL: 1,
  FALSE: 2,
  TRUE: 3,
  NUMBER: 4,
  STRING: 5,
  BIGINT: 6,
};

function createOpcodeTable(rng) {
  const bytePool = Array.from({ length: 256 }, (_, i) => i);
  rng.shuffle(bytePool);
  const nameToByte = {};
  const byteToName = {};
  for (let i = 0; i < OPCODE_NAMES.length; i++) {
    const b = bytePool[i];
    nameToByte[OPCODE_NAMES[i]] = b;
    byteToName[b] = OPCODE_NAMES[i];
  }
  return { nameToByte, byteToName };
}

function createConstPool() {
  const items = [];
  const indexMap = new Map();

  function add(kind, val) {
    let key;
    if (kind === CONST_TAG.UNDEFINED) key = "u";
    else if (kind === CONST_TAG.NULL) key = "n";
    else if (kind === CONST_TAG.FALSE) key = "b:0";
    else if (kind === CONST_TAG.TRUE) key = "b:1";
    else if (kind === CONST_TAG.NUMBER) key = `d:${Object.is(val, -0) ? "-0" : val}`;
    else if (kind === CONST_TAG.BIGINT) key = `bi:${val}`;
    else key = `s:${val}`;

    if (indexMap.has(key)) return indexMap.get(key);
    const idx = items.length;
    indexMap.set(key, idx);
    items.push({ kind, val });
    return idx;
  }

  return {
    items,
    addUndefined: () => add(CONST_TAG.UNDEFINED, undefined),
    addNull: () => add(CONST_TAG.NULL, null),
    addBool: (b) => add(b ? CONST_TAG.TRUE : CONST_TAG.FALSE, Boolean(b)),
    addNumber: (n) => add(CONST_TAG.NUMBER, Number(n)),
    addString: (s) => add(CONST_TAG.STRING, String(s)),
    addBigInt: (s) => add(CONST_TAG.BIGINT, String(s)),
  };
}

function collectPatternNames(ts, pat, out) {
  if (!pat) return;
  if (ts.isIdentifier(pat)) out.add(pat.text);
  else if (ts.isObjectBindingPattern(pat) || ts.isArrayBindingPattern(pat)) {
    for (const el of pat.elements) {
      if (ts.isBindingElement(el)) collectPatternNames(ts, el.name, out);
    }
  }
}

function collectFnVarAndInnerFns(ts, stmts) {
  const vars = new Set();
  const innerFnDecls = [];
  const unsupportedNodes = [];
  let hasUnsupported = false;

  function markUnsupported(node, reason) {
    hasUnsupported = true;
    unsupportedNodes.push({ node, reason });
  }

  function scan(node, inBlock) {
    if (ts.isWithStatement(node)) {
      markUnsupported(node, "with statements are outside the VM bytecode subset");
      return;
    }
    if (ts.isLabeledStatement(node)) {
      markUnsupported(node, "labeled statements are outside the VM bytecode subset");
      return;
    }
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "eval"
    ) {
      markUnsupported(node, "direct eval calls are outside the VM bytecode subset");
      return;
    }
    if (ts.isFunctionDeclaration(node)) {
      if (node.asteriskToken) {
        markUnsupported(node, "generator function declarations are outside the VM bytecode subset");
        return;
      }
      if (node.modifiers && node.modifiers.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) {
        markUnsupported(node, "async function declarations are outside the VM bytecode subset");
        return;
      }
      if (node.name) {
        vars.add(node.name.text);
        if (!inBlock) innerFnDecls.push(node);
      }
      return;
    }
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
      if (node.asteriskToken) {
        markUnsupported(node, "generator function expressions are outside the VM bytecode subset");
      } else if (node.modifiers && node.modifiers.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) {
        markUnsupported(node, "async function expressions are outside the VM bytecode subset");
      }
      return;
    }
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      markUnsupported(node, "class declarations/expressions are outside the VM bytecode subset");
      return;
    }
    if (ts.isVariableDeclarationList(node)) {
      for (const d of node.declarations) collectPatternNames(ts, d.name, vars);
    }
    if (ts.isCatchClause(node) && node.variableDeclaration) {
      collectPatternNames(ts, node.variableDeclaration.name, vars);
    }
    if (ts.isTryStatement(node) && node.finallyBlock) {
      // Supported cleanly via finally unwinding on normal, throw, return, and loop-jump paths
    }

    if (ts.isBlock(node)) {
      ts.forEachChild(node, (c) => scan(c, true));
    } else {
      ts.forEachChild(node, (c) => scan(c, inBlock));
    }
  }

  for (const s of stmts) scan(s, false);
  return { vars, innerFnDecls, hasUnsupported, unsupportedNodes };
}

function hasUseStrictDirective(ts, stmts) {
  if (!Array.isArray(stmts)) return false;
  for (const s of stmts) {
    if (!ts.isExpressionStatement(s)) break;
    const expr = s.expression;
    if (!ts.isStringLiteral(expr) && !ts.isNoSubstitutionTemplateLiteral(expr)) break;
    if (expr.text === "use strict") return true;
  }
  return false;
}

class BytecodeUnitCompiler {
  constructor(ts, opcodes, constPool, compiledFunctions) {
    this.ts = ts;
    this.opcodes = opcodes;
    this.constPool = constPool;
    this.functions = compiledFunctions;
    this.lastFailure = null;
  }

  recordFailure(functionName, node, reason) {
    if (this.lastFailure) return;
    let line = null;
    let column = null;
    try {
      const sourceFile = node && typeof node.getSourceFile === "function"
        ? node.getSourceFile()
        : null;
      if (sourceFile && node && typeof node.getStart === "function") {
        const position = node.getStart(sourceFile);
        const location = sourceFile.getLineAndCharacterOfPosition(position);
        line = location.line + 1;
        column = location.character + 1;
      }
    } catch {
      // Diagnostic location is best-effort only.
    }
    this.lastFailure = {
      functionName: functionName || "<anonymous function>",
      reason: reason || "construct is not supported by the VM bytecode compiler",
      line,
      column,
    };
  }

  compileFunction(paramNames, bodyStmts, parentScopeChain, selfName = null, compileOpts = {}) {
    const ts = this.ts;
    const functionName = compileOpts.functionName || "<anonymous function>";
    const scan = collectFnVarAndInnerFns(ts, bodyStmts);
    if (scan.hasUnsupported) {
      const unsupported = scan.unsupportedNodes[0];
      this.recordFailure(functionName, unsupported && unsupported.node, unsupported && unsupported.reason);
      return null;
    }

    const isStrict = Boolean(compileOpts.isStrict) || hasUseStrictDirective(ts, bodyStmts);
    const ctxBindings = Array.isArray(compileOpts.ctxBindings) ? compileOpts.ctxBindings : [];

    const slots = new Map();
    const numParams = paramNames.length;
    let nextSlot = 0;
    for (const p of paramNames) {
      slots.set(p, nextSlot++);
    }
    for (const b of ctxBindings) {
      if (!slots.has(b)) slots.set(b, nextSlot++);
    }
    for (const v of scan.vars) {
      if (!slots.has(v)) slots.set(v, nextSlot++);
    }
    const selfSlot = selfName && !slots.has(selfName) ? nextSlot++ : null;
    if (selfSlot !== null) slots.set(selfName, selfSlot);

    const code = [];
    const patchList = []; // { pos, targetLabel }
    const labels = new Map();
    let labelSeq = 0;

    const emitByte = (b) => code.push(b & 0xff);
    const emitOp = (name) => emitByte(this.opcodes.nameToByte[name]);
    const emitU16 = (v) => {
      emitByte(v & 0xff);
      emitByte((v >> 8) & 0xff);
    };
    const emitI32 = (v) => {
      emitByte(v & 0xff);
      emitByte((v >> 8) & 0xff);
      emitByte((v >> 16) & 0xff);
      emitByte((v >> 24) & 0xff);
    };
    const newLabel = () => labelSeq++;
    const markLabel = (lbl) => labels.set(lbl, code.length);
    const emitJump = (opName, lbl) => {
      emitOp(opName);
      const pos = code.length;
      emitI32(0);
      patchList.push({ pos, lbl });
    };
    const allocTempSlot = () => nextSlot++;

    const currentScope = { slots, selfName };
    const scopeChain = [...parentScopeChain, currentScope];

    const resolveVar = (name) => {
      if (slots.has(name)) return { kind: "loc", slot: slots.get(name) };
      for (let depth = 1; depth <= parentScopeChain.length; depth++) {
        const outer = parentScopeChain[parentScopeChain.length - depth];
        if (outer.slots.has(name)) {
          return { kind: "up", depth, slot: outer.slots.get(name) };
        }
        if (outer.selfName === name) {
          // Outer named function expression: handled by upvalue if stored or fallback
        }
      }
      if (selfName && name === selfName) return { kind: "self" };
      return { kind: "global", name };
    };

    const emitGetVar = (name) => {
      if (name === "arguments" && !slots.has("arguments")) {
        emitOp("GET_ARGS");
        return;
      }
      const r = resolveVar(name);
      if (r.kind === "loc") {
        emitOp("GET_LOC");
        emitU16(r.slot);
      } else if (r.kind === "up") {
        emitOp("GET_UP");
        emitU16(r.depth);
        emitU16(r.slot);
      } else if (r.kind === "self") {
        emitOp("GET_SELF");
      } else {
        emitOp("GET_GLOBAL");
        emitU16(this.constPool.addString(r.name));
      }
    };

    const emitSetVar = (name) => {
      const r = resolveVar(name);
      if (r.kind === "loc") {
        emitOp("SET_LOC");
        emitU16(r.slot);
      } else if (r.kind === "up") {
        emitOp("SET_UP");
        emitU16(r.depth);
        emitU16(r.slot);
      } else {
        emitOp("SET_GLOBAL");
        emitU16(this.constPool.addString(name));
        emitByte(isStrict ? 1 : 0);
      }
    };

    const compileFnNode = (fnNode) => {
      const pNames = fnNode.parameters.map((p) =>
        ts.isIdentifier(p.name) ? p.name.text : "__unused"
      );
      const stmts = fnNode.body && ts.isBlock(fnNode.body) ? [...fnNode.body.statements] : [];
      const sName =
        ts.isFunctionExpression(fnNode) && fnNode.name && ts.isIdentifier(fnNode.name)
          ? fnNode.name.text
          : null;
      let nestedName = fnNode.name && ts.isIdentifier(fnNode.name)
        ? fnNode.name.text
        : null;
      if (!nestedName && fnNode.parent && ts.isVariableDeclaration(fnNode.parent) &&
          ts.isIdentifier(fnNode.parent.name)) {
        nestedName = fnNode.parent.name.text;
      }
      if (!nestedName) nestedName = "<anonymous nested function>";
      return this.compileFunction(pNames, stmts, scopeChain, sName, {
        isStrict,
        functionName: nestedName,
      });
    };

    // Bind named FunctionExpression self-reference into its local slot so inner closures capture it
    if (selfSlot !== null) {
      emitOp("GET_SELF");
      emitOp("SET_LOC");
      emitU16(selfSlot);
      emitOp("POP");
    }

    // Hoist direct inner FunctionDeclarations first
    const hoistedTopFns = new Set(scan.innerFnDecls);
    for (const fnDecl of scan.innerFnDecls) {
      const fnIdx = compileFnNode(fnDecl);
      if (fnIdx === null) return null;
      emitOp("CLOSURE");
      emitU16(fnIdx);
      emitSetVar(fnDecl.name.text);
      emitOp("POP");
    }

    // Fail fast at VM entry if a --selective / partial VM function requires CJS bindings
    // that were omitted or stripped from the 4th __jsc_vm(_fn, _this, _args, _modCtx) slot.
    if (ctxBindings.length > 0) {
      const ctxOkLbl = newLabel();
      emitOp("GET_CTX");
      emitOp("CONST");
      emitU16(this.constPool.addUndefined());
      emitOp("EQ");
      emitJump("JMP_FALSE", ctxOkLbl);
      emitOp("GET_GLOBAL");
      emitU16(this.constPool.addString("ReferenceError"));
      emitOp("CONST");
      emitU16(
        this.constPool.addString(
          `Missing partial VM context for binding(s): ${ctxBindings.join(", ")}`
        )
      );
      emitOp("NEW");
      emitU16(1);
      emitOp("THROW");
      markLabel(ctxOkLbl);

      for (const bName of ctxBindings) {
        const hasKeyLbl = newLabel();
        const throwSlotLbl = newLabel();
        emitOp("CONST");
        emitU16(this.constPool.addString(bName));
        emitOp("GET_CTX");
        emitOp("IN");
        emitJump("JMP_FALSE", throwSlotLbl);

        emitOp("GET_CTX");
        emitOp("CONST");
        emitU16(this.constPool.addString(bName));
        emitOp("GET_PROP");
        emitOp("DUP");
        emitOp("CONST");
        emitU16(this.constPool.addUndefined());
        emitOp("SNEQ");
        emitJump("JMP_TRUE", hasKeyLbl);
        emitOp("POP");

        markLabel(throwSlotLbl);
        emitOp("GET_GLOBAL");
        emitU16(this.constPool.addString("ReferenceError"));
        emitOp("CONST");
        emitU16(this.constPool.addString(`Missing partial VM binding '${bName}'`));
        emitOp("NEW");
        emitU16(1);
        emitOp("THROW");

        markLabel(hasKeyLbl);
        emitOp("SET_LOC");
        emitU16(slots.get(bName));
        emitOp("POP");
      }
    }

    const breakStack = [];
    const continueStack = [];
    const activeFinallies = []; // { finallyBlock, breakDepth, contDepth, hasTry }
    const activeTryHandlers = []; // plain try/catch handlers that must be popped on non-local exits

    const emitFinalliesFromDepth = (minBreakDepth, minContDepth, isReturn) => {
      for (let i = activeTryHandlers.length - 1; i >= 0; i--) {
        const handler = activeTryHandlers[i];
        const shouldPop = isReturn ||
          (minBreakDepth !== null && handler.breakDepth >= minBreakDepth) ||
          (minContDepth !== null && handler.contDepth >= minContDepth);
        if (!shouldPop) continue;
        emitOp("POP_TRY");
      }
      const snapshot = [...activeFinallies];
      try {
        for (let i = snapshot.length - 1; i >= 0; i--) {
          const af = snapshot[i];
          const shouldRun =
            isReturn ||
            (minBreakDepth !== null && af.breakDepth >= minBreakDepth) ||
            (minContDepth !== null && af.contDepth >= minContDepth);
          if (!shouldRun) break;
          // Exclude current & inner finallies while compiling this finally body to avoid recursion
          activeFinallies.length = i;
          if (af.hasTry) emitOp("POP_TRY");
          if (!compileStmt(af.finallyBlock)) return false;
        }
        return true;
      } finally {
        activeFinallies.splice(0, activeFinallies.length, ...snapshot);
      }
    };

    const compileExpr = (expr) => {
      if (ts.isParenthesizedExpression(expr)) {
        return compileExpr(expr.expression);
      }
      if (ts.isNumericLiteral(expr)) {
        emitOp("CONST");
        emitU16(this.constPool.addNumber(Number(expr.text)));
        return true;
      }
      if (ts.isBigIntLiteral(expr)) {
        emitOp("CONST");
        emitU16(this.constPool.addBigInt(expr.text.slice(0, -1)));
        return true;
      }
      if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
        emitOp("CONST");
        emitU16(this.constPool.addString(expr.text));
        return true;
      }
      if (expr.kind === ts.SyntaxKind.TrueKeyword) {
        emitOp("CONST");
        emitU16(this.constPool.addBool(true));
        return true;
      }
      if (expr.kind === ts.SyntaxKind.FalseKeyword) {
        emitOp("CONST");
        emitU16(this.constPool.addBool(false));
        return true;
      }
      if (expr.kind === ts.SyntaxKind.NullKeyword) {
        emitOp("CONST");
        emitU16(this.constPool.addNull());
        return true;
      }
      if (expr.kind === ts.SyntaxKind.ThisKeyword) {
        emitOp("GET_THIS");
        return true;
      }
      if (ts.isIdentifier(expr)) {
        if (expr.text === "undefined") {
          emitOp("CONST");
          emitU16(this.constPool.addUndefined());
        } else {
          emitGetVar(expr.text);
        }
        return true;
      }
      if (ts.isRegularExpressionLiteral(expr)) {
        const raw = expr.text;
        const slash = raw.lastIndexOf("/");
        emitOp("CONST");
        emitU16(this.constPool.addString(raw.slice(1, slash)));
        emitOp("CONST");
        emitU16(this.constPool.addString(raw.slice(slash + 1)));
        emitOp("NEW_REGEX");
        return true;
      }
      if (ts.isArrayLiteralExpression(expr)) {
        for (const el of expr.elements) {
          if (ts.isOmittedExpression(el)) {
            emitOp("CONST");
            emitU16(this.constPool.addUndefined());
          } else if (ts.isSpreadElement(el)) {
            return false;
          } else {
            if (!compileExpr(el)) return false;
          }
        }
        emitOp("NEW_ARR");
        emitU16(expr.elements.length);
        return true;
      }
      if (ts.isObjectLiteralExpression(expr)) {
        emitOp("NEW_OBJ");
        const emitKeyExpr = (nameNode) => {
          if (ts.isComputedPropertyName(nameNode)) {
            return compileExpr(nameNode.expression);
          }
          if (ts.isIdentifier(nameNode) || ts.isStringLiteral(nameNode)) {
            emitOp("CONST");
            emitU16(this.constPool.addString(nameNode.text));
            return true;
          }
          if (ts.isNumericLiteral(nameNode)) {
            emitOp("CONST");
            emitU16(this.constPool.addString(String(Number(nameNode.text))));
            return true;
          }
          return false;
        };

        // Group static get/set accessors by key name so { get x(){}, set x(v){} } preserve both
        const accessorGroups = new Map();
        for (const prop of expr.properties) {
          if (ts.isGetAccessorDeclaration(prop) || ts.isSetAccessorDeclaration(prop)) {
            if (ts.isComputedPropertyName(prop.name)) {
              const idx = accessorGroups.size;
              accessorGroups.set(`__comp_${idx}`, { nameNode: prop.name, get: null, set: null });
              const rec = accessorGroups.get(`__comp_${idx}`);
              if (ts.isGetAccessorDeclaration(prop)) rec.get = prop;
              else rec.set = prop;
            } else {
              const k = ts.isNumericLiteral(prop.name)
                ? String(Number(prop.name.text))
                : prop.name.text;
              if (!accessorGroups.has(k)) {
                accessorGroups.set(k, { nameNode: prop.name, get: null, set: null });
              }
              const rec = accessorGroups.get(k);
              if (ts.isGetAccessorDeclaration(prop)) rec.get = prop;
              else rec.set = prop;
            }
          }
        }
        const emittedAccessors = new Set();

        for (const prop of expr.properties) {
          if (ts.isPropertyAssignment(prop)) {
            emitOp("DUP");
            if (!emitKeyExpr(prop.name)) return false;
            if (!compileExpr(prop.initializer)) return false;
            emitOp("SET_PROP");
            emitOp("POP");
          } else if (ts.isGetAccessorDeclaration(prop) || ts.isSetAccessorDeclaration(prop)) {
            const k = ts.isComputedPropertyName(prop.name)
              ? null
              : ts.isNumericLiteral(prop.name)
              ? String(Number(prop.name.text))
              : prop.name.text;
            let rec = null;
            if (k !== null) {
              if (emittedAccessors.has(k)) continue;
              emittedAccessors.add(k);
              rec = accessorGroups.get(k);
            } else {
              rec = {
                nameNode: prop.name,
                get: ts.isGetAccessorDeclaration(prop) ? prop : null,
                set: ts.isSetAccessorDeclaration(prop) ? prop : null,
              };
            }
            // Stack: Object.defineProperty(obj, key, { get, set, enumerable: true, configurable: true })
            emitOp("DUP"); // preserve obj on stack below call
            const objTemp = allocTempSlot();
            emitOp("SET_LOC");
            emitU16(objTemp);
            emitOp("POP");
            emitOp("GET_GLOBAL");
            emitU16(this.constPool.addString("Object"));
            emitOp("CONST");
            emitU16(this.constPool.addString("defineProperty"));
            emitOp("GET_LOC");
            emitU16(objTemp);
            if (!emitKeyExpr(rec.nameNode)) return false;
            emitOp("NEW_OBJ");
            if (rec.get) {
              const gIdx = compileFnNode(rec.get);
              if (gIdx === null) return false;
              emitOp("DUP");
              emitOp("CONST");
              emitU16(this.constPool.addString("get"));
              emitOp("CLOSURE");
              emitU16(gIdx);
              emitOp("SET_PROP");
              emitOp("POP");
            }
            if (rec.set) {
              const sIdx = compileFnNode(rec.set);
              if (sIdx === null) return false;
              emitOp("DUP");
              emitOp("CONST");
              emitU16(this.constPool.addString("set"));
              emitOp("CLOSURE");
              emitU16(sIdx);
              emitOp("SET_PROP");
              emitOp("POP");
            }
            for (const flagName of ["enumerable", "configurable"]) {
              emitOp("DUP");
              emitOp("CONST");
              emitU16(this.constPool.addString(flagName));
              emitOp("CONST");
              emitU16(this.constPool.addBool(true));
              emitOp("SET_PROP");
              emitOp("POP");
            }
            emitOp("CALL_METHOD");
            emitU16(3);
            emitOp("POP");
          } else {
            return false;
          }
        }
        return true;
      }
      if (ts.isPropertyAccessExpression(expr)) {
        if (!compileExpr(expr.expression)) return false;
        emitOp("CONST");
        emitU16(this.constPool.addString(expr.name.text));
        emitOp("GET_PROP");
        return true;
      }
      if (ts.isElementAccessExpression(expr)) {
        if (!compileExpr(expr.expression)) return false;
        if (!compileExpr(expr.argumentExpression)) return false;
        emitOp("GET_PROP");
        return true;
      }
      if (ts.isFunctionExpression(expr) || ts.isArrowFunction(expr)) {
        if (expr.asteriskToken || (expr.modifiers && expr.modifiers.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword))) {
          return false;
        }
        const fnIdx = compileFnNode(expr);
        if (fnIdx === null) return false;
        emitOp("CLOSURE");
        emitU16(fnIdx);
        return true;
      }
      if (ts.isPrefixUnaryExpression(expr)) {
        const op = expr.operator;
        if (op === ts.SyntaxKind.PlusPlusToken || op === ts.SyntaxKind.MinusMinusToken) {
          const deltaOp = op === ts.SyntaxKind.PlusPlusToken ? "ADD" : "SUB";
          return compileAssignTarget(expr.operand, deltaOp, null, false);
        }
        if (op === ts.SyntaxKind.ExclamationToken) {
          if (!compileExpr(expr.operand)) return false;
          emitOp("NOT");
          return true;
        }
        if (op === ts.SyntaxKind.MinusToken) {
          if (!compileExpr(expr.operand)) return false;
          emitOp("NEG");
          return true;
        }
        if (op === ts.SyntaxKind.PlusToken) {
          if (!compileExpr(expr.operand)) return false;
          emitOp("POS");
          return true;
        }
        if (op === ts.SyntaxKind.TildeToken) {
          if (!compileExpr(expr.operand)) return false;
          emitOp("BIT_NOT");
          return true;
        }
        return false;
      }
      if (ts.isPostfixUnaryExpression(expr)) {
        const op = expr.operator;
        const deltaOp = op === ts.SyntaxKind.PlusPlusToken ? "ADD" : "SUB";
        return compileAssignTarget(expr.operand, deltaOp, null, true);
      }
      if (ts.isTypeOfExpression(expr)) {
        let typeOfTarget = expr.expression;
        while (ts.isParenthesizedExpression(typeOfTarget)) typeOfTarget = typeOfTarget.expression;
        if (ts.isIdentifier(typeOfTarget) && typeOfTarget.text !== "undefined") {
          const r = resolveVar(typeOfTarget.text);
          if (r.kind === "global") {
            emitOp("TYPEOF_GLOBAL");
            emitU16(this.constPool.addString(r.name));
            return true;
          }
        }
        if (!compileExpr(expr.expression)) return false;
        emitOp("TYPEOF");
        return true;
      }
      if (ts.isVoidExpression(expr)) {
        if (!compileExpr(expr.expression)) return false;
        emitOp("VOID");
        return true;
      }
      if (ts.isDeleteExpression(expr)) {
        let target = expr.expression;
        while (ts.isParenthesizedExpression(target)) target = target.expression;
        if (ts.isPropertyAccessExpression(target)) {
          if (!compileExpr(target.expression)) return false;
          emitOp("CONST");
          emitU16(this.constPool.addString(target.name.text));
          emitOp("DEL_PROP");
          return true;
        }
        if (ts.isElementAccessExpression(target)) {
          if (!compileExpr(target.expression)) return false;
          if (!compileExpr(target.argumentExpression)) return false;
          emitOp("DEL_PROP");
          return true;
        }
        emitOp("CONST");
        emitU16(this.constPool.addBool(false));
        return true;
      }
      if (ts.isConditionalExpression(expr)) {
        const elseLbl = newLabel();
        const endLbl = newLabel();
        if (!compileExpr(expr.condition)) return false;
        emitJump("JMP_FALSE", elseLbl);
        if (!compileExpr(expr.whenTrue)) return false;
        emitJump("JMP", endLbl);
        markLabel(elseLbl);
        if (!compileExpr(expr.whenFalse)) return false;
        markLabel(endLbl);
        return true;
      }
      if (ts.isBinaryExpression(expr)) {
        const kind = expr.operatorToken.kind;
        if (kind === ts.SyntaxKind.CommaToken) {
          if (!compileExpr(expr.left)) return false;
          emitOp("POP");
          return compileExpr(expr.right);
        }
        if (kind === ts.SyntaxKind.AmpersandAmpersandToken) {
          const endLbl = newLabel();
          if (!compileExpr(expr.left)) return false;
          emitOp("DUP");
          emitJump("JMP_FALSE", endLbl);
          emitOp("POP");
          if (!compileExpr(expr.right)) return false;
          markLabel(endLbl);
          return true;
        }
        if (kind === ts.SyntaxKind.BarBarToken) {
          const endLbl = newLabel();
          if (!compileExpr(expr.left)) return false;
          emitOp("DUP");
          emitJump("JMP_TRUE", endLbl);
          emitOp("POP");
          if (!compileExpr(expr.right)) return false;
          markLabel(endLbl);
          return true;
        }
        if (kind === ts.SyntaxKind.EqualsToken) {
          return compileSimpleAssign(expr.left, expr.right);
        }
        const compoundMap = {
          [ts.SyntaxKind.PlusEqualsToken]: "ADD",
          [ts.SyntaxKind.MinusEqualsToken]: "SUB",
          [ts.SyntaxKind.AsteriskEqualsToken]: "MUL",
          [ts.SyntaxKind.SlashEqualsToken]: "DIV",
          [ts.SyntaxKind.PercentEqualsToken]: "MOD",
          [ts.SyntaxKind.AsteriskAsteriskEqualsToken]: "POW",
          [ts.SyntaxKind.AmpersandEqualsToken]: "BIT_AND",
          [ts.SyntaxKind.BarEqualsToken]: "BIT_OR",
          [ts.SyntaxKind.CaretEqualsToken]: "BIT_XOR",
          [ts.SyntaxKind.LessThanLessThanEqualsToken]: "SHL",
          [ts.SyntaxKind.GreaterThanGreaterThanEqualsToken]: "SHR",
          [ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken]: "USHR",
        };
        if (compoundMap[kind]) {
          return compileAssignTarget(expr.left, compoundMap[kind], expr.right, false);
        }

        const binMap = {
          [ts.SyntaxKind.PlusToken]: "ADD",
          [ts.SyntaxKind.MinusToken]: "SUB",
          [ts.SyntaxKind.AsteriskToken]: "MUL",
          [ts.SyntaxKind.SlashToken]: "DIV",
          [ts.SyntaxKind.PercentToken]: "MOD",
          [ts.SyntaxKind.AsteriskAsteriskToken]: "POW",
          [ts.SyntaxKind.AmpersandToken]: "BIT_AND",
          [ts.SyntaxKind.BarToken]: "BIT_OR",
          [ts.SyntaxKind.CaretToken]: "BIT_XOR",
          [ts.SyntaxKind.LessThanLessThanToken]: "SHL",
          [ts.SyntaxKind.GreaterThanGreaterThanToken]: "SHR",
          [ts.SyntaxKind.GreaterThanGreaterThanGreaterThanToken]: "USHR",
          [ts.SyntaxKind.EqualsEqualsToken]: "EQ",
          [ts.SyntaxKind.ExclamationEqualsToken]: "NEQ",
          [ts.SyntaxKind.EqualsEqualsEqualsToken]: "SEQ",
          [ts.SyntaxKind.ExclamationEqualsEqualsToken]: "SNEQ",
          [ts.SyntaxKind.LessThanToken]: "LT",
          [ts.SyntaxKind.LessThanEqualsToken]: "LTE",
          [ts.SyntaxKind.GreaterThanToken]: "GT",
          [ts.SyntaxKind.GreaterThanEqualsToken]: "GTE",
          [ts.SyntaxKind.InKeyword]: "IN",
          [ts.SyntaxKind.InstanceOfKeyword]: "INSTANCEOF",
        };
        if (!binMap[kind]) return false;
        if (!compileExpr(expr.left)) return false;
        if (!compileExpr(expr.right)) return false;
        emitOp(binMap[kind]);
        return true;
      }
      if (ts.isCallExpression(expr)) {
        const callee = expr.expression;
        if (ts.isPropertyAccessExpression(callee)) {
          if (!compileExpr(callee.expression)) return false;
          emitOp("CONST");
          emitU16(this.constPool.addString(callee.name.text));
          for (const a of expr.arguments) {
            if (ts.isSpreadElement(a) || !compileExpr(a)) return false;
          }
          emitOp("CALL_METHOD");
          emitU16(expr.arguments.length);
          return true;
        }
        if (ts.isElementAccessExpression(callee)) {
          if (!compileExpr(callee.expression)) return false;
          if (!compileExpr(callee.argumentExpression)) return false;
          for (const a of expr.arguments) {
            if (ts.isSpreadElement(a) || !compileExpr(a)) return false;
          }
          emitOp("CALL_METHOD");
          emitU16(expr.arguments.length);
          return true;
        }
        if (!compileExpr(callee)) return false;
        for (const a of expr.arguments) {
          if (ts.isSpreadElement(a) || !compileExpr(a)) return false;
        }
        emitOp("CALL");
        emitU16(expr.arguments.length);
        return true;
      }
      if (ts.isNewExpression(expr)) {
        if (!compileExpr(expr.expression)) return false;
        const args = expr.arguments || [];
        for (const a of args) {
          if (ts.isSpreadElement(a) || !compileExpr(a)) return false;
        }
        emitOp("NEW");
        emitU16(args.length);
        return true;
      }
      return false;
    };

    const compileSimpleAssign = (left, right) => {
      if (ts.isParenthesizedExpression(left)) return compileSimpleAssign(left.expression, right);
      if (ts.isIdentifier(left)) {
        if (!compileExpr(right)) return false;
        emitSetVar(left.text);
        return true;
      }
      if (ts.isPropertyAccessExpression(left)) {
        if (!compileExpr(left.expression)) return false;
        emitOp("CONST");
        emitU16(this.constPool.addString(left.name.text));
        if (!compileExpr(right)) return false;
        emitOp("SET_PROP");
        return true;
      }
      if (ts.isElementAccessExpression(left)) {
        if (!compileExpr(left.expression)) return false;
        if (!compileExpr(left.argumentExpression)) return false;
        if (!compileExpr(right)) return false;
        emitOp("SET_PROP");
        return true;
      }
      return false;
    };

    const compileAssignTarget = (left, binOp, rhsExpr, isPostfix) => {
      if (ts.isParenthesizedExpression(left)) {
        return compileAssignTarget(left.expression, binOp, rhsExpr, isPostfix);
      }
      if (ts.isIdentifier(left)) {
        emitGetVar(left.text);
        if (isPostfix) {
          emitOp("POS");
          const tmp = allocTempSlot();
          emitOp("SET_LOC");
          emitU16(tmp);
          emitOp("CONST");
          emitU16(this.constPool.addNumber(1));
          emitOp(binOp);
          emitSetVar(left.text);
          emitOp("POP");
          emitOp("GET_LOC");
          emitU16(tmp);
          return true;
        }
        if (rhsExpr) {
          if (!compileExpr(rhsExpr)) return false;
        } else {
          emitOp("POS");
          emitOp("CONST");
          emitU16(this.constPool.addNumber(1));
        }
        emitOp(binOp);
        emitSetVar(left.text);
        return true;
      }
      if (ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left)) {
        if (!compileExpr(left.expression)) return false;
        if (ts.isPropertyAccessExpression(left)) {
          emitOp("CONST");
          emitU16(this.constPool.addString(left.name.text));
        } else {
          if (!compileExpr(left.argumentExpression)) return false;
        }
        emitOp("DUP2");
        emitOp("GET_PROP");
        if (isPostfix) {
          emitOp("POS");
          const tmp = allocTempSlot();
          emitOp("SET_LOC");
          emitU16(tmp);
          emitOp("CONST");
          emitU16(this.constPool.addNumber(1));
          emitOp(binOp);
          emitOp("SET_PROP");
          emitOp("POP");
          emitOp("GET_LOC");
          emitU16(tmp);
          return true;
        }
        if (rhsExpr) {
          if (!compileExpr(rhsExpr)) return false;
        } else {
          emitOp("POS");
          emitOp("CONST");
          emitU16(this.constPool.addNumber(1));
        }
        emitOp(binOp);
        emitOp("SET_PROP");
        return true;
      }
      return false;
    };

    const compileStmt = (stmt) => {
      if (ts.isEmptyStatement(stmt)) {
        return true;
      }
      if (ts.isFunctionDeclaration(stmt)) {
        if (hoistedTopFns.has(stmt)) return true;
        if (!stmt.name) return true;
        const fnIdx = compileFnNode(stmt);
        if (fnIdx === null) return false;
        emitOp("CLOSURE");
        emitU16(fnIdx);
        emitSetVar(stmt.name.text);
        emitOp("POP");
        return true;
      }
      if (ts.isBlock(stmt)) {
        // Hoist direct FunctionDeclarations within the block
        const blockFns = [];
        const rest = [];
        for (const s of stmt.statements) {
          if (ts.isFunctionDeclaration(s)) blockFns.push(s);
          else rest.push(s);
        }
        for (const bf of blockFns) {
          if (!compileStmt(bf)) return false;
        }
        for (const s of rest) {
          if (!compileStmt(s)) return false;
        }
        return true;
      }
      if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name)) return false;
          if (decl.initializer) {
            if (!compileExpr(decl.initializer)) return false;
            emitSetVar(decl.name.text);
            emitOp("POP");
          }
        }
        return true;
      }
      if (ts.isExpressionStatement(stmt)) {
        if (!compileExpr(stmt.expression)) return false;
        emitOp("POP");
        return true;
      }
      if (ts.isReturnStatement(stmt)) {
        if (stmt.expression) {
          if (!compileExpr(stmt.expression)) return false;
        } else {
          emitOp("CONST");
          emitU16(this.constPool.addUndefined());
        }
        if (activeFinallies.length > 0) {
          const retSlot = allocTempSlot();
          emitOp("SET_LOC");
          emitU16(retSlot);
          emitOp("POP");
          if (!emitFinalliesFromDepth(null, null, true)) return false;
          emitOp("GET_LOC");
          emitU16(retSlot);
        }
        emitOp("RET");
        return true;
      }
      if (ts.isThrowStatement(stmt)) {
        if (!compileExpr(stmt.expression)) return false;
        emitOp("THROW");
        return true;
      }
      if (ts.isIfStatement(stmt)) {
        const elseLbl = newLabel();
        const endLbl = newLabel();
        if (!compileExpr(stmt.expression)) return false;
        emitJump("JMP_FALSE", stmt.elseStatement ? elseLbl : endLbl);
        if (!compileStmt(stmt.thenStatement)) return false;
        if (stmt.elseStatement) {
          emitJump("JMP", endLbl);
          markLabel(elseLbl);
          if (!compileStmt(stmt.elseStatement)) return false;
        }
        markLabel(endLbl);
        return true;
      }
      if (ts.isWhileStatement(stmt)) {
        const condLbl = newLabel();
        const endLbl = newLabel();
        breakStack.push(endLbl);
        continueStack.push(condLbl);
        markLabel(condLbl);
        if (!compileExpr(stmt.expression)) return false;
        emitJump("JMP_FALSE", endLbl);
        if (!compileStmt(stmt.statement)) return false;
        emitJump("JMP", condLbl);
        markLabel(endLbl);
        breakStack.pop();
        continueStack.pop();
        return true;
      }
      if (ts.isDoStatement(stmt)) {
        const bodyLbl = newLabel();
        const condLbl = newLabel();
        const endLbl = newLabel();
        breakStack.push(endLbl);
        continueStack.push(condLbl);
        markLabel(bodyLbl);
        if (!compileStmt(stmt.statement)) return false;
        markLabel(condLbl);
        if (!compileExpr(stmt.expression)) return false;
        emitJump("JMP_TRUE", bodyLbl);
        markLabel(endLbl);
        breakStack.pop();
        continueStack.pop();
        return true;
      }
      if (ts.isForStatement(stmt)) {
        if (stmt.initializer) {
          if (ts.isVariableDeclarationList(stmt.initializer)) {
            for (const decl of stmt.initializer.declarations) {
              if (!ts.isIdentifier(decl.name)) return false;
              if (decl.initializer) {
                if (!compileExpr(decl.initializer)) return false;
                emitSetVar(decl.name.text);
                emitOp("POP");
              }
            }
          } else {
            if (!compileExpr(stmt.initializer)) return false;
            emitOp("POP");
          }
        }
        const condLbl = newLabel();
        const stepLbl = newLabel();
        const endLbl = newLabel();
        breakStack.push(endLbl);
        continueStack.push(stepLbl);
        markLabel(condLbl);
        if (stmt.condition) {
          if (!compileExpr(stmt.condition)) return false;
          emitJump("JMP_FALSE", endLbl);
        }
        if (!compileStmt(stmt.statement)) return false;
        markLabel(stepLbl);
        if (stmt.incrementor) {
          if (!compileExpr(stmt.incrementor)) return false;
          emitOp("POP");
        }
        emitJump("JMP", condLbl);
        markLabel(endLbl);
        breakStack.pop();
        continueStack.pop();
        return true;
      }
      if (ts.isForInStatement(stmt)) {
        let targetName = null;
        if (ts.isVariableDeclarationList(stmt.initializer) && stmt.initializer.declarations.length === 1) {
          const d = stmt.initializer.declarations[0];
          if (ts.isIdentifier(d.name)) targetName = d.name.text;
        } else if (ts.isIdentifier(stmt.initializer)) {
          targetName = stmt.initializer.text;
        }
        if (!targetName) return false;
        const keysSlot = allocTempSlot();
        const idxSlot = allocTempSlot();
        if (!compileExpr(stmt.expression)) return false;
        emitOp("FOR_IN_KEYS");
        emitOp("SET_LOC");
        emitU16(keysSlot);
        emitOp("POP");
        emitOp("CONST");
        emitU16(this.constPool.addNumber(0));
        emitOp("SET_LOC");
        emitU16(idxSlot);
        emitOp("POP");

        const condLbl = newLabel();
        const stepLbl = newLabel();
        const endLbl = newLabel();
        breakStack.push(endLbl);
        continueStack.push(stepLbl);
        markLabel(condLbl);
        emitOp("GET_LOC");
        emitU16(idxSlot);
        emitOp("GET_LOC");
        emitU16(keysSlot);
        emitOp("CONST");
        emitU16(this.constPool.addString("length"));
        emitOp("GET_PROP");
        emitOp("LT");
        emitJump("JMP_FALSE", endLbl);

        emitOp("GET_LOC");
        emitU16(keysSlot);
        emitOp("GET_LOC");
        emitU16(idxSlot);
        emitOp("GET_PROP");
        emitSetVar(targetName);
        emitOp("POP");

        if (!compileStmt(stmt.statement)) return false;
        markLabel(stepLbl);
        emitOp("GET_LOC");
        emitU16(idxSlot);
        emitOp("CONST");
        emitU16(this.constPool.addNumber(1));
        emitOp("ADD");
        emitOp("SET_LOC");
        emitU16(idxSlot);
        emitOp("POP");
        emitJump("JMP", condLbl);
        markLabel(endLbl);
        breakStack.pop();
        continueStack.pop();
        return true;
      }
      if (ts.isSwitchStatement(stmt)) {
        const discSlot = allocTempSlot();
        if (!compileExpr(stmt.expression)) return false;
        emitOp("SET_LOC");
        emitU16(discSlot);
        emitOp("POP");

        const endLbl = newLabel();
        breakStack.push(endLbl);

        const clauses = stmt.caseBlock.clauses;
        const clauseLabels = clauses.map(() => newLabel());
        let defaultIdx = -1;
        for (let i = 0; i < clauses.length; i++) {
          const cl = clauses[i];
          if (ts.isDefaultClause(cl)) {
            defaultIdx = i;
          } else {
            emitOp("GET_LOC");
            emitU16(discSlot);
            if (!compileExpr(cl.expression)) return false;
            emitOp("SEQ");
            emitJump("JMP_TRUE", clauseLabels[i]);
          }
        }
        emitJump("JMP", defaultIdx >= 0 ? clauseLabels[defaultIdx] : endLbl);

        for (let i = 0; i < clauses.length; i++) {
          markLabel(clauseLabels[i]);
          for (const s of clauses[i].statements) {
            if (!compileStmt(s)) return false;
          }
        }
        markLabel(endLbl);
        breakStack.pop();
        return true;
      }
      if (ts.isBreakStatement(stmt)) {
        if (breakStack.length === 0) return false;
        if (!emitFinalliesFromDepth(breakStack.length, null, false)) return false;
        emitJump("JMP", breakStack[breakStack.length - 1]);
        return true;
      }
      if (ts.isContinueStatement(stmt)) {
        if (continueStack.length === 0) return false;
        if (!emitFinalliesFromDepth(null, continueStack.length, false)) return false;
        emitJump("JMP", continueStack[continueStack.length - 1]);
        return true;
      }
      if (ts.isTryStatement(stmt)) {
        if (!stmt.finallyBlock) {
          const catchLbl = newLabel();
          const endLbl = newLabel();
          const tryHandler = { breakDepth: breakStack.length, contDepth: continueStack.length };
          emitJump("PUSH_TRY", catchLbl);
          activeTryHandlers.push(tryHandler);
          if (!compileStmt(stmt.tryBlock)) return false;
          activeTryHandlers.pop();
          emitOp("POP_TRY");
          emitJump("JMP", endLbl);
          markLabel(catchLbl);
          if (stmt.catchClause) {
            if (stmt.catchClause.variableDeclaration && ts.isIdentifier(stmt.catchClause.variableDeclaration.name)) {
              emitSetVar(stmt.catchClause.variableDeclaration.name.text);
            }
            emitOp("POP");
            if (!compileStmt(stmt.catchClause.block)) return false;
          } else {
            emitOp("POP");
          }
          markLabel(endLbl);
          return true;
        }
        // Try + optional catch + finally (handles normal, throw, return, break, continue)
        const catchLbl = newLabel();
        const finNormalLbl = newLabel();
        const endLbl = newLabel();
        const errSlot = allocTempSlot();
        const tryFinRec = {
          finallyBlock: stmt.finallyBlock,
          breakDepth: breakStack.length,
          contDepth: continueStack.length,
          hasTry: true,
        };
        emitJump("PUSH_TRY", catchLbl);
        activeFinallies.push(tryFinRec);
        const tryOk = compileStmt(stmt.tryBlock);
        activeFinallies.pop();
        if (!tryOk) return false;
        emitOp("POP_TRY");
        if (stmt.catchClause) {
          emitJump("JMP", finNormalLbl);
          markLabel(catchLbl);
          if (stmt.catchClause.variableDeclaration && ts.isIdentifier(stmt.catchClause.variableDeclaration.name)) {
            emitSetVar(stmt.catchClause.variableDeclaration.name.text);
          }
          emitOp("POP");
          const finErrLbl = newLabel();
          const catchFinRec = {
            finallyBlock: stmt.finallyBlock,
            breakDepth: breakStack.length,
            contDepth: continueStack.length,
            hasTry: true,
          };
          emitJump("PUSH_TRY", finErrLbl);
          activeFinallies.push(catchFinRec);
          const catchOk = compileStmt(stmt.catchClause.block);
          activeFinallies.pop();
          if (!catchOk) return false;
          emitOp("POP_TRY");
          emitJump("JMP", finNormalLbl);
          markLabel(finErrLbl);
          emitOp("SET_LOC");
          emitU16(errSlot);
          emitOp("POP");
          if (!compileStmt(stmt.finallyBlock)) return false;
          emitOp("GET_LOC");
          emitU16(errSlot);
          emitOp("THROW");
        } else {
          emitJump("JMP", finNormalLbl);
          markLabel(catchLbl);
          emitOp("SET_LOC");
          emitU16(errSlot);
          emitOp("POP");
          if (!compileStmt(stmt.finallyBlock)) return false;
          emitOp("GET_LOC");
          emitU16(errSlot);
          emitOp("THROW");
        }
        markLabel(finNormalLbl);
        if (!compileStmt(stmt.finallyBlock)) return false;
        markLabel(endLbl);
        return true;
      }
      return false;
    };

    for (const s of bodyStmts) {
      if (!compileStmt(s)) {
        this.recordFailure(
          functionName,
          s,
          `unsupported ${ts.SyntaxKind[s.kind] || "syntax"} statement or expression in the VM bytecode compiler`
        );
        return null;
      }
    }

    // Default implicit return undefined
    emitOp("CONST");
    emitU16(this.constPool.addUndefined());
    emitOp("RET");

    // Patch jump offsets (relative to end of i32 operand)
    for (const { pos, lbl } of patchList) {
      const target = labels.get(lbl);
      if (target === undefined) throw new Error(`Missing label ${lbl}`);
      const rel = target - (pos + 4);
      code[pos] = rel & 0xff;
      code[pos + 1] = (rel >> 8) & 0xff;
      code[pos + 2] = (rel >> 16) & 0xff;
      code[pos + 3] = (rel >> 24) & 0xff;
    }

    const fnIdx = this.functions.length;
    this.functions.push({
      numParams,
      numLocals: nextSlot,
      code: Buffer.from(code),
    });
    return fnIdx;
  }
}


function createVmDiversificationRng(opcodes) {
  // Derive a separate deterministic stream from the build's opcode map. Stage 4
  // must not consume the shared build PRNG and perturb unrelated hardening passes.
  let state = 0x811c9dc5;
  for (const [name, byte] of Object.entries(opcodes.nameToByte).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0
  )) {
    for (let i = 0; i < name.length; i++) {
      state = Math.imul(state ^ name.charCodeAt(i), 0x01000193) >>> 0;
    }
    state = Math.imul(state ^ byte, 0x01000193) >>> 0;
  }
  if (state === 0) state = 0x6d2b79f5;
  const nextU32 = () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
  return {
    int(min, maxInclusive) {
      return min + (nextU32() % (maxInclusive - min + 1));
    },
    shuffle(items) {
      for (let i = items.length - 1; i > 0; i--) {
        const j = nextU32() % (i + 1);
        [items[i], items[j]] = [items[j], items[i]];
      }
      return items;
    },
  };
}

function decodeVmInstructions(code, opcodes, schema) {
  const instructions = [];
  let offset = 0;
  while (offset < code.length) {
    const start = offset;
    const opcode = code[offset++];
    const kind = schema[opcode] & 0x0f;
    const name = opcodes.byteToName[opcode];
    let operandLength;
    switch (kind) {
      case 1: operandLength = 0; break;
      case 2: case 3: case 4: case 5: operandLength = 2; break;
      case 6: operandLength = 3; break;
      case 7: operandLength = 4; break;
      case 8: operandLength = 4; break;
      case 9: operandLength = 4; break;
      default: throw new Error("VM compiler emitted an unknown opcode while diversifying bytecode.");
    }
    if (offset + operandLength > code.length) {
      throw new Error("VM compiler emitted a truncated instruction while diversifying bytecode.");
    }
    const operandOffset = offset;
    offset += operandLength;
    const instruction = { start, end: offset, opcode, kind, name, operandOffset };
    if (kind === 8) instruction.branchTarget = offset + code.readInt32LE(operandOffset);
    instructions.push(instruction);
  }
  return instructions;
}

function permuteVmConstantPool(compiledFunctions, constPool, opcodes, rng) {
  const count = constPool.items.length;
  if (count < 2) return { moved: 0, permutation: Array.from({ length: count }, (_, i) => i) };
  const newToOld = Array.from({ length: count }, (_, i) => i);
  rng.shuffle(newToOld);
  if (newToOld.every((oldIndex, newIndex) => oldIndex === newIndex)) {
    // Avoid a no-op permutation on small pools (especially a two-entry pool).
    [newToOld[0], newToOld[1]] = [newToOld[1], newToOld[0]];
  }
  const oldToNew = new Uint32Array(count);
  for (let next = 0; next < count; next++) oldToNew[newToOld[next]] = next;

  const schema = createVmOpcodeSchema(opcodes);
  for (const fn of compiledFunctions) {
    const code = Buffer.from(fn.code);
    const instructions = decodeVmInstructions(code, opcodes, schema);
    for (const instruction of instructions) {
      if (instruction.kind === 3 || instruction.kind === 6) {
        const oldIndex = code.readUInt16LE(instruction.operandOffset);
        if (oldIndex >= count) throw new Error("VM compiler emitted an invalid constant reference.");
        code.writeUInt16LE(oldToNew[oldIndex], instruction.operandOffset);
      }
    }
    fn.code = code;
  }
  const oldItems = constPool.items.slice();
  constPool.items.length = 0;
  for (const oldIndex of newToOld) constPool.items.push(oldItems[oldIndex]);
  return {
    moved: newToOld.reduce((total, oldIndex, nextIndex) => total + (oldIndex !== nextIndex ? 1 : 0), 0),
    permutation: newToOld,
  };
}

function fuseConstantBinarySequences(compiledFunctions, opcodes, rng) {
  const schema = createVmOpcodeSchema(opcodes);
  const constOpcode = opcodes.nameToByte.CONST;
  let candidates = 0;
  let fused = 0;
  let instructionsBefore = 0;
  let instructionsAfter = 0;

  for (const fn of compiledFunctions) {
    const code = Buffer.from(fn.code);
    const instructions = decodeVmInstructions(code, opcodes, schema);
    instructionsBefore += instructions.length;
    const branchTargets = new Set(
      instructions.filter((instruction) => instruction.kind === 8)
        .map((instruction) => instruction.branchTarget)
    );
    const shouldFuse = new Set();
    for (let i = 0; i + 2 < instructions.length; i++) {
      const first = instructions[i];
      const second = instructions[i + 1];
      const operation = instructions[i + 2];
      if (first.opcode !== constOpcode || second.opcode !== constOpcode ||
          !FUSED_BINARY_OP_IDS.has(operation.name) ||
          branchTargets.has(second.start) || branchTargets.has(operation.start)) {
        continue;
      }
      candidates++;
      // Keep a mixture of ordinary and fused forms. The per-build stream is
      // isolated from opcode dispatch/hardening randomness and fixed-seed stable.
      if (rng.int(0, 99) < 65) shouldFuse.add(i);
    }

    if (shouldFuse.size === 0) {
      instructionsAfter += instructions.length;
      fn.code = code;
      continue;
    }

    const parts = [];
    const oldToNew = new Map();
    const branchesToPatch = [];
    let newOffset = 0;
    let fusedInFunction = 0;
    for (let i = 0; i < instructions.length;) {
      const current = instructions[i];
      oldToNew.set(current.start, newOffset);
      if (shouldFuse.has(i)) {
        const second = instructions[i + 1];
        const operation = instructions[i + 2];
        const fusedBytes = Buffer.allocUnsafe(5);
        fusedBytes[0] = opcodes.nameToByte[`CONST_PAIR_${operation.name}`];
        fusedBytes.writeUInt16LE(code.readUInt16LE(current.operandOffset), 1);
        fusedBytes.writeUInt16LE(code.readUInt16LE(second.operandOffset), 3);
        parts.push(fusedBytes);
        newOffset += fusedBytes.length;
        fused++;
        fusedInFunction++;
        i += 3;
        continue;
      }
      const bytes = Buffer.from(code.subarray(current.start, current.end));
      parts.push(bytes);
      if (current.kind === 8) {
        branchesToPatch.push({
          newStart: newOffset,
          oldTarget: current.branchTarget,
          operandOffset: newOffset + 1,
        });
      }
      newOffset += bytes.length;
      i++;
    }
    oldToNew.set(code.length, newOffset);
    const diversified = Buffer.concat(parts, newOffset);
    for (const branch of branchesToPatch) {
      const target = oldToNew.get(branch.oldTarget);
      if (target === undefined) {
        throw new Error("VM superinstruction fusion encountered a branch into a fused instruction.");
      }
      diversified.writeInt32LE(target - (branch.newStart + 5), branch.operandOffset);
    }
    fn.code = diversified;
    instructionsAfter += instructions.length - 2 * fusedInFunction;
  }

  return { candidates, fused, instructionsBefore, instructionsAfter };
}

function diversifyVmProgram(compiledFunctions, constPool, opcodes) {
  const rng = createVmDiversificationRng(opcodes);
  const constants = permuteVmConstantPool(compiledFunctions, constPool, opcodes, rng);
  const fusion = fuseConstantBinarySequences(compiledFunctions, opcodes, rng);
  return {
    // Pool ordering is V1-compatible; only fused instruction encodings require V2.
    formatVersion: fusion.fused > 0 ? 2 : 1,
    constantPoolEntriesMoved: constants.moved,
    constantPoolPermutation: constants.permutation,
    fusionCandidates: fusion.candidates,
    fusedInstructions: fusion.fused,
    instructionsBefore: fusion.instructionsBefore,
    instructionsAfter: fusion.instructionsAfter,
  };
}

function analyzePartialVMFunction(ts, fnNode, moduleTopNames) {
  const localScan = collectFnVarAndInnerFns(ts, fnNode.body.statements);
  if (localScan.hasUnsupported) return { ok: false, usedBindings: [] };
  const localParams = new Set();
  for (const p of fnNode.parameters) collectPatternNames(ts, p.name, localParams);
  const ownBindings = new Set([...localScan.vars, ...localParams]);

  let leaksOuter = false;
  const usedBindings = new Set();
  function scanRefs(n, shadowed) {
    if (leaksOuter) return;
    if (ts.isPropertyAccessExpression(n)) {
      scanRefs(n.expression, shadowed);
      return;
    }
    if (ts.isPropertyAssignment(n)) {
      if (ts.isComputedPropertyName(n.name)) scanRefs(n.name, shadowed);
      scanRefs(n.initializer, shadowed);
      return;
    }
    if (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)) {
      const innerShadow = new Set(shadowed);
      for (const p of n.parameters) collectPatternNames(ts, p.name, innerShadow);
      if ((ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n)) && n.name && ts.isIdentifier(n.name)) {
        innerShadow.add(n.name.text);
      }
      if (n.body) {
        if (ts.isBlock(n.body)) {
          const innerScan = collectFnVarAndInnerFns(ts, n.body.statements);
          for (const v of innerScan.vars) innerShadow.add(v);
        }
        scanRefs(n.body, innerShadow);
      }
      return;
    }
    if (ts.isIdentifier(n)) {
      if (!shadowed.has(n.text)) {
        if (moduleTopNames.has(n.text)) {
          leaksOuter = true;
          return;
        }
        if (Object.prototype.hasOwnProperty.call(PARTIAL_VM_BINDINGS, n.text)) {
          usedBindings.add(n.text);
        }
      }
    }
    ts.forEachChild(n, (c) => scanRefs(c, shadowed));
  }
  scanRefs(fnNode.body, ownBindings);
  return { ok: !leaksOuter, usedBindings: [...usedBindings] };
}

function isSelfContainedForPartialVM(ts, fnNode, moduleTopNames) {
  return analyzePartialVMFunction(ts, fnNode, moduleTopNames).ok;
}

/**
 * Compile eligible modules/functions into custom shuffled-opcode bytecode.
 * Returns updated modules (rewritten JS wrappers or null if 100% VM-compiled) + VM image.
 */
function compileBundleToVM(modules, options = {}) {
  const ts = getTypeScript();
  const rng = options.rng;
  const opcodes = createOpcodeTable(rng);
  const constPool = createConstPool();
  const compiledFunctions = [];
  const unitCompiler = new BytecodeUnitCompiler(ts, opcodes, constPool, compiledFunctions);

  const vmModules = [];
  const skippedModules = [];
  const selectiveWarnings = [];
  const selectiveMode = Boolean(options.selective);
  const vmOnlySet = new Set(options.vmOnly || []);
  const skipVmSet = new Set(options.skipVm || []);
  const strictWholeModule = Boolean(options.strictWholeModule);
  if (strictWholeModule && (selectiveMode || vmOnlySet.size > 0 || skipVmSet.size > 0)) {
    const requested = [
      selectiveMode ? "--selective" : null,
      vmOnlySet.size > 0 ? "--vm-only" : null,
      skipVmSet.size > 0 ? "--skip-vm" : null,
    ].filter(Boolean);
    throw new Error(
      "Strict VM-only compilation does not permit partial VM selection (" +
      requested.join(", ") + ")."
    );
  }
  const targetContext = String(options.targetContext || "cjs").toLowerCase();
  if (!VALID_TARGET_CONTEXTS.has(targetContext)) {
    throw new Error(
      `Invalid targetContext '${options.targetContext}'; expected one of: ${[...VALID_TARGET_CONTEXTS].join(", ")}`
    );
  }

  const ineligibleModule = (mod, failure) => {
    skippedModules.push(mod.relPath);
    const originalName = (name) => {
      if (!name || name === "<module entry>" || name.startsWith("<")) return name;
      return (mod.origNameMap && mod.origNameMap.get(name)) || name;
    };
    return {
      ...mod,
      vmEntryFnId: null,
      vmEligibility: {
        eligible: false,
        functionName: originalName(failure.functionName || "<module entry>"),
        reason: failure.reason || "module entry could not be represented as one complete VM function",
        line: failure.line || null,
        column: failure.column || null,
      },
    };
  };

  const outModules = modules.map((mod) => {
    const useWholeModuleVM =
      !selectiveMode &&
      !mod.hasAsyncGenerator &&
      mod.astTagged.size === 0 &&
      skipVmSet.size === 0 &&
      vmOnlySet.size === 0;

    if (strictWholeModule && !useWholeModuleVM) {
      if (mod.hasAsyncGenerator) {
        return ineligibleModule(mod, {
          functionName: "<module entry>",
          reason: "module contains an async generator, which the selected VM profile cannot represent",
        });
      }
      if (mod.astTagged.size > 0) {
        const tagged = [...mod.astTagged]
          .map((name) => (mod.origNameMap && mod.origNameMap.get(name)) || name)
          .sort();
        return ineligibleModule(mod, {
          functionName: tagged.join(", "),
          reason: "function(s) explicitly marked @cloak-ast would remain outside the VM",
        });
      }
      return ineligibleModule(mod, {
        functionName: "<module entry>",
        reason: "module was routed to partial compilation instead of a complete VM entry",
      });
    }

    if (useWholeModuleVM) {
      const src = mod.isJson ? mod.loweredSource : mod.renamedSource;
      const sfName = mod.isJson ? `${mod.filePath}.js` : mod.filePath;
      const sf = ts.createSourceFile(sfName, src, ts.ScriptTarget.Latest, true);
      const stmts = [...sf.statements];
      const modStrict = hasUseStrictDirective(ts, stmts);
      unitCompiler.lastFailure = null;
      const fnIdx = unitCompiler.compileFunction(
        ["exports", "__jsc_req", "module", "__filename", "__dirname"],
        stmts,
        [],
        null,
        { isStrict: modStrict, functionName: "<module entry>" }
      );
      if (fnIdx !== null) {
        vmModules.push(mod.id);
        return {
          ...mod,
          vmEntryFnId: fnIdx,
          ...(strictWholeModule ? { vmEligibility: { eligible: true } } : {}),
        };
      }
      if (strictWholeModule) {
        const failure = unitCompiler.lastFailure || {
          functionName: "<module entry>",
          reason: "module entry contains a construct not supported by the VM bytecode compiler",
        };
        return ineligibleModule(mod, {
          ...failure,
          reason: mod.isJson
            ? "JSON module wrapper could not be represented completely in the VM: " + failure.reason
            : failure.reason,
        });
      }
    }

    if (mod.isJson) {
      return { ...mod, vmEntryFnId: null };
    }

    // Selective / partial fallback: keep module top-level in AST JS and compile ONLY direct top-level functions
    const sf = ts.createSourceFile(mod.filePath, mod.renamedSource, ts.ScriptTarget.Latest, true);
    const modStmts = [...sf.statements];
    const modStrict = hasUseStrictDirective(ts, modStmts);
    const modTopScan = collectFnVarAndInnerFns(ts, modStmts);
    const makeSafeBindingProp = (f, name) =>
      f.createPropertyAssignment(
        f.createIdentifier(name),
        f.createConditionalExpression(
          f.createBinaryExpression(
            f.createTypeOfExpression(f.createIdentifier(name)),
            f.createToken(ts.SyntaxKind.ExclamationEqualsEqualsToken),
            f.createStringLiteral("undefined")
          ),
          f.createToken(ts.SyntaxKind.QuestionToken),
          f.createIdentifier(name),
          f.createToken(ts.SyntaxKind.ColonToken),
          f.createVoidZero()
        )
      );
    const makeStubBlock = (f, fnIdx, ctxBindings = []) => {
      const callArgs = [
        f.createNumericLiteral(fnIdx),
        f.createThis(),
        f.createIdentifier("arguments"),
      ];
      if (ctxBindings.length > 0) {
        callArgs.push(
          f.createObjectLiteralExpression(
            ctxBindings.map((name) => makeSafeBindingProp(f, name)),
            false
          )
        );
      }
      return f.createBlock(
        [
          f.createReturnStatement(
            f.createCallExpression(f.createIdentifier("__jsc_vm"), undefined, callArgs)
          ),
        ],
        true
      );
    };

    const tryCompilePartialFn = (f, fnNode, origName, explicitlyWanted) => {
      const analysis = analyzePartialVMFunction(ts, fnNode, modTopScan.vars);
      if (analysis.usedBindings.length > 0 && targetContext !== "cjs") {
        throw new Error(
          `--selective / partial VM function '${origName}' in ${mod.relPath} requires CommonJS binding(s) ` +
            `[${analysis.usedBindings.join(", ")}] which are unavailable in target context '${targetContext}'.`
        );
      }
      if (!analysis.ok) {
        if (explicitlyWanted) {
          selectiveWarnings.push(
            `${mod.relPath}: '${origName}' could not be isolated into VM (references module scope or unsupported syntax); kept in AST JS.`
          );
        }
        return null;
      }
      const pNames = fnNode.parameters.map((p) =>
        ts.isIdentifier(p.name) ? p.name.text : "__unused"
      );
      const fnIdx = unitCompiler.compileFunction(
        pNames,
        [...fnNode.body.statements],
        [],
        null,
        { isStrict: modStrict, ctxBindings: analysis.usedBindings, functionName: origName }
      );
      if (fnIdx === null) {
        if (explicitlyWanted) {
          selectiveWarnings.push(
            `${mod.relPath}: '${origName}' could not be isolated into VM (references module scope or unsupported syntax); kept in AST JS.`
          );
        }
        return null;
      }
      return makeStubBlock(f, fnIdx, analysis.usedBindings);
    };

    const transformer = (context) => {
      const { factory: f } = context;
      function visit(node) {
        if (ts.isSourceFile(node)) {
          return ts.visitEachChild(node, visit, context);
        }
        if (ts.isFunctionDeclaration(node) && node.name && node.body) {
          const fname = node.name.text;
          const origName = (mod.origNameMap && mod.origNameMap.get(fname)) || fname;
          const explicitlyWanted =
            mod.vmTagged.has(fname) || vmOnlySet.has(fname) || vmOnlySet.has(origName);
          const skippedByCli = skipVmSet.has(fname) || skipVmSet.has(origName);
          const shouldCompile = selectiveMode
            ? explicitlyWanted
            : !mod.astTagged.has(fname) && !skippedByCli;
          if (shouldCompile) {
            const stubBlock = tryCompilePartialFn(f, node, origName, explicitlyWanted);
            if (stubBlock) {
              return f.updateFunctionDeclaration(
                node,
                node.modifiers,
                node.asteriskToken,
                node.name,
                node.typeParameters,
                [],
                node.type,
                stubBlock
              );
            }
          }
        }
        if (
          ts.isVariableStatement(node) &&
          node.declarationList.declarations.length === 1 &&
          ts.isIdentifier(node.declarationList.declarations[0].name) &&
          node.declarationList.declarations[0].initializer &&
          (ts.isFunctionExpression(node.declarationList.declarations[0].initializer) ||
            ts.isArrowFunction(node.declarationList.declarations[0].initializer))
        ) {
          const decl = node.declarationList.declarations[0];
          const fnExpr = decl.initializer;
          const fname = decl.name.text;
          const origName = (mod.origNameMap && mod.origNameMap.get(fname)) || fname;
          const explicitlyWanted =
            mod.vmTagged.has(fname) || vmOnlySet.has(fname) || vmOnlySet.has(origName);
          const skippedByCli = skipVmSet.has(fname) || skipVmSet.has(origName);
          const shouldCompile = selectiveMode
            ? explicitlyWanted
            : !mod.astTagged.has(fname) && !skippedByCli;
          if (shouldCompile && fnExpr.body && ts.isBlock(fnExpr.body)) {
            const stubBlock = tryCompilePartialFn(f, fnExpr, origName, explicitlyWanted);
            if (stubBlock) {
              const stubFn = f.createFunctionExpression(
                undefined,
                undefined,
                undefined,
                undefined,
                [],
                undefined,
                stubBlock
              );
              const newDecl = f.updateVariableDeclaration(
                decl,
                decl.name,
                decl.exclamationToken,
                decl.type,
                stubFn
              );
              return f.updateVariableStatement(
                node,
                node.modifiers,
                f.updateVariableDeclarationList(node.declarationList, [newDecl])
              );
            }
          }
        }
        return node;
      }
      return (root) => ts.visitNode(root, visit);
    };

    const res = ts.transform(sf, [transformer]);
    const printer = ts.createPrinter({ removeComments: true });
    const patchedSource = printer.printFile(res.transformed[0]);
    res.dispose();
    skippedModules.push(mod.relPath);
    return { ...mod, vmEntryFnId: null, patchedSource };
  });

  // Stage 4 diversification is deliberately a post-compile bytecode pass:
  // constants are permuted with complete reference remapping, then safe
  // CONST/CONST/binary sequences are fused and branch offsets are repatched.
  const vmDiversification = options.vmDiversification === false
    ? {
        formatVersion: 1,
        constantPoolEntriesMoved: 0,
        constantPoolPermutation: Array.from({ length: constPool.items.length }, (_, i) => i),
        fusionCandidates: 0,
        fusedInstructions: 0,
        instructionsBefore: 0,
        instructionsAfter: 0,
      }
    : diversifyVmProgram(compiledFunctions, constPool, opcodes);

  // V1 remains readable for compatibility. Stage 4 output uses an explicit
  // V2 marker/version because the fused instruction adds a new operand layout.
  // V2: [u32 JSC2 magic, u32 version=2, u32 numConsts, ...consts, u32 numFuncs, ...funcs]
  const parts = [];
  const pushU32 = (n) => {
    const b = Buffer.allocUnsafe(4);
    b.writeUInt32LE(n >>> 0, 0);
    parts.push(b);
  };
  const pushU16 = (n) => {
    const b = Buffer.allocUnsafe(2);
    b.writeUInt16LE(n & 0xffff, 0);
    parts.push(b);
  };

  if (vmDiversification.formatVersion === 2) {
    pushU32(VM_IMAGE_MAGIC_V2);
    pushU32(2);
  }
  pushU32(constPool.items.length);
  for (const c of constPool.items) {
    parts.push(Buffer.from([c.kind]));
    if (c.kind === CONST_TAG.NUMBER) {
      const b = Buffer.allocUnsafe(8);
      b.writeDoubleLE(c.val, 0);
      parts.push(b);
    } else if (c.kind === CONST_TAG.STRING || c.kind === CONST_TAG.BIGINT) {
      const sb = Buffer.from(c.val, "utf8");
      pushU32(sb.length);
      parts.push(sb);
    }
  }

  pushU32(compiledFunctions.length);
  for (const fn of compiledFunctions) {
    pushU16(fn.numParams);
    pushU16(fn.numLocals);
    pushU32(fn.code.length);
    parts.push(fn.code);
  }

  return {
    modules: outModules,
    vmImage: Buffer.concat(parts),
    opcodes,
    numFunctions: compiledFunctions.length,
    numConstants: constPool.items.length,
    vmModules,
    skippedModules,
    selectiveWarnings,
    vmDiversification: {
      formatVersion: vmDiversification.formatVersion,
      constantPoolEntriesMoved: vmDiversification.constantPoolEntriesMoved,
      fusionCandidates: vmDiversification.fusionCandidates,
      fusedInstructions: vmDiversification.fusedInstructions,
      instructionsBefore: vmDiversification.instructionsBefore,
      instructionsAfter: vmDiversification.instructionsAfter,
    },
    // This descriptor is produced alongside the serialized image so package
    // policy and backend selection do not infer architecture from opcode
    // counts, current image versions, or a hard-coded instruction catalogue.
    vmCapabilities: {
      architecture: "stack",
      imageFormat: "jsc-vm",
      imageFormatVersion: vmDiversification.formatVersion,
      instructionSchema: vmDiversification.formatVersion === 2
        ? "jsc-opcode-schema-v2"
        : "jsc-opcode-schema-v1",
      operandEncoding: "schema-defined-little-endian",
      supportedBackends: ["native", "wasm", "javascript"],
    },
  };
}

module.exports = {
  OPCODE_NAMES,
  FUSED_BINARY_OPS: VM_FUSED_BINARY_OPS,
  CONST_TAG,
  PARTIAL_VM_BINDINGS,
  VALID_TARGET_CONTEXTS,
  analyzePartialVMFunction,
  compileBundleToVM,
  createOpcodeTable,
  diversifyVmProgram,
  fuseConstantBinarySequences,
  permuteVmConstantPool,
};
