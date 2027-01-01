"use strict";

const { getTypeScript } = require("./ts_loader");

function getIgnoreDeprecationsValue(ts) {
  const version = String(ts.versionMajorMinor || ts.version || "5.0");
  const major = Number.parseInt(version.split(".")[0], 10);
  return major >= 6 ? "6.0" : "5.0";
}

function normalizeTranspileFileName(filePath) {
  return String(filePath).replace(/\.mjs$/i, ".js").replace(/\.mts$/i, ".ts");
}

function detectAsyncGenerators(source, filePath) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  const found = [];

  function hasModifier(node, kind) {
    return Boolean(node.modifiers && node.modifiers.some((m) => m.kind === kind));
  }

  function visit(node) {
    if (
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isMethodDeclaration(node)) &&
      node.asteriskToken &&
      hasModifier(node, ts.SyntaxKind.AsyncKeyword)
    ) {
      const name = node.name && ts.isIdentifier(node.name) ? node.name.text : "<anonymous>";
      found.push(name);
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return found;
}

function rewriteImportMetaAndLocalRequires(source, filePath, resolvedDeps, captureArrowArgs = false) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  let argCapSeq = 0;

  function isNonArrowFunctionLike(n) {
    return (
      ts.isFunctionDeclaration(n) ||
      ts.isFunctionExpression(n) ||
      ts.isMethodDeclaration(n) ||
      ts.isConstructorDeclaration(n) ||
      ts.isGetAccessorDeclaration(n) ||
      ts.isSetAccessorDeclaration(n)
    );
  }

  function arrowUsesEnclosingArgs(fnBody) {
    let uses = false;
    function scanArrow(n) {
      if (uses || isNonArrowFunctionLike(n)) return;
      if (ts.isPropertyAccessExpression(n)) {
        scanArrow(n.expression);
        return;
      }
      if (ts.isPropertyAssignment(n)) {
        if (ts.isComputedPropertyName(n.name)) scanArrow(n.name);
        scanArrow(n.initializer);
        return;
      }
      if (ts.isIdentifier(n) && n.text === "arguments") {
        uses = true;
        return;
      }
      ts.forEachChild(n, scanArrow);
    }
    function scanOuter(n) {
      if (uses) return;
      if (n !== fnBody && isNonArrowFunctionLike(n)) return;
      if (ts.isArrowFunction(n)) {
        scanArrow(n.body);
        for (const p of n.parameters) {
          if (p.initializer) scanArrow(p.initializer);
        }
        return;
      }
      ts.forEachChild(n, scanOuter);
    }
    scanOuter(fnBody);
    return uses;
  }

  const transformer = (context) => {
    const { factory } = context;
    const arrowArgStack = [];

    function visit(node) {
      if (captureArrowArgs && isNonArrowFunctionLike(node) && node.body && ts.isBlock(node.body)) {
        const hasArgsParam = node.parameters.some(
          (p) => ts.isIdentifier(p.name) && p.name.text === "arguments"
        );
        if (!hasArgsParam && arrowUsesEnclosingArgs(node.body)) {
          const capName = `__jsc_args_${argCapSeq++}`;
          arrowArgStack.push({ activeInArrow: false, capName });
          const transformed = ts.visitEachChild(node, visit, context);
          arrowArgStack.pop();
          const decl = factory.createVariableStatement(
            undefined,
            factory.createVariableDeclarationList(
              [
                factory.createVariableDeclaration(
                  factory.createIdentifier(capName),
                  undefined,
                  undefined,
                  factory.createIdentifier("arguments")
                ),
              ],
              ts.NodeFlags.None
            )
          );
          const newBody = factory.updateBlock(transformed.body, [
            decl,
            ...transformed.body.statements,
          ]);
          if (ts.isFunctionDeclaration(transformed)) {
            return factory.updateFunctionDeclaration(
              transformed, transformed.modifiers, transformed.asteriskToken, transformed.name,
              transformed.typeParameters, transformed.parameters, transformed.type, newBody
            );
          }
          if (ts.isFunctionExpression(transformed)) {
            return factory.updateFunctionExpression(
              transformed, transformed.modifiers, transformed.asteriskToken, transformed.name,
              transformed.typeParameters, transformed.parameters, transformed.type, newBody
            );
          }
          if (ts.isMethodDeclaration(transformed)) {
            return factory.updateMethodDeclaration(
              transformed, transformed.modifiers, transformed.asteriskToken, transformed.name,
              transformed.questionToken, transformed.typeParameters, transformed.parameters, transformed.type, newBody
            );
          }
          if (ts.isConstructorDeclaration(transformed)) {
            return factory.updateConstructorDeclaration(
              transformed, transformed.modifiers, transformed.parameters, newBody
            );
          }
          if (ts.isGetAccessorDeclaration(transformed)) {
            return factory.updateGetAccessorDeclaration(
              transformed, transformed.modifiers, transformed.name, transformed.parameters, transformed.type, newBody
            );
          }
          if (ts.isSetAccessorDeclaration(transformed)) {
            return factory.updateSetAccessorDeclaration(
              transformed, transformed.modifiers, transformed.name, transformed.parameters, newBody
            );
          }
          return transformed;
        }
        arrowArgStack.push({ activeInArrow: false, capName: null });
        const res = ts.visitEachChild(node, visit, context);
        arrowArgStack.pop();
        return res;
      }

      if (captureArrowArgs && ts.isArrowFunction(node)) {
        const top = arrowArgStack.length > 0 ? arrowArgStack[arrowArgStack.length - 1] : null;
        if (top && top.capName) {
          const prev = top.activeInArrow;
          top.activeInArrow = true;
          const res = ts.visitEachChild(node, visit, context);
          top.activeInArrow = prev;
          return res;
        }
      }

      if (
        captureArrowArgs &&
        ts.isIdentifier(node) &&
        node.text === "arguments" &&
        arrowArgStack.length > 0 &&
        arrowArgStack[arrowArgStack.length - 1].activeInArrow &&
        arrowArgStack[arrowArgStack.length - 1].capName
      ) {
        return factory.createIdentifier(arrowArgStack[arrowArgStack.length - 1].capName);
      }

      // Rewrite import.meta.url / import.meta.dirname cleanly before CommonJS lowering
      if (
        ts.isPropertyAccessExpression(node) &&
        ts.isMetaProperty(node.expression) &&
        node.expression.keywordToken === ts.SyntaxKind.ImportKeyword
      ) {
        if (node.name.text === "dirname") {
          return factory.createIdentifier("__dirname");
        }
        if (node.name.text === "filename") {
          return factory.createIdentifier("__filename");
        }
        if (node.name.text === "url") {
          return factory.createPropertyAccessExpression(
            factory.createCallExpression(
              factory.createPropertyAccessExpression(
                factory.createCallExpression(
                  factory.createIdentifier("require"),
                  undefined,
                  [factory.createStringLiteral("node:url")]
                ),
                factory.createIdentifier("pathToFileURL")
              ),
              undefined,
              [factory.createIdentifier("__filename")]
            ),
            factory.createIdentifier("href")
          );
        }
      }

      if (ts.isPropertyAccessExpression(node)) {
        return factory.updatePropertyAccessExpression(
          node,
          ts.visitNode(node.expression, visit),
          node.name
        );
      }

      if (ts.isPropertyAssignment(node)) {
        const nameNode = ts.isComputedPropertyName(node.name)
          ? ts.visitNode(node.name, visit)
          : node.name;
        return factory.updatePropertyAssignment(
          node,
          nameNode,
          ts.visitNode(node.initializer, visit)
        );
      }

      if (
        captureArrowArgs &&
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.AsteriskAsteriskToken
      ) {
        return factory.createCallExpression(factory.createIdentifier("__jsc_pow"), undefined, [
          ts.visitNode(node.left, visit),
          ts.visitNode(node.right, visit),
        ]);
      }

      if (
        captureArrowArgs &&
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.AsteriskAsteriskEqualsToken
      ) {
        let assignmentTarget = node.left;
        while (ts.isParenthesizedExpression(assignmentTarget)) {
          assignmentTarget = assignmentTarget.expression;
        }
        if (ts.isIdentifier(assignmentTarget)) {
          return factory.createBinaryExpression(
            assignmentTarget,
            ts.SyntaxKind.EqualsToken,
            factory.createCallExpression(factory.createIdentifier("__jsc_pow"), undefined, [
              factory.createIdentifier(assignmentTarget.text),
              ts.visitNode(node.right, visit),
            ])
          );
        }

        if (
          (ts.isPropertyAccessExpression(assignmentTarget) || ts.isElementAccessExpression(assignmentTarget)) &&
          assignmentTarget.expression.kind !== ts.SyntaxKind.SuperKeyword
        ) {
          const baseName = factory.createUniqueName("_powBase");
          const keyName = ts.isElementAccessExpression(assignmentTarget)
            ? factory.createUniqueName("_powKey")
            : null;
          const oldName = factory.createUniqueName("_powOld");
          const target = ts.isPropertyAccessExpression(assignmentTarget)
            ? factory.createPropertyAccessExpression(baseName, assignmentTarget.name)
            : factory.createElementAccessExpression(baseName, keyName);
          const declarations = [factory.createVariableDeclaration(oldName, undefined, undefined, target)];
          const updatedTarget = ts.isPropertyAccessExpression(assignmentTarget)
            ? factory.createPropertyAccessExpression(baseName, assignmentTarget.name)
            : factory.createElementAccessExpression(baseName, keyName);
          const assign = factory.createBinaryExpression(
            updatedTarget,
            ts.SyntaxKind.EqualsToken,
            factory.createCallExpression(factory.createIdentifier("__jsc_pow"), undefined, [
              oldName,
              ts.visitNode(node.right, visit),
            ])
          );
          const parameters = [factory.createParameterDeclaration(undefined, undefined, baseName)];
          const args = [ts.visitNode(assignmentTarget.expression, visit)];
          if (keyName) {
            parameters.push(factory.createParameterDeclaration(undefined, undefined, keyName));
            args.push(ts.visitNode(assignmentTarget.argumentExpression, visit));
          }
          return factory.createCallExpression(
            factory.createParenthesizedExpression(
              factory.createArrowFunction(
                undefined,
                undefined,
                parameters,
                undefined,
                factory.createToken(ts.SyntaxKind.EqualsGreaterThanToken),
                factory.createBlock([
                  factory.createVariableStatement(undefined, factory.createVariableDeclarationList(declarations, ts.NodeFlags.None)),
                  factory.createReturnStatement(assign),
                ], true)
              )
            ),
            undefined,
            args
          );
        }
      }

      if (
        !captureArrowArgs &&
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "__jsc_pow" &&
        node.arguments.length === 2
      ) {
        return factory.createParenthesizedExpression(
          factory.createBinaryExpression(
            ts.visitNode(node.arguments[0], visit),
            ts.SyntaxKind.AsteriskAsteriskToken,
            ts.visitNode(node.arguments[1], visit)
          )
        );
      }

      // Rewrite local require('./...') -> __jsc_req(modId)
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "require" &&
        node.arguments.length === 1 &&
        ts.isStringLiteral(node.arguments[0])
      ) {
        const spec = node.arguments[0].text;
        if (Object.prototype.hasOwnProperty.call(resolvedDeps, spec)) {
          return factory.createCallExpression(
            factory.createIdentifier("__jsc_req"),
            undefined,
            [factory.createNumericLiteral(resolvedDeps[spec])]
          );
        }
      }

      return ts.visitEachChild(node, visit, context);
    }
    return (rootNode) => ts.visitNode(rootNode, visit);
  };

  const result = ts.transform(sf, [transformer]);
  const printer = ts.createPrinter({ removeComments: false });
  const text = printer.printFile(result.transformed[0]);
  result.dispose();
  return text;
}

function extractSelectiveTags(source, filePath) {
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true);
  const vmNames = new Set();
  const astNames = new Set();
  const precheckNames = new Set();
  let precheckDefault = false;

  function inspectNode(node) {
    const ranges = ts.getLeadingCommentRanges(source, node.pos) || [];
    const comments = ranges.map((r) => source.slice(r.pos, r.end)).join("\n");
    let tag = null;
    if (comments.includes("@cloak-vm")) tag = "vm";
    else if (comments.includes("@cloak-ast")) tag = "ast";
    else if (comments.includes("@cloak-precheck")) tag = "precheck";

    if (!tag && node.body && ts.isBlock(node.body) && node.body.statements.length > 0) {
      const first = node.body.statements[0];
      if (ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression)) {
        if (first.expression.text === "use vm") tag = "vm";
        else if (first.expression.text === "use ast") tag = "ast";
        else if (first.expression.text === "use precheck") tag = "precheck";
      }
    }

    if (tag) {
      let fnName = null;
      if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) && node.name) {
        fnName = node.name.text;
      } else if (
        ts.isVariableStatement(node) &&
        node.declarationList.declarations.length === 1 &&
        ts.isIdentifier(node.declarationList.declarations[0].name)
      ) {
        fnName = node.declarationList.declarations[0].name.text;
      }
      if (fnName) {
        if (tag === "vm") vmNames.add(fnName);
        else if (tag === "ast") astNames.add(fnName);
        else precheckNames.add(fnName);
      } else if (
        tag === "precheck" &&
        ts.isFunctionDeclaration(node) &&
        node.modifiers &&
        node.modifiers.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword)
      ) {
        // TypeScript gives anonymous default functions a synthetic name during lowering.
        precheckDefault = true;
      }
    }
    ts.forEachChild(node, inspectNode);
  }

  inspectNode(sf);
  return { vmNames, astNames, precheckNames, precheckDefault };
}

function lowerStandalonePrecheck(source, filePath) {
  const ts = getTypeScript();
  const transpiled = ts.transpileModule(source, {
    fileName: normalizeTranspileFileName(filePath),
    compilerOptions: {
      target: ts.ScriptTarget.ES5,
      module: ts.ModuleKind.CommonJS,
      allowJs: true,
      esModuleInterop: true,
      removeComments: true,
      ignoreDeprecations: getIgnoreDeprecationsValue(ts),
    },
    reportDiagnostics: true,
  });
  const errors = (transpiled.diagnostics || []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error
  );
  if (errors.length > 0) {
    const msg = errors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n")).join("\n");
    throw new Error(`Precheck compilation error in '${filePath}':\n${msg}`);
  }
  return transpiled.outputText;
}

function extractInlinePrecheckSource(loweredSource, filePath, precheckNames, precheckDefault = false) {
  if ((!precheckNames || precheckNames.size === 0) && !precheckDefault) return null;
  const ts = getTypeScript();
  const sf = ts.createSourceFile(filePath, loweredSource, ts.ScriptTarget.Latest, true);
  const printer = ts.createPrinter({ removeComments: true });

  function asModuleExport(fnNode) {
    const fnExpr = ts.factory.createFunctionExpression(
      undefined,
      undefined,
      undefined,
      undefined,
      fnNode.parameters,
      undefined,
      fnNode.body
    );
    return "module.exports = " + printer.printNode(ts.EmitHint.Unspecified, fnExpr, sf) + ";";
  }

  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && precheckNames && precheckNames.has(st.name.text)) {
      return asModuleExport(st);
    }
    if (
      ts.isVariableStatement(st) &&
      st.declarationList.declarations.length === 1 &&
      ts.isIdentifier(st.declarationList.declarations[0].name) &&
      precheckNames &&
      precheckNames.has(st.declarationList.declarations[0].name.text) &&
      st.declarationList.declarations[0].initializer
    ) {
      const exprText = printer.printNode(
        ts.EmitHint.Unspecified,
        st.declarationList.declarations[0].initializer,
        sf
      );
      return "module.exports = " + exprText + ";";
    }
  }

  if (precheckDefault) {
    // CommonJS lowering emits exports.default = <syntheticName> for anonymous defaults.
    let defaultFnName = null;
    for (const st of sf.statements) {
      if (!ts.isExpressionStatement(st) || !ts.isBinaryExpression(st.expression)) continue;
      const assignment = st.expression;
      if (assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken) continue;
      if (
        ts.isPropertyAccessExpression(assignment.left) &&
        ts.isIdentifier(assignment.left.expression) &&
        assignment.left.expression.text === "exports" &&
        assignment.left.name.text === "default" &&
        ts.isIdentifier(assignment.right)
      ) {
        defaultFnName = assignment.right.text;
        break;
      }
    }
    if (defaultFnName) {
      const fnNode = sf.statements.find(
        (st) => ts.isFunctionDeclaration(st) && st.name && st.name.text === defaultFnName
      );
      if (fnNode) return asModuleExport(fnNode);
    }
  }

  return null;
}

function rejectObjectLiteralSuper(sourceFile, filePath, relPath, ts) {
  function containsSuper(node, root) {
    if (node.kind === ts.SyntaxKind.SuperKeyword) return true;
    if (
      node !== root &&
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isMethodDeclaration(node) ||
        ts.isGetAccessorDeclaration(node) ||
        ts.isSetAccessorDeclaration(node) ||
        ts.isConstructorDeclaration(node))
    ) {
      return false;
    }
    let found = false;
    ts.forEachChild(node, (child) => {
      if (!found && containsSuper(child, root)) found = true;
    });
    return found;
  }

  function visit(node) {
    if (ts.isObjectLiteralExpression(node)) {
      for (const member of node.properties) {
        if (
          (ts.isMethodDeclaration(member) ||
            ts.isGetAccessorDeclaration(member) ||
            ts.isSetAccessorDeclaration(member)) &&
          member.body &&
          containsSuper(member.body, member.body)
        ) {
          const pos = sourceFile.getLineAndCharacterOfPosition(member.getStart(sourceFile));
          throw new Error(
            "Unsupported object-literal super access in '" + (relPath || filePath) +
              "' at " + (pos.line + 1) + ":" + (pos.character + 1) + ". " +
              "TypeScript's ES5 lowering emits an unresolved _super reference for this syntax. " +
              "Use a class method or an explicit prototype lookup instead."
          );
        }
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

function lowerModuleToES5(modRec, options = {}) {
  if (modRec.isJson) {
    const jsonSource = modRec.source.charCodeAt(0) === 0xFEFF
      ? modRec.source.slice(1)
      : modRec.source;
    try {
      JSON.parse(jsonSource);
    } catch (error) {
      throw new SyntaxError(`Invalid JSON module '${modRec.relPath}': ${error.message}`);
    }
    return {
      ...modRec,
      // An object literal treats '__proto__' specially; JSON.parse creates an
      // ordinary own data property, matching Node's JSON module loader.
      // Strip a leading BOM just as Node's CommonJS JSON loader does.
      loweredSource: `module.exports = JSON.parse(${JSON.stringify(jsonSource)});`,
      hasAsyncGenerator: false,
      vmTagged: new Set(),
      astTagged: new Set(),
    };
  }

  const ts = getTypeScript();
  const asyncGens = detectAsyncGenerators(modRec.source, modRec.filePath);
  if (asyncGens.length > 0 && options.nativeOnly) {
    throw new Error(
      `Module '${modRec.relPath}' uses async generator(s) (${asyncGens.join(", ")}), ` +
        "which cannot run in the native profile. Use --profile portable to allow the JavaScript execution tier."
    );
  }

  const {
    vmNames,
    astNames: astTagged,
    precheckNames,
    precheckDefault,
  } = extractSelectiveTags(modRec.source, modRec.filePath);

  // Transpile TS/ES2023 -> ES5 + CommonJS first, capturing arrow-function arguments
  const preRewritten = rewriteImportMetaAndLocalRequires(
    modRec.source,
    modRec.filePath,
    {}, // only import.meta + arrow arguments in pass 1
    true
  );

  const origSf = ts.createSourceFile(modRec.filePath, preRewritten, ts.ScriptTarget.Latest, true);
  rejectObjectLiteralSuper(origSf, modRec.filePath, modRec.relPath, ts);
  let origHasModuleStrict = Boolean(modRec.filePath && /\.(?:mjs|mts)$/i.test(modRec.filePath)) || ts.isExternalModule(origSf);
  if (!origHasModuleStrict) {
    for (const st of origSf.statements) {
      if (!ts.isExpressionStatement(st)) break;
      const ex = st.expression;
      if (!ts.isStringLiteral(ex) && !ts.isNoSubstitutionTemplateLiteral(ex)) break;
      if (ex.text === "use strict") {
        origHasModuleStrict = true;
        break;
      }
    }
  }

  const transpiled = ts.transpileModule(preRewritten, {
    fileName: normalizeTranspileFileName(modRec.filePath),
    compilerOptions: {
      target: ts.ScriptTarget.ES5,
      module: ts.ModuleKind.CommonJS,
      downlevelIteration: true,
      allowJs: true,
      esModuleInterop: true,
      removeComments: false,
      ignoreDeprecations: getIgnoreDeprecationsValue(ts),
    },
    reportDiagnostics: true,
  });

  const errors = (transpiled.diagnostics || []).filter(
    (d) => d.category === ts.DiagnosticCategory.Error
  );
  if (errors.length > 0) {
    const msg = errors
      .map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))
      .join("\n");
    throw new Error(`Syntax/TypeScript lowering error in '${modRec.relPath}':\n${msg}`);
  }

  const outputJs = origHasModuleStrict
    ? transpiled.outputText
    : transpiled.outputText.replace(/^(["'])use strict\1;\s*\r?\n?/, "");

  // Now rewrite all local require('./...') calls (including those converted from ESM `import`)
  const finalLowered = rewriteImportMetaAndLocalRequires(
    outputJs,
    modRec.filePath.replace(/\.[^.]+$/, ".js"),
    modRec.resolvedDeps
  );

  const inlinePrecheckSource = extractInlinePrecheckSource(
    finalLowered,
    modRec.filePath.replace(/\.[^.]+$/, ".js"),
    precheckNames,
    precheckDefault
  );

  return {
    ...modRec,
    loweredSource: finalLowered,
    hasAsyncGenerator: asyncGens.length > 0,
    vmTagged: vmNames,
    astTagged,
    inlinePrecheckSource,
  };
}

function lowerBundle(bundle, options = {}) {
  return {
    ...bundle,
    modules: bundle.modules.map((m) => lowerModuleToES5(m, options)),
  };
}

module.exports = {
  lowerBundle,
  lowerModuleToES5,
  detectAsyncGenerators,
  lowerStandalonePrecheck,
};
