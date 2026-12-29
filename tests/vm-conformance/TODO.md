# VM Conformance and Security TODO Registry

**Status:** Phases 0–8 closed; Phase 9 CI configured and awaiting hosted Linux/macOS/Windows execution  
**Work copy:** `jscloak-workcopy`  
**Registered by:** `tests/vm-conformance/todo.test.cjs`  
**Imported from:** `tests/test_jscloak.mjs`  
**Active TODO placeholders:** 0

> Completed work is represented by executable tests and phase reports. The registry remains available for future approved work; it currently registers no unresolved TODO placeholders.

## Implementation protocol shared by every TODO

For every item below, follow this protocol unless its walkthrough specifies an additional constraint.

1. Check the coverage inventory and the existing regression suite first. If an existing test already proves the exact behaviour, link it and propose removing or narrowing the duplicate TODO rather than writing a second test.
2. Use a small, synthetic JavaScript/TypeScript fixture. Never use production credentials, real customer data, or third-party code as a test target.
3. Run the original source directly with the same Node.js runtime and equivalent arguments/environment. Treat this as the behavioural oracle for the supported subset.
4. Build the protected bundle and run the native, WASM, and pure-JavaScript VM paths independently. Use the proven exclusive-payload identity method documented in `reports/PHASE2_BACKEND_PARITY.md`; rerun its negative controls if launcher selection changes.
5. Compare return values, types, side-effect order, thrown value/name/code, exit status, stdout, and relevant stderr. Use Object.is/Number.isNaN where ordinary equality loses distinctions. Normalize only documented backend-specific differences.
6. If a mismatch occurs, classify it before changing code: parser/lowering, bundling, AST transform, VM eligibility/bytecode compilation, image serialization/decoding, backend execution, or launcher/host binding.
7. Add the smallest failing regression test first. A fix is separate work and requires explicit authorization after the failure has been reproduced and localized.
8. When an item passes, preserve the fixture and update both this registry and DEVELOPMENT_ROADMAP.md with the test name, command, result, and evidence. A TODO is not complete merely because it has been investigated.

## Existing coverage to preserve rather than duplicate

The current suite already contains:
- a basic returned mutable closure/counter integration test;
- multi-file TS, ESM/CJS/JSON, and circular-import coverage;
- a simple switch fall-through and caught-exception/finally case;
- strict-mode global assignment and selected exponentiation edge cases;
- partial-VM CommonJS context bindings;
- environment-frame reclamation, re-entrant initialization, and worker isolation;
- runtime hook rejection, anti-debug, hardening, key/precheck, AST accessor, default precheck, and macOS linker regression coverage.

Those tests are not discarded. The completed Phase 0 inventory is in reports/COVERAGE_MATRIX.md; the remaining Phase 1 items below were narrowed against that evidence and then dispositioned after implementation.

## Status summary

| Phase | TODOs | Current status |
|---|---:|---|
| Phase 0 — baseline and coverage inventory | BASE-01/02 done; BASE-03 resolved; BASE-04 completed in Phase 2 | CLOSED |
| Phase 1 — VM semantic conformance | 27 | COMPLETE (7 focused fixtures + existing coverage) |
| Phase 2 — backend parity | 4 | COMPLETE (3 focused Phase 2 tests) |
| Phase 3 — image and serialization integrity | 6 | COMPLETE (5 focused Phase 3 tests) |
| Phase 4 — runtime lifecycle and robustness | 4 | COMPLETE (4 focused tests; native/WASM/fallback parity; ASan/UBSan native sample) |
| Phase 5 — protection-strength assessment | 6 | COMPLETE (six evidence groups) |
| Phase 6 — native-first profiles and fallback policy | 6 focused behavioural checks | COMPLETE (native default, portable opt-in, warning and fail-closed policy) |
| Phase 7 — cryptographic inventory and design audit | 1 focused reference-vector test + source audit | COMPLETE (no production crypto redesign) |
| Phase 8 — anti-debug policy separation | 9 work items (AD-01–AD-09); focused policy suite + updated AUDIT-02/PROTECT-05 regressions | COMPLETE (65/65 integrated regression tests pass) |
| **Active TODOs** | **0** | **No active test placeholders; Phase 8 closed for its Linux/Node evidence scope** |


## Phase 0 completion record

**Status: COMPLETE (2026-12-29).**

- BASE-01 completed: `reports/COVERAGE_MATRIX.md` records current direct, partial, and absent evidence, including specific existing test anchors.
- BASE-02 completed: `reports/BASELINE_2026-12-29.txt` records platform/toolchain and a fresh `npm test` run (exit 0; 26 passed, 0 failed, 0 skipped, 51 TODO; 57.064 seconds).
- BASE-03 resolved without creating a helper: existing `runNode`, `makeTempDir`, `assert`, and direct source execution are sufficient for the limited native-only Phase 1 comparisons.
- BASE-04 completed in Phase 2: exclusive-payload positive identity checks distinguish native, WASM, and fallback; all-payloads-absent negative controls fail for each selection mode.

Phase 0 exit gate was met for the Phase 1 scope: coverage was mapped, a fresh reproducible baseline recorded, and the canonical Phase 1 runner used native-only builds. The cross-backend identity requirement was carried into Phase 2 and is now completed as documented below.

---

## Phase 0 — Baseline and coverage inventory

### [BASE-01] Map existing test coverage to the roadmap

**Status: DONE — coverage inventory saved to reports/COVERAGE_MATRIX.md**

**Description and rationale:** Prevent duplicate tests and distinguish a broad smoke test from direct semantic evidence.

**Fixture design:** Use the existing suite only at first; make a matrix of behaviours and exact test/assertion references.

**Implementation walkthrough:**

1. Read every registration in tests/test_jscloak.mjs
1. map assertions to Phases 1–5
1. label direct/indirect/absent/unclear
1. record overlaps and retain only genuine gaps.

**Expected result and acceptance:** A coverage matrix with named evidence and honest gap classifications.

**Relevant code/tests to inspect:** tests/test_jscloak.mjs; DEVELOPMENT_ROADMAP.md; src/vm_compiler.js; all runtime backends

**Dependencies:** None; first execution task.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BASE-02] Record a fresh reproducible test and toolchain baseline

**Status: DONE — reproducible report saved to reports/BASELINE_2026-12-29.txt; npm test exit status 0**

**Description and rationale:** Later changes need a comparable environment and a baseline result, not a remembered pass count.

**Fixture design:** Run npm test and record Node/npm, OS/architecture, compiler and optional tool versions, total/pass/fail/todo/skip counts, and duration.

**Implementation walkthrough:**

1. Run npm test from the work copy
1. capture output and exit status
1. record node --version/npm --version/uname/compiler versions/tool availability
1. preserve the report under a dated reports or test-artifacts path.

**Expected result and acceptance:** A reproducible baseline report including skipped/conditional tooling and complete test totals.

**Relevant code/tests to inspect:** package.json; tests/test_jscloak.mjs; src/native_compiler.js

**Dependencies:** BASE-01 recommended first.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BASE-03] Specify a shared original-versus-protected fixture comparator

**Status: RESOLVED WITHOUT IMPLEMENTATION — existing runNode/makeTempDir helpers are adequate for the initial Phase 1 tests; a generic comparator would add unnecessary abstraction**

**Description and rationale:** Manual output comparison can miss exit codes, thrown values, stderr, and distinctions such as NaN or negative zero.

**Fixture design:** A tiny deterministic function that emits a result or throws a known error; no production data.

**Implementation walkthrough:**

1. Inspect runNode/makeTempDir
1. define a result structure (status/stdout/stderr/error name+code/structured value)
1. run original and protected processes with equivalent args/env
1. normalize only documented backend differences.

**Expected result and acceptance:** A reusable comparison contract—or a documented decision to keep existing helpers if sufficient.

**Relevant code/tests to inspect:** tests/test_jscloak.mjs; package.json

**Dependencies:** BASE-01 and BASE-02.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BASE-04] Prove backend identity in tests and detect silent fallback

**Status: DONE — `[PHASE-2][IDENTITY]` proves native, WASM, and fallback execution with exclusive payload bundles; all-payloads-absent negative controls fail.**

**Description and rationale:** Hybrid launcher catches native/WASM initialization errors and can continue with another backend; a successful result alone does not prove which engine ran.

**Fixture design:** A synthetic exported function plus a test-only backend marker or controlled negative control.

**Implementation walkthrough:**

1. Trace backend selection in packager.js
1. choose instrumentation that does not add a production API
1. force native/WASM/fallback
1. disable or corrupt only the requested backend in a negative control
1. ensure a requested-backend failure cannot count as a pass.

**Expected result and acceptance:** Each backend parity result contains positive identity evidence; silent fallback cannot satisfy a forced-backend test.

**Relevant code/tests to inspect:** src/packager.js; src/runtime/vm_core_tpl.js; src/runtime/vm_wasm_tpl.js; src/runtime/vm_fallback.js

**Dependencies:** BASE-01.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---


## Phase 1 completion record

**Status: COMPLETE (2026-12-29) for the canonical native VM semantic baseline.**

Seven focused native-only differential tests were added in `tests/vm-conformance/phase1.test.cjs` and imported by `tests/test_jscloak.mjs`. Each fixture ran first under the original Node.js runtime, then built under the native profile (selected by the legacy `--native-only` flag at the time, now expressed as `--profile native`), then compared the protected program's exit status, stderr, and parsed JSON result with the original. The native profile prevents fallback from masking a native-path failure.

Coverage is split as follows:
- Scope/closure fixture: independent activations, sibling shared state, multi-depth capture, shadowing, let/var loop capture, declaration hoisting, escaped closure persistence.
- Invocation fixture: method versus detached receiver, lexical arrow this, ordinary/arrow arguments behaviour, and arity.
- Constructor fixture: explicit object return versus primitive return.
- Expression fixture: addition coercion, equality, short-circuit value/side effects, numeric boundaries, typeof, unresolved reads, and void.
- Object fixture: computed key conversion, accessors and thrown identity, prototypes/in, sparse arrays.
- Exception fixture: cross-function propagation, catch/rethrow identity, finally and side-effect order.
- Control-flow fixture: nested loops, break/continue, and switch fall-through.

Existing regression tests continue to provide the complementary evidence for named function-expression recursion, broader arguments inheritance, selected BigInt operations, invalid instanceof, and finally override behaviour. The 27 Phase 1 candidate entries are dispositioned as done or covered in this registry and removed from the active TODO runner.

**Scope limitation:** This checkpoint validates core semantics on the native VM path against Node. It does not yet establish WASM-versus-fallback backend parity; that is Phase 2 and requires BASE-04.

---

## Phase 1 — VM semantic conformance

### [VM-SCOPE-01] Keep separate factory invocations in separate captured environments

**Status: DONE — PHASE-1 SCOPE fixture verifies independent factory activations and interleaved mutation.**

**Description and rationale:** Closures created by separate factory calls must not share a frame or captured slot accidentally.

**Fixture design:** Create two counters from makeCounter(10) and makeCounter(100), then interleave calls to each returned function.

**Implementation walkthrough:**

1. Run the fixture in Node
1. build protected output
1. call A/B/A/B
1. compare each returned value
1. run native, forced-WASM, and fallback only after backend identity is established.

**Expected result and acceptance:** Each closure mutates only its own state; interleaved observations match Node.

**Relevant code/tests to inspect:** src/vm_compiler.js scopeChain/resolveVar; native EnvFrame/closure creation; WASM and fallback GET_UP/SET_UP paths

**Dependencies:** BASE-01–04; preserve existing basic makeCounter test.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-02] Resolve reads and writes across multiple lexical-environment depths

**Status: DONE — PHASE-1 SCOPE fixture verifies reads/writes at two lexical depths.**

**Description and rationale:** GET_UP/SET_UP encode lexical depth; a one-level capture does not detect wrong depth calculations.

**Fixture design:** Three nested functions: outer defines x, middle defines y, inner returned closure reads and mutates both.

**Implementation walkthrough:**

1. Create depth-1 and depth-2 captures
1. use distinctive values
1. test read and write independently
1. compare original and every verified backend
1. reduce mismatch to depth or slot.

**Expected result and acceptance:** The innermost closure reads/writes the correct binding at each depth, matching Node.

**Relevant code/tests to inspect:** src/vm_compiler.js resolveVar and emitGetVar/emitSetVar; vm_core_tpl.js h_GET_UP/h_SET_UP; vm_wasm_tpl.js wh_GET_UP/wh_SET_UP; vm_fallback.js

**Dependencies:** VM-SCOPE-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-03] Make sibling closures share the same mutable captured binding

**Status: DONE — PHASE-1 SCOPE fixture verifies sibling closures share a mutable binding.**

**Description and rationale:** Two closures from one activation should close over one lexical binding, while different activations remain independent.

**Fixture design:** A factory returns { increment, read }; call increment then read repeatedly, plus a second factory result as a control.

**Implementation walkthrough:**

1. Create sibling reader/writer
1. interleave calls
1. verify shared state
1. compare with two separate factory calls
1. execute on all proven backends.

**Expected result and acceptance:** Sibling closures see the same cell and separate factories have distinct cells.

**Relevant code/tests to inspect:** vm_compiler.js inner-function/CLOSURE emission; vm_core_tpl.js jsc_closure_create/EnvFrame; WASM/fallback closure paths

**Dependencies:** VM-SCOPE-01/02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-04] Preserve lexical shadowing and slot resolution

**Status: DONE — PHASE-1 SCOPE fixture verifies same-name shadowing without losing the outer binding.**

**Description and rationale:** An inner local that shadows an outer name must not overwrite or capture the wrong slot.

**Fixture design:** Nested functions reuse the same identifier; an inner closure reads the inner binding and another closure exposes the outer binding.

**Implementation walkthrough:**

1. Create same-named locals at two depths
1. read and write each
1. return observable values from both scopes
1. compare against Node and inspect compiler slot resolution only on failure.

**Expected result and acceptance:** Each identifier resolves to its lexical binding; shadowing does not alter the outer value unexpectedly.

**Relevant code/tests to inspect:** vm_compiler.js slot allocation/resolveVar; native GET_LOC/SET_LOC/GET_UP/SET_UP

**Dependencies:** VM-SCOPE-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-05] Preserve let and var loop-capture behaviour after lowering

**Status: DONE — PHASE-1 SCOPE fixture verifies let per-iteration capture and var shared binding.**

**Description and rationale:** Loop binding semantics may be changed by TypeScript/ES lowering before the VM sees the code.

**Fixture design:** Separate let and var loops that store closures in an array and call them after loop completion.

**Implementation walkthrough:**

1. Run original Node fixtures
1. inspect lowered output to see whether per-iteration environments are represented
1. run protected code on each backend
1. separate lowering defects from VM defects.

**Expected result and acceptance:** let closures preserve per-iteration values; var closures preserve shared function-scoped binding semantics.

**Relevant code/tests to inspect:** src/lowerer.js; vm_compiler.js loop/closure compilation; runtime closure/environment handlers

**Dependencies:** VM-SCOPE-01–04; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-06] Test named function-expression self-reference with shadowed outer names

**Status: COVERED BY EXISTING TEST — regression tests for bugs 1–10 verify named function-expression self-recursion (testBug7).**

**Description and rationale:** A named function expression's private self-binding is different from a same-named outer variable.

**Fixture design:** Outer variable recur has one value; named function expression recur recursively calls itself; inspect outer name after recursion.

**Implementation walkthrough:**

1. Build bounded recursion
1. assert recursive result and outer value
1. compare to Node
1. inspect selfSlot/GET_SELF only if mismatch.

**Expected result and acceptance:** Recursive calls resolve to the expression's self-binding and the outer binding remains unchanged.

**Relevant code/tests to inspect:** vm_compiler.js selfName/selfSlot and GET_SELF; runtime CLOSURE/GET_SELF handlers

**Dependencies:** VM-SCOPE-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-07] Verify inner function-declaration hoisting and closure initialization order

**Status: DONE — PHASE-1 SCOPE fixture calls an inner function declaration before its textual declaration.**

**Description and rationale:** The compiler emits inner declarations before the body; hoisting and captured initialization must still follow language semantics.

**Fixture design:** Call an inner function before its textual declaration; make it capture an enclosing variable in a second case.

**Implementation walkthrough:**

1. Establish Node result/errors
1. compare when declaration is called early
1. test capture
1. inspect collectFnVarAndInnerFns and generated CLOSURE assignment order on mismatch.

**Expected result and acceptance:** Inner declarations are available at the correct time and capture the correct environment; unsupported cases fail explicitly.

**Relevant code/tests to inspect:** vm_compiler.js collectFnVarAndInnerFns/hoistedTopFns; lowerer.js; CLOSURE runtime handlers

**Dependencies:** VM-SCOPE-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-SCOPE-08] Keep escaped closures valid across unrelated VM invocations

**Status: DONE — PHASE-1 SCOPE fixture invokes an escaped closure after unrelated factory/VM calls.**

**Description and rationale:** An escaped closure must not depend on a transient call stack or a frame reused by later executions.

**Fixture design:** Retain a closure, call unrelated VM functions that allocate locals/closures, then invoke the retained closure again.

**Implementation walkthrough:**

1. Create and retain closure A
1. run unrelated VM calls
1. call A
1. create B and alternate A/B
1. repeat bounded times on each backend.

**Expected result and acceptance:** Captured state survives unrelated calls and temporary frame allocations.

**Relevant code/tests to inspect:** vm_core_tpl.js EnvFrame/ClosureCtx/env_frame_release; vm_wasm_tpl.js frame/handle management; vm_fallback.js

**Dependencies:** VM-SCOPE-01–03; Phase 4 lifecycle coverage.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-CALL-01] Preserve method receiver binding and detached-call behaviour

**Status: DONE — PHASE-1 CALL fixture verifies property receiver and detached strict-function behaviour.**

**Description and rationale:** CALL_METHOD and CALL use different receiver paths; incorrect receiver handling changes observable this.

**Fixture design:** Object method returns this.marker; call as obj.read(), then save and call as detached function.

**Implementation walkthrough:**

1. Test property-call and detached-call in strict/non-strict functions
1. record value or exception
1. compare Node and each verified backend.

**Expected result and acceptance:** Method call receives object receiver; detached call follows strictness and JS receiver rules.

**Relevant code/tests to inspect:** vm_compiler.js call expression emission; vm_core_tpl.js CALL/CALL_METHOD; WASM/fallback call handlers

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-CALL-02] Preserve lexical this through nested arrow functions

**Status: DONE — PHASE-1 CALL fixture verifies nested arrows preserve lexical this after the factory returns.**

**Description and rationale:** Arrow functions inherit this lexically and must not acquire a new dynamic receiver.

**Fixture design:** A method returns an arrow that returns another arrow; call the deepest arrow after the method has returned.

**Implementation walkthrough:**

1. Set a distinct receiver marker
1. invoke nested arrows after outer return
1. include ordinary-function contrast
1. compare each backend with Node.

**Expected result and acceptance:** Every arrow observes the lexical this value expected by Node.

**Relevant code/tests to inspect:** lowerer.js arrow transform; vm_compiler.js GET_THIS/capture; runtime function invocation

**Dependencies:** VM-SCOPE-02; VM-CALL-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-CALL-03] Verify arguments binding and arrow inheritance

**Status: COVERED BY EXISTING AND NEW TESTS — testBug9 verifies arrow inheritance of arguments; PHASE-1 CALL also checks an ordinary nested function gets its own arguments.**

**Description and rationale:** Ordinary functions own arguments; arrows inherit arguments from the lexical enclosing function.

**Fixture design:** Compare an ordinary function, an arrow nested inside it, and an ordinary function nested inside the arrow.

**Implementation walkthrough:**

1. Read arguments.length and indexed entries
1. check that nested ordinary functions receive their own arguments
1. inspect lowering if mismatch.

**Expected result and acceptance:** Ordinary and arrow functions resolve arguments according to lexical rules.

**Relevant code/tests to inspect:** vm_compiler.js GET_ARGS/identifier resolution; lowerer.js; runtime GET_ARGS handling

**Dependencies:** VM-CALL-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-CALL-04] Verify constructor calls and object-return override semantics

**Status: DONE — PHASE-1 CALL constructor fixture verifies object-return override and primitive-return behaviour.**

**Description and rationale:** NEW delegates to host construction, but the VM must preserve constructor receiver and explicit-return rules.

**Fixture design:** Test constructor assigning this.value, returning an object, and returning a primitive.

**Implementation walkthrough:**

1. Compare constructed value properties and instanceof with Node
1. isolate each constructor
1. run all verified backends.

**Expected result and acceptance:** Object return overrides constructed instance; primitive return does not; supported construction matches Node.

**Relevant code/tests to inspect:** vm_compiler.js NewExpression; vm_core_tpl.js JSC_OP_NEW; WASM/fallback NEW paths

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-CALL-05] Check missing, extra, and explicitly undefined arguments

**Status: DONE — PHASE-1 CALL fixture compares zero, one, extra, and explicit-undefined argument cases.**

**Description and rationale:** Missing arguments, explicit undefined, extra arguments, and arguments.length are observably different.

**Fixture design:** Call one function with zero, fewer, expected, extra, and explicit-undefined arguments; include lowered defaults only if supported.

**Implementation walkthrough:**

1. Return arguments.length and selected parameters
1. establish Node results
1. add a TypeScript default-parameter case separately
1. compare all backends.

**Expected result and acceptance:** Arity and parameter values match Node; unsupported parameter syntax is diagnosed rather than silently changed.

**Relevant code/tests to inspect:** lowerer.js; vm_compiler.js parameter slot allocation/GET_ARGS; invocation handlers

**Dependencies:** VM-CALL-03; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-01] Test addition coercion across number, string, and object operands

**Status: DONE — PHASE-1 EXPR fixture verifies numeric/string addition and object-to-primitive conversion order.**

**Description and rationale:** ADD must implement ToPrimitive and choose numeric addition or concatenation correctly.

**Fixture design:** Use number+number, string+number, number+string, null/boolean, and an object with controlled valueOf/toString hooks.

**Implementation walkthrough:**

1. Create an operand-pair matrix
1. count conversion-hook calls
1. compare type/value/side effects with Node on each backend.

**Expected result and acceptance:** Result type, value, conversion order, and hook count match Node.

**Relevant code/tests to inspect:** vm_compiler.js BinaryExpression; vm_core_tpl.js JSC_OP_ADD; WASM/fallback ADD

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-02] Distinguish abstract equality from strict equality

**Status: DONE — PHASE-1 EXPR fixture distinguishes coercive and strict equality.**

**Description and rationale:** EQ/NEQ and SEQ/SNEQ must implement different coercion rules.

**Fixture design:** Compare 1/'1', null/undefined, 0/false, and identical versus structurally equal objects under ==, !=, ===, !==.

**Implementation walkthrough:**

1. Build a pair/operator matrix
1. calculate expected results in Node
1. inspect emitted opcode if a discrepancy occurs
1. compare each backend.

**Expected result and acceptance:** All four operators match Node for every pair.

**Relevant code/tests to inspect:** vm_compiler.js equality emission; native/WASM/fallback equality handlers

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-03] Verify truthiness and short-circuit expression value semantics

**Status: DONE — PHASE-1 EXPR fixture verifies short-circuit operand values and side-effect counts.**

**Description and rationale:** Logical operators return operand values and short-circuit; they are not merely boolean branch instructions.

**Fixture design:** Test a || fallback, a && fallback, nested expressions, and conditional expressions with non-boolean operands.

**Implementation walkthrough:**

1. Use distinct truthy/falsy values
1. add side-effect counters to right operands
1. assert returned operand identity/type and evaluation trace.

**Expected result and acceptance:** Returned value and right-side evaluation count match Node.

**Relevant code/tests to inspect:** vm_compiler.js logical/conditional expression compilation; JMP_FALSE/JMP_TRUE; runtime dispatch

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-04] Expand numeric edge-case coverage beyond exponentiation

**Status: DONE — PHASE-1 EXPR fixture covers signed zero, modulo signs, NaN, division, subtraction, and numeric bitwise/shift operators; existing tests cover exponentiation and BigInt arithmetic.**

**Description and rationale:** AUDIT-08 covers exponentiation, not all arithmetic behaviour for NaN, infinities, or signed zero.

**Fixture design:** Test NEG/POS, ADD/SUB/MUL/DIV/MOD, comparisons, bitwise operations, NaN, infinities, +0, and -0 where supported.

**Implementation walkthrough:**

1. Inventory emitted numeric opcodes
1. construct boundary inputs
1. use Object.is/Number.isNaN
1. compare all backends to Node.

**Expected result and acceptance:** Every emitted numeric operator matches Node for selected boundary values.

**Relevant code/tests to inspect:** vm_compiler.js opcode list and operator emission; native/WASM/fallback operation branches

**Dependencies:** BASE-01; BASE-04; retain AUDIT-08 as existing POW evidence.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-05] Check typeof, void, and unresolved-global read semantics

**Status: DONE — PHASE-1 EXPR fixture checks typeof on an undeclared name, ordinary unresolved reads, and void side effects.**

**Description and rationale:** typeof undeclared, ordinary unresolved reads, local undefined, and void side effects have different language behaviour.

**Fixture design:** Evaluate typeof missingName, missingName, typeof localUndefined, and void incrementCounter().

**Implementation walkthrough:**

1. Run separate cases so a throw does not hide other results
1. compare return value, side-effect count, and ReferenceError type.

**Expected result and acceptance:** typeof and void follow ECMAScript behaviour and ordinary unresolved reads throw as Node does.

**Relevant code/tests to inspect:** vm_compiler.js identifier/typeof handling; TYPEOF_GLOBAL/TYPEOF/VOID runtime paths

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-EXPR-06] Verify in and instanceof across inherited and custom prototype cases

**Status: COVERED BY EXISTING AND NEW TESTS — PHASE-1 OBJECT verifies inherited in/prototype behaviour; constructor tests verify positive instanceof; existing regression covers invalid instanceof operands.**

**Description and rationale:** IN and INSTANCEOF depend on host object/prototype semantics and invalid operands may throw.

**Fixture design:** Test own/inherited/absent property; normal instance; changed prototype; invalid right-hand operand.

**Implementation walkthrough:**

1. Create controlled prototype chains
1. assert positive/negative outcomes and TypeError cases
1. compare all backends with Node.

**Expected result and acceptance:** Membership, instance tests, and invalid-operand exceptions match Node.

**Relevant code/tests to inspect:** vm_compiler.js in/instanceof emission; native/WASM/fallback branches

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-OBJ-01] Test computed property keys and key coercion for reads and writes

**Status: DONE — PHASE-1 OBJECT fixture verifies computed key ToPropertyKey conversion and read/write.**

**Description and rationale:** Property key conversion must preserve string/number equivalence and supported symbol/object coercion behaviour.

**Fixture design:** Read/write numeric and string keys; if symbols are supported, include symbol; include object key with controlled primitive conversion.

**Implementation walkthrough:**

1. Test literal versus computed access
1. inspect own keys
1. record conversion-hook side effects
1. run all backends.

**Expected result and acceptance:** Key conversion and property identity match Node; unsupported key classes are explicitly excluded.

**Relevant code/tests to inspect:** vm_compiler.js element access/property assignment; GET_PROP/SET_PROP/DEL_PROP handlers

**Dependencies:** VM-EXPR-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-OBJ-02] Verify getter and setter receiver, order, and exception behaviour

**Status: DONE — PHASE-1 OBJECT fixture verifies getter/setter receiver, sequencing, and thrown-object identity.**

**Description and rationale:** Final values alone do not establish correct accessor receiver, ordering, or thrown-error propagation.

**Fixture design:** Define getters/setters on object and prototype; record this, side effects, assigned values; have one accessor throw.

**Implementation walkthrough:**

1. Read/write via direct and computed access
1. assert call order and receiver
1. compare thrown error category/value with Node.

**Expected result and acceptance:** Getter/setter invocation, receiver, ordering, and exceptions match Node.

**Relevant code/tests to inspect:** vm_compiler.js property access; native/WASM/fallback GET_PROP/SET_PROP; lowering/AST accessor paths

**Dependencies:** VM-CALL-01; VM-OBJ-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-OBJ-03] Verify prototype lookup, own-property checks, and inherited mutation

**Status: DONE — PHASE-1 OBJECT fixture verifies inherited reads, in, own-property state, and child shadowing.**

**Description and rationale:** Inherited reads, membership, and assignment to a child are distinct behaviours.

**Fixture design:** Prototype supplies value; child reads it, assigns same property, then reports own/inherited state.

**Implementation walkthrough:**

1. Build a two-level prototype chain
1. inspect before/after assignment
1. verify prototype remains unchanged
1. compare Node.

**Expected result and acceptance:** Prototype lookup and child shadowing match Node; assignment does not mutate prototype unexpectedly.

**Relevant code/tests to inspect:** GET_PROP/SET_PROP/IN paths in vm_compiler.js and runtimes

**Dependencies:** VM-OBJ-01; VM-EXPR-06; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-OBJ-04] Test sparse-array holes, length changes, and enumeration

**Status: DONE — PHASE-1 OBJECT fixture verifies sparse holes, deletion, length, and key enumeration.**

**Description and rationale:** A hole differs from explicit undefined; delete and length assignment affect enumeration and indexed presence.

**Fixture design:** Create array with hole and explicit undefined; delete index; truncate length; inspect keys and loop enumeration.

**Implementation walkthrough:**

1. Assert index presence, reads, length, Object.keys/for-in results
1. compare Node and every backend.

**Expected result and acceptance:** Sparse/dense array observations and enumeration match Node.

**Relevant code/tests to inspect:** vm_compiler.js array/property/delete/enumeration; NEW_ARR/DEL_PROP/FOR_IN_KEYS runtime handlers

**Dependencies:** VM-OBJ-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-FLOW-01] Verify nested loops, labelled control flow, and switch fall-through

**Status: DONE — PHASE-1 FLOW fixture verifies nested loops, continue/break, and switch fall-through; existing regression also exercises abrupt loop completion.**

**Description and rationale:** Jump patching/stack discipline may fail in nested or abrupt paths; a basic switch test only covers one path.

**Fixture design:** Nested loops with break/continue and switch with intentional fall-through; use a sequence log.

**Implementation walkthrough:**

1. Separate loop and switch fixtures
1. log side-effect order in Node
1. compare protected output on each backend
1. inspect jump targets only on mismatch.

**Expected result and acceptance:** Branch targets and side-effect sequence match Node.

**Relevant code/tests to inspect:** vm_compiler.js label patching and loop/switch lowering; JMP/JMP_FALSE/JMP_TRUE handlers

**Dependencies:** BASE-01; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-FLOW-02] Propagate exceptions across nested VM function calls

**Status: DONE — PHASE-1 FLOW fixture verifies a nested VM-call throw is caught by its caller with identity preserved.**

**Description and rationale:** Exceptions crossing VM function boundaries must unwind to the correct catch and preserve thrown values.

**Fixture design:** Nested callee throws a primitive, object, and Error; catch at immediate and outer caller in separate cases.

**Implementation walkthrough:**

1. Assert exact catch boundary, identity/value, error name/code, and side-effect trace
1. compare Node and every backend.

**Expected result and acceptance:** Correct catch receives the original thrown value; no generic error substitution.

**Relevant code/tests to inspect:** vm_compiler.js try/catch and call emission; PUSH_TRY/POP_TRY/THROW and unwind paths

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-FLOW-03] Verify finally execution during return and throw unwinding

**Status: COVERED BY EXISTING AND NEW TESTS — existing bug regression verifies finally overriding return and break/continue paths; PHASE-1 FLOW verifies finally execution after nested-call throw/catch.**

**Description and rationale:** Finally executes during abrupt completion and its own completion can override a prior return/throw.

**Fixture design:** Separate functions with return in try, throw in try, and return/throw in finally; record trace.

**Implementation walkthrough:**

1. Establish each Node outcome
1. assert final result/exception and finally side effects
1. inspect try-stack emission only on mismatch.

**Expected result and acceptance:** Execution order and completion precedence match Node.

**Relevant code/tests to inspect:** vm_compiler.js TryStatement; native/WASM/fallback try-stack and unwind handling

**Dependencies:** VM-FLOW-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [VM-FLOW-04] Test nested catch scopes and rethrow identity

**Status: DONE — PHASE-1 FLOW fixture verifies nested catch/rethrow preserves thrown-object identity.**

**Description and rationale:** Catch bindings are scoped and rethrow should preserve the same thrown value.

**Fixture design:** Throw one Error object, catch inside a nested function, record a side effect, rethrow, then compare identity in outer catch.

**Implementation walkthrough:**

1. Assert same object identity, fields, side-effect order, and no catch-variable leakage
1. run all backends.

**Expected result and acceptance:** Outer catch receives the original object; catch binding scope matches Node.

**Relevant code/tests to inspect:** vm_compiler.js catch-clause slots/THROW; runtime try handling

**Dependencies:** VM-SCOPE-04; VM-FLOW-02; BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---


## Phase 2 completion record

**Status: COMPLETE (2026-12-29) for the tested semantic corpus and current Linux host/toolchain.**

- `BASE-04` completed: backend identity is proven by preserving exactly one of `_D_N`, `_D_W`, or `_D_F` and checking a returned VM closure's source marker. The native wrapper reports `[native code]`; the WASM bridge wrapper is distinct from the fallback wrapper; fallback uses the `_jsc_fn` wrapper marker.
- `BACK-01` completed: native-only-payload execution succeeds and reports the native marker; when native is absent and only WASM remains, the run is identified as WASM rather than counted as native; all-payloads-absent controls fail.
- `BACK-02` completed: WASM-only-payload execution with `JSCLOAK_FORCE_WASM=1` succeeds and reports the WASM marker; when WASM is absent and fallback remains, the run is identified as fallback; forced fallback with its payload absent fails.
- `BACK-03` completed: all seven shared Phase 1 fixtures pass against the original Node.js result on native, forced WASM, and forced fallback — 21 backend/fixture executions.
- `BACK-04` completed: a dedicated fixture compares thrown primitive, `TypeError`, and host `JSON.parse` exceptions across all three backends. The existing key/precheck integration test continues to verify wrong-key and failed-precheck rejection across native, WASM, and fallback. Missing-backend negative controls are also required to fail.

**New evidence:** `tests/vm-conformance/phase1-fixtures.cjs` is the single shared source corpus; `tests/vm-conformance/phase2.test.cjs` contains identity, parity, and exception tests. The Phase 1 runner was refactored to consume the shared fixture data without changing its assertions.

**Important scope boundary:** This is sampled parity for the seven Phase 1 fixtures plus selected exception/key paths, not full ECMAScript compliance or exhaustive backend equivalence. It was executed on Linux x64 with the available Node/C/Clang toolchain; platform-specific parity remains untested.

---

## Phase 2 — Backend parity

### [BACK-01] Prove native backend execution independently of hybrid fallback

**Status: DONE — `[PHASE-2][IDENTITY]` retains only `_D_N`; the probe reports native and the all-payloads-absent control fails.**

**Description and rationale:** Hybrid mode catches native failures; native success must be distinguished from WASM/fallback success.

**Fixture design:** Same fixture in hybrid and native-only builds; a controlled missing/mismatched native artifact as negative control.

**Implementation walkthrough:**

1. Use BASE-04 identity proof
1. run native-only and hybrid
1. force load failure
1. record target tuple and addon artifact
1. assert negative control fails visibly.

**Expected result and acceptance:** Passing native test is demonstrably .node execution; failed native load never masquerades as native pass.

**Relevant code/tests to inspect:** packager.js native loader/runBody; native_compiler.js; existing native-only integration tests

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BACK-02] Prove WASM backend execution independently of fallback

**Status: DONE — `[PHASE-2][IDENTITY]` retains only `_D_W`, forces WASM, reports the WASM bridge marker, and rejects the all-payloads-absent control.**

**Description and rationale:** JSCLOAK_FORCE_WASM skips native but launcher may still fall back if WASM initialization fails.

**Fixture design:** Hybrid bundle with valid WASM and a negative control with absent/invalid WASM payload.

**Implementation walkthrough:**

1. Use backend identity proof
1. force WASM
1. prove WASM entry was reached
1. run negative control and require explicit fallback/failure identification
1. record module imports.

**Expected result and acceptance:** WASM success and fallback after WASM failure are distinguishable.

**Relevant code/tests to inspect:** packager.js FORCE_WASM/WASM fallback branch; vm_wasm_tpl.js

**Dependencies:** BASE-04.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BACK-03] Run the semantic fixture corpus as a native/WASM/fallback differential matrix

**Status: DONE — `[PHASE-2][PARITY]` runs all seven shared Phase 1 fixtures on each backend; 21/21 executions match the original Node.js result.**

**Description and rationale:** One integration fixture cannot localize backend-specific semantic differences across the language subset.

**Fixture design:** The completed Phase 1 fixtures, each returning a deterministic structured result.

**Implementation walkthrough:**

1. Use Node as oracle
1. execute each fixture through verified native/WASM/fallback
1. normalize only documented function-stringification or platform noise
1. report per-fixture discrepancies.

**Expected result and acceptance:** Every supported fixture produces equivalent observable behaviour across Node and all supported VM backends.

**Relevant code/tests to inspect:** tests/vm-conformance; packager.js; all runtime implementations

**Dependencies:** Phase 1 semantic fixtures; BACK-01; BACK-02.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [BACK-04] Compare exception and initialization failure behaviour across backends

**Status: DONE — `[PHASE-2][ERROR]` compares thrown primitive, `TypeError`, and host callback exceptions across three backends; existing key/precheck tests and identity negative controls cover initialization rejection.**

**Description and rationale:** Backends may agree on success but diverge on thrown values, errors, or post-failure usability.

**Fixture design:** Normal return, thrown Error, thrown primitive, host callback exception, and invalid initialization input.

**Implementation walkthrough:**

1. Separate language exceptions from infrastructure failures
1. compare catch result, name/code, process state, and ability to make a later valid call
1. run each backend independently.

**Expected result and acceptance:** Language exceptions retain meaning; initialization failures remain distinct and do not poison later valid execution unexpectedly.

**Relevant code/tests to inspect:** vm_core_tpl.js; vm_wasm_tpl.js; vm_fallback.js; packager.js

**Dependencies:** VM-FLOW-02–04; BACK-01–03.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---


## Phase 3 completion record

**Status: COMPLETE (2026-12-29) for the documented raw format, all three reader paths, bounded launcher payload decoding, and default diagnostic opacity.**

- `IMAGE-01`: the documented writer layout is parsed and serialized byte-for-byte; the fixture covers constant tags 0–6, multiple functions, and varied code streams.
- `IMAGE-02`: format inspection establishes that the raw VM image has no magic or version field. The native/WASM envelope owns the per-build magic, raw length, total-length, and CRC32 checks; generated C-reader assertions preserve those checks. Raw declared counts and lengths are independently mutated and rejected.
- `IMAGE-03`: truncation, invalid tags, malformed numeric/string payloads, inconsistent parameter/local records, and truncated function code are rejected.
- `IMAGE-04`: unknown opcodes, truncated operands, invalid constant/local/function references, invalid lexical depth, out-of-range branches, and branches into operand bytes are rejected before dispatch.
- `IMAGE-05`: launcher payload encoding/decoding is capped at 64 MiB decompressed and compressed input bounds; expansion-limit and malformed-payload tests produce generic `E0` failures.
- `IMAGE-06`: `SECURITY.md` now distinguishes CRC32 corruption detection, key-derived checks, the current stream/substitution encryption, and authenticated encryption. The default launcher/native/WASM artifacts are scanned for descriptive `ERR_JSC_*` identifiers and internal guard-reason strings.

**Evidence:** `tests/vm-conformance/phase3.test.cjs`; `reports/VM_IMAGE_FORMAT.md`; `SECURITY.md`. Focused result: 5 passed, 0 failed. Direct native/WASM/fallback malformed-image checks cover nine mutation classes; all three readers reject them, while valid initialization controls pass.

**Scope limitations:** The raw stream currently has no explicit version field; this is documented as a format-evolution gap, not falsely reported as a tested version check. The 64 MiB caps are protective implementation limits, not proof of unbounded resource safety. CRC32 is not a cryptographic authenticator. Absolute runtime opacity is not possible; platform failures, behavior, memory, and external instrumentation remain observable. Detailed telemetry remains opt-in.

---

## Phase 3 — VM image and serialization integrity

### [IMAGE-01] Verify VM image encode/decode round-trip structure

**Status: DONE — `[PHASE-3][IMAGE-01]` parses and reserializes a deterministic multi-function image byte-for-byte with all seven constant tags.**

**Description and rationale:** Serialization bugs can exist even when individual runtime handlers are correct.

**Fixture design:** Small compiled module with multiple functions, constants, and different operand types.

**Implementation walkthrough:**

1. Inspect writer/readers and document format
1. compile deterministic sample
1. decode through available parser hooks
1. compare header, function records, code, constants, and opcode map.

**Expected result and acceptance:** Valid images preserve documented structure and references through serialization/deserialization.

**Relevant code/tests to inspect:** vm_compiler.js; native/WASM/fallback image readers

**Dependencies:** Phase 1 and Phase 2 semantic baseline.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [IMAGE-02] Reject invalid VM image magic, version, and declared lengths

**Status: DONE WITH FORMAT CLARIFICATION — the raw image has no magic/version fields. `[PHASE-3][IMAGE-01]` documents that fact; `[PHASE-3][IMAGE-02/03/04]` mutates inner counts and declared lengths; the generated native/WASM envelope checks are asserted in generated C.**

**Description and rationale:** Parser metadata must be validated before reading records or allocating based on untrusted lengths.

**Fixture design:** Start with valid image and mutate one field at a time: magic, version, total length, record count, payload length.

**Implementation walkthrough:**

1. Keep valid control
1. create independent mutations
1. feed to parser in isolated process
1. assert stable format/init failure and no partial execution.

**Expected result and acceptance:** Each malformed header/length is rejected before VM execution without a crash.

**Relevant code/tests to inspect:** vm_core_tpl.js image parser/decrypt verification; vm_wasm_tpl.js image parsing; vm_fallback.js

**Dependencies:** IMAGE-01.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [IMAGE-03] Reject truncated images and inconsistent function/constant records

**Status: DONE — `[PHASE-3][IMAGE-02/03/04]` rejects truncated headers/numbers/strings/function code, impossible counts, inconsistent parameter/local counts, and trailing data.**

**Description and rationale:** Partial records can trigger out-of-bounds reads or partially initialized VM state.

**Fixture design:** Truncate valid image at each boundary; separately alter function and constant record lengths.

**Implementation walkthrough:**

1. Identify record boundaries
1. produce bounded truncated variants
1. feed each to parser
1. assert controlled rejection and no function execution.

**Expected result and acceptance:** All truncated/inconsistent records fail safely; valid control remains executable.

**Relevant code/tests to inspect:** vm_compiler.js serialization layout; native/WASM/fallback readers

**Dependencies:** IMAGE-01/02.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [IMAGE-04] Validate opcode values, operands, constant indexes, and jump targets

**Status: DONE — `[PHASE-3][IMAGE-02/03/04]` and `[PHASE-3][IMAGE-03/04]` validate shuffled opcode names, operand widths/references, lexical references, jump range, and instruction-boundary alignment across all three readers.**

**Description and rationale:** Valid outer image structure can still contain invalid instruction references reaching the dispatch loop.

**Fixture design:** Mutate one bytecode stream with unknown opcode, out-of-range constant/function/slot, truncated operand, and bad jump target.

**Implementation walkthrough:**

1. Inventory instruction widths
1. build a small mutated image per class
1. validate before execution or isolate child process
1. assert bounded failure, no crash/hang.

**Expected result and acceptance:** Invalid instructions/references are rejected deterministically before unsafe stack or memory access.

**Relevant code/tests to inspect:** vm_compiler.js opcode/operand emission; native/WASM/fallback dispatch loops and validators

**Dependencies:** IMAGE-01–03.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [IMAGE-05] Apply bounded decompression and payload-size validation

**Status: DONE — `[PHASE-3][IMAGE-05]` tests successful payload round-trip, compressed expansion rejected under a bounded test cap, malformed data normalized to `E0`, and the generated launcher embeds the 64 MiB inflate limit.**

**Description and rationale:** Malformed compressed payloads should not trigger unbounded allocation or host exhaustion.

**Fixture design:** Small valid, truncated, inconsistent, and bounded high-expansion compressed payloads.

**Implementation walkthrough:**

1. Trace packager compression/decryption order
1. identify actual size guards
1. construct small payloads
1. assert valid decode and controlled rejection beyond documented bounds.

**Expected result and acceptance:** Payload sizes are validated and malformed compression fails within bounded resource use.

**Relevant code/tests to inspect:** packager.js encryptPayload/decryptPayload and inflateSync path; launcher metadata parsing

**Dependencies:** IMAGE-01/02.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---

### [IMAGE-06] Separate corruption detection, keyed checks, encryption, and authenticity claims

**Status: DONE — `SECURITY.md` and `reports/VM_IMAGE_FORMAT.md` now distinguish the CRC32 envelope, proof/key derivation, the S-box/stream transform, and AEAD. `[PHASE-3][IMAGE-06/DIAGNOSTICS]` checks default artifact opacity.**

**Description and rationale:** CRC32 is not cryptographic authentication; a stream-encryption construction or key embedded in the client does not establish server-grade authenticity.

**Fixture design:** Synthetic payloads built with/without runtime key/precheck, modified across ciphertext/metadata/check fields and wrong/correct key.

**Implementation walkthrough:**

1. Trace every derivation/verification
1. classify fields as encrypted/hashed/CRC/keyed
1. mutate fields independently
1. record which changes are detected and whether the verification secret is external or embedded.

**Expected result and acceptance:** Documentation distinguishes corruption checks, keyed checks, encryption, and authenticated encryption according to the construction actually used.

**Additional Phase 3 revision (2026-12-29):** Remove descriptive `ERR_JSC_*` identifiers from default generated output and infrastructure error surfaces. Replace them with one generic opaque `E0` code/message (or omit the public code safely), and verify the launcher plus directly available native/WASM artefacts. Keep detailed reason telemetry opt-in and disabled by default. Preserve application-thrown exceptions. Do not claim that every runtime/platform clue can be eliminated.

**Relevant code/tests to inspect:** packager.js; vm_core_tpl.js; vm_wasm_tpl.js; SECURITY.md

**Dependencies:** IMAGE-01–05.

**Scope boundary:** Test specification only. Do not alter VM/compiler/runtime/packager implementation as part of adding this test. First create and run a failing test, isolate the responsible stage, and request implementation authorization separately.

---


## Phase 4 — Runtime lifecycle and robustness

**Status: COMPLETE (2026-12-29).** The four Phase 4 items now have focused cross-backend regression coverage in `tests/vm-conformance/phase4.test.cjs`; implementation details and test evidence are recorded in `reports/PHASE4_RUNTIME_LIFECYCLE.md`.

### [LIFE-01] Define and test nested VM entry from a host callback

**Status: DONE — `[PHASE-4][LIFE-01]` passes on native, WASM, and fallback.** A synthetic host callback invokes a VM closure while the caller's VM frame is active. The fixture covers a normal return, a host-thrown object, catch/unwind, and a subsequent call to the same captured closure. Backend identity is checked in every run.

### [LIFE-02] Test bounded recursion and stack-exhaustion failure behaviour

**Status: DONE — `[PHASE-4][LIFE-02]` verifies the shared 256-entry VM invocation limit on all three backends.** With one exported wrapper frame, `descend(254)` reaches 256 active VM invocations and succeeds; `descend(255)` attempts the 257th, throws `RangeError("Maximum call stack size exceeded")`, and a later shallow call succeeds. The limit is intentionally stricter than unrestricted Node.js recursion and is now a documented VM resource boundary.

### [LIFE-03] Verify cleanup after exceptions in nested calls with live closures

**Status: DONE — `[PHASE-4][LIFE-03]` passes across native, WASM, and fallback.** The fixture retains a mutable closure while nested functions throw and are caught 120 times; the retained closure remains callable and preserves its captured state after every unwind sequence. A native ASan/UBSan workload repeats the unwind case without a sanitizer report.

### [LIFE-04] Measure bounded repeated-call and closure-churn stability

**Status: DONE — `[PHASE-4][LIFE-04]` passes across native, WASM, and fallback.** Eight batches of 1,500 transient closures (12,000 total) produce the expected deterministic sums while a separately retained control closure preserves mutable state. Existing `[AUDIT-03]` continues to cover GC reclamation/plateau, double release, and abrupt worker termination on native/WASM.

**Phase 4 verification:** four focused tests pass; the focused regression command also passes `[AUDIT-03]`, `[AUDIT-11]`, and `[AUDIT-11b]`. A sanitizer-enabled native build completed the bounded-recursion, post-error recovery, 200 nested-exception, and 10,000-closure workload with ASan/UBSan enabled. Details and scope limits are in `reports/PHASE4_RUNTIME_LIFECYCLE.md`.


## Phase 5 completion record

**Status: COMPLETE (2026-12-29) for the synthetic Linux x86_64 / Node.js assessment scope.** All six PROTECT groups are implemented in tests/vm-conformance/phase5.test.cjs and pass. The detailed evidence, representative artifact measurements, exact scope, and limitations are in reports/PHASE5_PROTECTION_ASSESSMENT.md.

| ID | Disposition and evidence |
|---|---|
| PROTECT-01 | DONE — hybrid, no-WASM, and native-only artifacts were built and inspected. Backend identity was verified at runtime; native-only omission and failure controls passed. |
| PROTECT-02 | DONE — direct plaintext scans were followed by reversible extraction. The unkeyed hybrid fallback exposed the VM image, opcode-name table, and synthetic text/number/property constants. Decrypted native payloads were inspectable ELF files; the tested source markers were absent from simple ELF strings scans. |
| PROTECT-03 | DONE — build-time key, runtime environment name/value, precheck source/result, metadata, and fallback-key derivation were separated. Missing/wrong key and precheck inputs failed on all three backends; same-process runtime key visibility was demonstrated. |
| PROTECT-04 | DONE — the same seed reproduced the opcode map, VM image, wrapper key, and S-box; a different seed changed those generated values. This establishes deterministic variation, not cryptographic entropy. |
| PROTECT-05 | DONE — clean-host, GDB/ptrace, and benign LD_PRELOAD cases were tested on Linux x86_64. The native probe rejects any LD_PRELOAD presence; hybrid mode can downgrade to WASM or JS fallback after native rejection. |
| PROTECT-06 | DONE — SECURITY.md was rewritten to distinguish measured properties from unsupported assumptions. The two defined Node-API ELF symbols were verified and the earlier one-symbol test title corrected. |

The --anti-debug CLI help now states that the OS probe applies to the native tier and hybrid mode may fall back. No native/WASM interpreter, VM compiler, or packager execution behaviour was changed in this phase. The pre-existing hybrid fallback policy is retained and its anti-debug limitation is now explicit.

**Focused verification:** node --test tests/vm-conformance/phase5.test.cjs — 7 passed, 0 failed, 0 skipped (six PROTECT subtests plus the parent assessment). See the report for representative build sizes, environment, commands, and non-claims.

**Exit decision:** Phase 5's acceptance gate is met for the measured synthetic host. This is not a proof of security, reverse-engineering resistance, or cross-platform anti-debug portability.

---

## Latest verification

**Phase 0 baseline (2026-12-29):** `npm test` — 77 total; 26 passed; 0 failed; 0 skipped; 51 TODO; 57.064 seconds.  
**Phase 1 full-suite checkpoint (2026-12-29):** `npm test` — 54 total; 33 passed; 0 failed; 0 skipped; 21 TODO; 64.329 seconds.  
**Focused Phase 1 suite after fixture extraction:** 7 passed; 0 failed; 0 skipped.  
**Focused Phase 2 identity:** 1 passed; 0 failed.  
**Focused Phase 2 parity:** 1 passed; 0 failed; 7 fixtures × 3 verified backends.  
**Focused Phase 2 exceptions:** 1 passed; 0 failed.  
**Phase 2 full-suite checkpoint (2026-12-29):** `npm test` — 52 total; 36 passed; 0 failed; 0 skipped; 16 TODO; 82.036 seconds. Evidence: `reports/PHASE2_FULL_SUITE_2026-12-29.txt` and `reports/PHASE2_BACKEND_PARITY.md`.

**Focused Phase 3 suite (2026-12-29):** 5 passed; 0 failed; 0 skipped; direct native/WASM/fallback corrupt-image checks and diagnostic-opacity checks passed.  
**Phase 3 full-suite checkpoint (2026-12-29):** `npm test` — 51 total; 41 passed; 0 failed; 0 skipped; 10 TODO; 96.434 seconds. Evidence: `reports/PHASE3_FULL_SUITE_2026-12-29.txt` and `reports/PHASE3_IMAGE_INTEGRITY.md`.

The current active TODO queue is empty. BASE-04, BACK-01 through BACK-04, IMAGE-01 through IMAGE-06, LIFE-01 through LIFE-04, and PROTECT-01 through PROTECT-06 are complete and documented with evidence. The 27 Phase 1 candidates remain dispositioned as completed/covered evidence, not active placeholders.

## Updating this registry

- Change an entry from TODO to DONE only when an executable test has replaced the placeholder and passed.
- Record the exact test file/name and verification command; keep the original ID stable.
- Distinguish test written, test passing, defect fixed, and documentation updated. These are separate milestones.
- Update the roadmap status dashboard after each confirmed milestone.
- Do not mark a roadmap phase complete merely because its TODOs exist or its tests have been authored.
- Do not claim backend parity if the launcher could have silently selected another backend.

## Immediate next work

Proceed to Phase 7 — cryptographic inventory and design audit. Phase 6 has changed profile defaults and fallback policy; retain the Phase 6 regression suite and keep platform claims scoped to what is executed and verified.

**Phase 4 verification (2026-12-29):** Four focused tests in tests/vm-conformance/phase4.test.cjs pass across native, WASM, and fallback. The combined lifecycle/audit command passes 7/7 (PHASE-4, AUDIT-03, AUDIT-11). The native sanitizer workload passes with ASan/UBSan enabled; see reports/PHASE4_RUNTIME_LIFECYCLE.md. **Phase 4 full-suite checkpoint (2026-12-29):** npm test — 51 total; 45 passed; 0 failed; 0 skipped; 6 Phase 5 TODOs; 95.648 seconds. Evidence: reports/PHASE4_FULL_SUITE_2026-12-29.txt and reports/PHASE4_RUNTIME_LIFECYCLE.md.

**Phase 5 verification (2026-12-29):** Focused suite — 7 total, 7 passed, 0 failed, 0 skipped. Integrated npm test — 52 total, 52 passed, 0 failed, 0 skipped, 0 TODO; 116.051 seconds. Captured in reports/PHASE5_FULL_SUITE_2026-12-29.txt. Evidence: reports/PHASE5_PROTECTION_ASSESSMENT.md and tests/vm-conformance/phase5.test.cjs.


## Phase 6 completion record

**Status: COMPLETE (2026-12-29).** The native profile is now the default and omits WASM/JavaScript VM fallback payloads. The portable profile is an explicit opt-in. The removed `--native-only` flag returns a migration error. Portable builds emit a build warning, actual JavaScript fallback execution emits a runtime notice, and payload/proof/VM initialization failures do not silently downgrade after successful native loading.

Focused evidence: `node --test tests/vm-conformance/phase6.test.cjs` — 6 passed, 0 failed, 0 skipped, 0 TODO. Integrated evidence: `npm test` — 58 total, 58 passed, 0 failed, 0 skipped, 0 TODO; 108.496 seconds. Full output: `reports/PHASE6_FULL_SUITE_2026-12-29.txt`.


---

## Phase 7 completion record

**Status: COMPLETE (2026-12-29).** The cryptographic source inventory and design audit are recorded in reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md.

- The shared xorshift64* build PRNG and its consumers were traced. It is non-cryptographic and has at most 64 bits of state entropy.
- Launcher and native/WASM envelope transforms were classified as reversible obfuscation, not standard encryption or AEAD.
- CRC32 and the 32-bit table digest were classified as non-cryptographic checks.
- The runtime key/precheck/external-proof and master-key paths were traced. The proof is a local consistency token, not a MAC, signature, or remote attestation; direct SHA-256 key hashing is not a password KDF.
- The stored envelope salt is not used as a nonce or in the inspected key derivation.
- tests/vm-conformance/phase7.test.cjs compiles the generated C SHA-256 implementation and compares 21 deterministic vectors against Node.js crypto. Focused result: 1 passed, 0 failed, 0 skipped.
- Integrated npm test result: 59 total, 59 passed, 0 failed, 0 skipped, 0 TODO; 145.011 seconds. Evidence: reports/PHASE7_FULL_SUITE_2026-12-29.txt.
- No production cryptographic primitive or runtime behaviour was changed.

The next planned work is Phase 9 — hosted cross-platform CI for supported Linux, Windows, and macOS targets.


---

## Phase 8 completion record

**Status: COMPLETE (2026-12-29) for the documented Linux/Node evidence scope.** Full design, implementation decisions, and limitations are recorded in reports/PHASE8_ANTI_DEBUG_POLICY.md.

- AD-01: added structured detector observations with separate signal and unavailable bitmasks; Linux and macOS probe failures remain distinguishable from clear.
- AD-02: added a pure policy evaluator. off and observe continue; enforce rejects both signal and unavailable.
- AD-03: removed the environment probe from the 72-byte master-key derivation input. The final four bytes are fixed to zero in the native build/runtime contract, aligned with WASM.
- AD-04/AD-05: added bootstrap and periodic enforcement using the same policy decision. Removed strike-counter dispatcher poisoning and disp_xor / run_salt mutation; a latched E0 rejection is used instead.
- AD-06: added --anti-debug-policy off|observe|enforce; retained --anti-debug as native-profile enforce alias. Portable enforce is rejected; portable observe requires a native tier and discloses WASM/fallback bypass.
- AD-07/AD-08: instrumentation environment variables are classified as hints rather than proof of malicious activity; diagnostics are opt-in through JSCLOAK_AD_DIAGNOSTICS=1; existing worker/re-entry behaviour retained.
- AD-09: SECURITY.md, roadmap, coverage matrix, registry and Phase 8 report updated.

Focused Phase 8: 6 total, 6 passed, 0 failed, 0 skipped, 0 TODO. Updated [AUDIT-02] also tests injected post-init signal behaviour in both enforce (rejects) and observe (continues) modes. Final full integration: 65 total, 65 passed, 0 failed, 0 skipped, 0 TODO; 126.735 seconds. This run includes the paired post-init periodic signal check for both enforce and observe modes. Evidence: reports/PHASE8_FULL_SUITE_2026-12-29.txt.

Platform boundary: Linux x86_64 / Node.js runtime tested. macOS and Windows detector paths remain source-inspected and await Phase 9 CI. The policy does not provide whole-artifact observation in portable mode or tamper resistance against a device owner.

The next planned work is Phase 9 — hosted cross-platform CI for supported Linux, Windows, and macOS targets.


---

## Phase 9 execution record — fifth-round Windows remediation prepared, hosted rerun pending

**Status:** IN PROGRESS. The GitHub Actions matrix targets Ubuntu 24.04, macOS 26, and Windows 2022 on Node.js 22.x and 24.x (six jobs). Run 52536745787 passed Ubuntu 22/24 but failed both Windows jobs with four failures and two skips; macOS jobs were cancelled. Fifth-round local fixes address PE exports, Clang-to-MinGW linking, and Windows worker path resolution. The local full suite passes 66/66, but Windows and macOS hosted validation remain outstanding.

- Added platform-specific native linker argument generation for Windows and Node import-library discovery via `node.lib`.
- Expanded Node header discovery to include the running Node installation directory.
- Updated platform-specific binary format, symbol/export inspection (including the PE export table), and staged-addon deletion expectations. Linux-only preload/ptrace checks are explicitly scoped rather than presented as cross-platform evidence.
- CI pins TypeScript 5.9.3 for `.ts` integration fixtures; macOS installs LLVM+LLD; Windows downloads the matching Node headers and `node.lib`, sets `NODE_INCLUDE_DIR`/`NODE_LIB_FILE`, and verifies compiler/linker/inspection tools.
- Local Linux x86_64 / Node.js 26.14.0 verification: TypeScript 6.0.2 — 65 passed, 0 failed, 0 skipped, 0 TODO (121.375 seconds); TypeScript 5.9.3 before AUDIT-08 adjustment — 65/65 (126.994 seconds); final TypeScript 5.9.3 after literal one-ULP comparison — 65 passed, 0 failed, 0 skipped, 0 TODO (138.126 seconds). Full outputs: `reports/PHASE9_LINUX_FULL_SUITE_2026-12-29.txt`, `reports/PHASE9_LINUX_TS5_FULL_SUITE_2026-12-29.txt`, `reports/PHASE9_LINUX_TS5_ULP_FINAL_SUITE_2026-12-29.txt`, `reports/PHASE9_LINUX_TS5_WINDOWS_PORTABILITY_SUITE_2026-12-29.txt`, and `reports/PHASE9_LINUX_TS5_FIFTH_REMEDIATION_SUITE_2026-12-29.txt`.
- The workflow YAML parses successfully. Focused addon export and linker-contract checks: 2 passed.
- First hosted run 52525703466 was unsuccessful: retired macOS 14 jobs were cancelled, Ubuntu failed on the TypeScript deprecation setting, and Windows could not resolve Node in the MSYS2 shell. Second run 52530470412: Ubuntu 24 / Node 24 passed 65/65; Ubuntu 24 / Node 22 failed only AUDIT-08 fractional-power string equality; Windows and macOS failed at prerequisite checks before tests. Third run 52533104127: both Ubuntu jobs passed; both Windows suites ran but failed on absolute-path ESM imports, Clang MSVC target/PIC flags, and loaded-DLL staging cleanup; the macOS jobs remained queued with no runner assignment. Fourth-round run 52536745787: Ubuntu 22/24 passed; Windows 22/24 each failed four tests with two skips (PE addon exports, explicit Clang linking, AUDIT-03 Windows worker path, AUDIT-02 Clang linking); macOS jobs were cancelled before execution. Fifth-round local changes define `BUILDING_NODE_EXTENSION` for Windows, route Clang-produced PE objects through MinGW GCC for linking, pass AUDIT-03 worker paths as `file://` URLs converted with `fileURLToPath`, and parse GNU PE export-name table variants. Focused Linux regression selection passes 5/5; full TypeScript 5.9.3 suite passes 66/66, 0 failed, 0 skipped, 0 TODO (147.170 seconds). Fifth hosted run pending; Windows addon load and macOS native runtime behaviour remain unverified.

**Close condition:** execute all six hosted jobs; review Windows addon build/load and macOS native runtime results; resolve or explicitly document remaining failures; then record run links and actual results in `reports/PHASE9_CROSS_PLATFORM_CI.md`. Do not close the Phase 9 tracker solely because the workflow file exists.
