# JSCloak Development Roadmap

**Working directory:** `jscloak-workcopy`  
**Project version:** 1.0.0  
**Status:** Phase 9 partially validated: Ubuntu and Windows 22/24 plus macOS 24 pass; macOS 22 was cancelled and remains unverified
**Scope:** VM correctness → backend parity → image integrity → runtime resilience → protection assessment → native-first artifact policy → cryptographic and runtime-policy review → cross-platform CI

## Live status dashboard — updated 2026-12-29

| Workstream | Current status | Evidence / next gate |
|---|---|---|
| Phase 0 — baseline and coverage inventory | **Complete (2026-12-29)** | Coverage matrix and baseline recorded; existing harness accepted for native-only fixtures. BASE-04 was closed by the Phase 2 identity tests. |
| Phase 1 — VM semantic conformance | **Complete (2026-12-29)** | Seven focused native-only differential tests pass; the 27 candidate TODOs are completed or credited to existing regression coverage. Full suite: 33 passed, 0 failed, 21 TODO. |
| Phase 2 — backend parity | **Complete (2026-12-29)** | Native/WASM/fallback identity proved with exclusive-payload controls; seven Phase 1 fixtures pass across all three backends; exception paths checked. |
| Phase 3 — image and serialization integrity | **Complete (2026-12-29)** | Raw format documented; native/WASM/fallback validate malformed images; decompression bounded; default infrastructure diagnostics made opaque. |
| Phase 4 — lifecycle and robustness | **Complete (2026-12-29)** | Four focused lifecycle tests pass across native/WASM/fallback; shared 256-entry VM invocation cap; native ASan/UBSan workload passed. See `reports/PHASE4_RUNTIME_LIFECYCLE.md`. |
| Phase 5 — protection assessment | **Complete (2026-12-29)** | Six evidence groups pass; artifact composition, hybrid fallback disclosure, runtime key visibility, seed variation, and native anti-debug/fallback behaviour are measured. See reports/PHASE5_PROTECTION_ASSESSMENT.md. |
| Phase 6 — native-first profiles and fail-closed fallback | **Complete (2026-12-29)** | Native is the default; portable is an explicit opt-in; build/runtime warnings and tier-failure boundaries have focused and full-suite tests. See reports/PHASE6_BUILD_PROFILES.md. |
| Phase 7 — cryptographic inventory and design audit | **Complete (2026-12-29)** | Launcher, VM-envelope, proof, key-derivation, PRNG and salt paths traced; generated C SHA-256 matched 21 reference vectors; full suite 59/59. No production crypto changed. See reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md. |
| Phase 8 — anti-debug policy separation | **Complete (2026-12-29)** | Structured detector results, off/observe/enforce policy, KDF decoupling, non-destructive periodic rejection, and native/portable policy validation. Full suite: 65/65. See reports/PHASE8_ANTI_DEBUG_POLICY.md. |
| Phase 9 — cross-platform CI | **Partially validated; one matrix job outstanding** | Hosted run 52545041331 passed Ubuntu 24.04 and Windows 2022 on Node 22/24, plus macOS 26 on Node 24. macOS 26 / Node 22 was cancelled before execution. Local Linux suite: 66/66. See reports/PHASE9_CROSS_PLATFORM_CI.md. |

**Current activity:** Phases 0–8 are complete. Phase 9 targets Ubuntu 24.04, macOS 26, and Windows 2022 on Node.js 22.x and 24.x. Hosted run 52525703466 exposed an obsolete macOS runner, TypeScript 5 compatibility, and Windows PATH issues; run 52530470412 confirmed Ubuntu 24 / Node 24 passes but revealed missing LLD on macOS, absent Node headers on Windows, and a one-ULP fractional-power test assumption on Node 22. Local remediation installs Homebrew LLD, downloads Node-version-matched Windows headers and `node.lib` with explicit metadata guards, and permits only a literal one-ULP difference for positive finite fractional exponentiation while preserving exact edge-case checks. The focused `AUDIT-08` test passes; the final full TypeScript 5.9.3 suite also passes 65/65, 0 failed, 0 skipped, 0 TODO in 138.126 seconds. Run 52533104127 confirmed both Ubuntu jobs pass, while Windows ESM file-URL imports, Clang target/PIC flags, and loaded-DLL test cleanup failed; macOS jobs remained queued. Local fixes for those Windows test harness issues now pass the focused regression set 8/8. The complete TypeScript 5.9.3 Linux suite after these portability changes also passes 65/65 with 0 failed, 0 skipped, and 0 TODO (123.663 seconds). Run 52536745787 passed Ubuntu 22/24 but failed both Windows jobs with four failures and two skips each: PE addon exports, explicit Clang linking, AUDIT-03 worker path resolution, and AUDIT-02 Clang linking. Both macOS jobs were cancelled before execution. Fifth-round local changes define BUILDING_NODE_EXTENSION for Windows, route Clang-produced COFF objects through MinGW GCC at link time, use a file URL for the AUDIT-03 worker module path, and parse the GNU PE export-name table variants. Focused regression selection passes 5/5 and the full TypeScript 5.9.3 Linux suite passes 66/66, 0 failed, 0 skipped, 0 TODO (147.170 seconds). Run 52543010973 passed Ubuntu 22/24 and Windows 22/24. macOS 26 / Node 24 failed only the AUDIT-04 assembly-name assertion because Apple Clang/arm64 inlined the static zeroing helper; macOS 26 / Node 22 was still queued. A Darwin-only `-fno-inline` is now applied to the assembly-inspection command, leaving production VM code unchanged; focused AUDIT-04 passes on Linux. Run 52545041331 confirms five of six matrix jobs pass: Ubuntu and Windows on Node 22/24, and macOS on Node 24. macOS 26 / Node 22 was cancelled before execution; rerun that job to close the Phase 9 matrix. Phase 8 detector runtime semantics remain Linux-validated only. Phase 4 established tested lifecycle boundaries, not general memory-safety or concurrency guarantees.

**Phase 0 completion (2026-12-29):** BASE-01 completed in `reports/COVERAGE_MATRIX.md`; BASE-02 completed in `reports/BASELINE_2026-12-29.txt`; BASE-03 resolved without introducing a generic comparator because the existing test harness is sufficient. BASE-04 was completed in Phase 2 with exclusive-payload backend identity tests.

**Phase 1 completion (2026-12-29):** Seven focused native-only differential tests pass. Full suite: 54 total, 33 passed, 0 failed, 0 skipped, 21 TODO; duration 64.329 seconds. The detailed report is `reports/PHASE1_CONFORMANCE.md`. Semantic conformance is established for the tested native VM path; parity of WASM and fallback is not claimed.

**Phase 2 completion (2026-12-29):** Three focused Phase 2 tests pass: backend identity with exclusive payloads and fail-closed negative controls; all seven Phase 1 fixtures across native/WASM/fallback (21 matching executions); and thrown primitive, `TypeError`, and host-callback exception parity. The final `npm test` run reports 52 total, 36 passed, 0 failed, 0 skipped, 16 TODO; duration 82.036 seconds. Evidence: `reports/PHASE2_BACKEND_PARITY.md` and `reports/PHASE2_FULL_SUITE_2026-12-29.txt`. This is sampled Linux x64 parity, not exhaustive language or cross-platform proof.

**Phase 3 completion (2026-12-29):** Five focused tests pass. The raw format is documented in `reports/VM_IMAGE_FORMAT.md`; native, WASM, and fallback readers reject malformed records and bytecode before dispatch; generated launcher payload decoding is bounded to 64 MiB; default JSCloak infrastructure errors use opaque codes and omit descriptive guard categories. The final `npm test` run reports 51 total, 41 passed, 0 failed, 0 skipped, 10 TODO; duration 96.434 seconds. Evidence: `reports/PHASE3_FULL_SUITE_2026-12-29.txt`, `reports/PHASE3_IMAGE_INTEGRITY.md`, and `tests/vm-conformance/phase3.test.cjs`.

**Phase 0 baseline (2026-12-29):** `npm test` completed with 77 total tests, 26 passed, 0 failed, 0 skipped, and 51 TODO; duration 57.064 seconds. Platform and toolchain details are preserved in the baseline report. At that Phase 2 checkpoint, the active queue contained 16 items for Phases 3–5. At the Phase 3 checkpoint, IMAGE-01 through IMAGE-06 had closed and the remaining queue was 10 items for Phases 4–5. Phase 4 later closed with six Phase 5 items remaining; Phase 5 has now closed and the active queue is empty.

**Previously completed work (before this roadmap):** AUDIT-09, AUDIT-10, and AUDIT-11b were fixed in the work copy; the then-current suite reported 26 passed, 0 failed, and 0 TODOs. Those are completed audit findings, not completion of roadmap Phases 1–5.

---

## 1. Purpose

This roadmap defines a staged development and verification programme for JSCloak. The central objective is to establish that the protected program behaves like the original program across the VM's supported language subset and execution backends before spending effort increasing obfuscation complexity.

The order is deliberate:

1. Establish a trustworthy baseline and map existing coverage.
2. Audit the VM's JavaScript semantics, starting with lexical environments and closures.
3. Verify that native, WebAssembly, and JavaScript VM backends implement those semantics consistently.
4. Audit VM-image encoding, decoding, validation, and failure handling.
5. Test lifecycle and runtime resilience.
6. Assess the actual protection delivered by the system against its documented threat model.
7. Convert findings into regression coverage and revise documentation.

The project should not treat “the bundle runs” as proof of correctness. A successful build can still contain an incorrectly compiled function, a backend-specific semantic defect, or an error hidden by an automatic fallback.

## 2. Current baseline and verified project shape

The following facts describe the working copy as inspected for this plan.

- The work is being carried out in `/home/anggi/.gemini/antigravity/scratch/jscloak-workcopy`, not in the original project directory.
- The work copy has no Git metadata. It is a separate copy, but changes should still be kept narrow and auditable.
- The package test command is `npm test`, currently invoking `node tests/test_jscloak.mjs`.
- The main test file is a large, single-file Node test suite. New test organisation must be integrated deliberately; simply placing files under a new directory will not guarantee that `npm test` runs them.
- The existing suite already covers multiple areas: integration across execution tiers, module handling, runtime hooks, worker/lifecycle behaviour, anti-debug checks, hardening, and the previously fixed AUDIT-09, AUDIT-10, and AUDIT-11b findings.
- The existing hybrid launcher exposes backend-selection controls used in tests: `JSCLOAK_FORCE_WASM=1` skips native execution, while `JSCLOAK_FALLBACK=1` selects the pure-JavaScript VM fallback. Native-only builds deliberately omit the other two tiers.
- The compiler defines local and outer-variable operations, including `GET_LOC`, `SET_LOC`, `GET_UP`, `SET_UP`, and `CLOSURE`. Native and WASM runtimes contain corresponding execution paths; the fallback interpreter also handles local and outer-variable operations.
- `SECURITY.md` already makes substantial claims about closure environments, lifecycle management, backend behaviour, payload integrity, and hardening. These should be treated as claims to verify, not as test evidence in themselves.

**Pre-registry result:** 26 tests passed, 0 failed, and 0 TODOs after the earlier audit fixes. **Post-registry verification (2026-12-29):** 77 tests total, 26 passed, 0 failed, 0 skipped, and 51 TODO. The TODO registrations were discovered through the normal `npm test` command.

### Important distinction

The existence of closure opcodes and environment-frame structures demonstrates that closure support is intended and implemented at a structural level. It does not establish that every supported closure pattern has correct ECMAScript behaviour. Likewise, a passing cross-backend integration test does not establish parity for every operation or error path.

---

## 3. Guiding principles

### 3.1 Correctness before stronger obfuscation

Do not add more dispatcher complexity, anti-debugging logic, or encryption layers while important semantic behaviour remains unmeasured. A more complicated VM that returns subtly wrong results is a worse product.

### 3.2 Compare against the language runtime

For each semantic fixture, execute the original source with the same Node.js runtime and compare it with the protected output. Node.js is the behavioural oracle for the supported subset. A discrepancy must be reduced to a small reproducible example before changing compiler or runtime code.

### 3.3 Separate pipeline stages

Classify every failure as one of the following before assigning a fix:

1. Source parsing or TypeScript transformation.
2. Bundling or module rewriting.
3. AST transformation.
4. VM eligibility analysis or bytecode compilation.
5. VM-image serialization or decoding.
6. Native, WASM, or fallback execution.
7. Launcher, host bindings, or module integration.

A failure that occurs before bytecode generation should not be “fixed” in a runtime opcode handler. A backend failure should not be hidden by changing the source transformation unless the transformation itself is at fault.

### 3.4 Make backend selection observable

Tests must prove which backend actually executed. Do not infer backend selection merely from a successful process exit. Where a hybrid launcher can silently fall through to another tier, add a reliable test-only observation or a fail-closed test configuration before treating the result as evidence for that backend.

### 3.5 Add tests before implementation changes

For each confirmed defect:

1. Record the expected behaviour.
2. Add the smallest failing regression test.
3. Run it against the original source and protected output.
4. Identify the failing pipeline stage.
5. Implement the smallest targeted correction.
6. Run the focused test, then the entire suite.
7. Record any compatibility trade-off or unsupported syntax boundary.

### 3.6 Keep the security model realistic

JSCloak is a client-side code-protection tool. Obfuscation can raise analysis costs; it cannot make code executing on an untrusted machine permanently secret. Do not use real credentials, production keys, personal data, or third-party software as reverse-engineering fixtures. All protection experiments should use synthetic programs and synthetic secrets.

---

## 4. Phase 0 — Baseline, coverage inventory, and test infrastructure

**Status: COMPLETE — BASE-01 and BASE-02 are done; BASE-03 is resolved without adding a helper; BASE-04 was completed in Phase 2.**

**Priority:** First  
**Objective:** Make future findings reproducible and prevent duplicate or misleading tests.

### Work items

1. Run the existing full suite from the work copy and record the exact Node.js version, platform, architecture, compiler versions, and available optional tools.
2. Record the current test count and result. Preserve the command output as a baseline artefact inside the work copy.
3. Inventory existing tests by capability. At minimum, classify:
   - parser/lowering and TypeScript features;
   - local and outer-variable access;
   - nested and returned functions;
   - function calls, methods, constructors, and arguments;
   - arithmetic and coercion;
   - objects, arrays, properties, and prototypes;
   - exceptions and control flow;
   - modules and host context;
   - native/WASM/fallback selection;
   - VM-image validation;
   - lifecycle, workers, and cleanup;
   - hardening and protection claims.
4. For each category, mark coverage as **directly tested**, **tested indirectly**, **not tested**, or **unclear**. Do not add a test solely because a category sounds important; first check whether an existing test already establishes the same behaviour.
5. Review the test harness helpers in `tests/test_jscloak.mjs`. Decide which helpers should remain local and which should become reusable helpers for the new conformance suite.
6. Define a common result format for fixtures: build status, backend identity, exit code, stdout, stderr, thrown error category, and whether the original Node execution agrees with the protected execution.
7. Confirm how new test files will be run by the package test command. Any new test directory must be explicitly included in the runner or imported by the existing entry-point.

### Deliverables

- A coverage matrix with links or references to existing tests.
- A recorded clean baseline.
- A minimal reusable fixture runner, if the current helpers cannot support the conformance work cleanly.
- A documented backend-selection verification method.

### Exit gate

The existing suite passes unchanged, each important capability has a known coverage status, and the team can run a fixture against the original source and the protected bundle without manually comparing terminal output.

---

## 5. Phase 1 — VM semantic-conformance audit

**Status: COMPLETE (2026-12-29) — seven focused native-only differential fixtures pass, with existing direct regression tests credited for overlapping behaviours.**

**Verification:** `npm test` — 54 total, 33 passed, 0 failed, 0 skipped, 21 TODO; 64.329 seconds. Focused test module: 7 passed, 0 failed, 0 skipped.

**Deliverables:** `tests/vm-conformance/phase1.test.cjs`; `reports/PHASE1_CONFORMANCE.md`; updated `reports/COVERAGE_MATRIX.md`. The 27 Phase 1 candidate TODOs have been dispositioned and removed from the active TODO runner.

**Scope:** this phase establishes semantic agreement between the original Node runtime and the native-only JSCloak VM for the tested constructs. It does not prove WASM/fallback parity; backend identity and differential execution remain Phase 2.

**Priority:** Highest technical priority  
**Objective:** Establish correctness of the VM's supported JavaScript subset before comparing the backends or changing its protection mechanisms.

The compiler and runtimes should be treated as one semantic system. The compiler decides which variable is local, captured, global, or context-bound; the runtime must then preserve those decisions. The audit should begin with lexical scope and closures because these features cross the compiler, bytecode format, environment-frame implementation, and all three execution backends.

### 1A. Lexical environments and closures

**Relevant implementation areas**

- `src/vm_compiler.js`: scope-chain construction, slot allocation, variable resolution, inner-function compilation, and closure emission.
- `src/runtime/vm_core_tpl.js`: native environment frames, outer-variable handlers, closure creation, and frame cleanup.
- `src/runtime/vm_wasm_tpl.js`: WASM environment handles, outer-variable handlers, and closure support.
- `src/runtime/vm_fallback.js`: JavaScript VM implementation of local and outer-variable operations.
- `src/lowerer.js`: transformations that may turn modern lexical constructs into ES5 functions and closures.

**Test families to establish**

1. **Basic capture:** an inner function reads a variable declared in its outer function after the outer function has returned.
2. **Captured mutation:** multiple calls to a returned function read and update the same captured binding.
3. **Independent invocations:** two calls to the outer factory create separate environments; mutations in one must not leak into the other.
4. **Nested capture depth:** an inner function reads and writes bindings from more than one enclosing function.
5. **Shadowing:** an inner function declares a variable with the same name as an outer variable; reads and writes must target the correct binding.
6. **Multiple closures over one binding:** sibling closures must observe the same mutated binding when they close over the same declaration.
7. **Distinct captured bindings:** closures created from separate invocations must not accidentally share a slot or frame.
8. **Function-declaration hoisting:** inner function declarations must be available according to the supported source semantics, including when their declaration appears after a use.
9. **Named function expressions and recursion:** self-reference must work without being mistaken for an outer binding or global.
10. **Closures that return closures:** verify each level of the environment chain, not only one outer/inner pair.
11. **Loop capture after lowering:** test the observable behaviour of supported `let` and `var` loop patterns after TypeScript/ES lowering. Keep the source-level and lowered-level expectations explicit.
12. **Escaped closures and repeated invocation:** retain and call closures after unrelated VM calls have occurred, ensuring that a later execution does not overwrite an earlier environment.
13. **Lifecycle stress:** create and release many closures, then exercise surviving closures. Assert observable correctness and bounded resource behaviour; do not rely on a garbage collector running at an exact time.

**Walkthrough**

- Start with a plain JavaScript fixture that uses no modules, classes, or advanced syntax.
- Run it directly with Node.js and save the output.
- Build it with the ordinary hybrid configuration.
- Run the resulting bundle with native, forced-WASM, and forced-fallback selection, using a method that confirms the backend actually ran.
- Repeat any failing case with a VM-focused build or compiler-level test to distinguish lowering from bytecode/runtime behaviour.
- Reduce each failure to one scope relationship: local, one-level outer, multi-level outer, self-reference, or context/global.
- Only after locating the stage should the implementation be changed.

**Likely failure classes to watch**

- Wrong lexical depth in outer-variable instructions.
- A captured variable stored in a frame that is released too early.
- Sibling closures accidentally receiving separate copies instead of a shared binding.
- Two outer invocations sharing the same environment.
- Function declarations being emitted in the wrong order.
- The compiler resolving a shadowed name to the wrong slot.
- Lowering changing loop-binding semantics before the VM sees the code.

**Exit gate**

All defined closure and lexical-scope fixtures pass against Node.js on the canonical native-only VM path, or unsupported cases are rejected explicitly at build time with a clear diagnostic. Cross-backend parity is verified separately in Phase 2. Silent miscompilation is not an acceptable outcome.

### 1B. Function invocation and execution context

After closure behaviour is established, audit function-call semantics. These are related to scope but should be a separate test family because incorrect receiver binding or argument handling can look like a closure defect.

**Test families**

- ordinary function calls and nested calls;
- direct recursion and mutual recursion where supported;
- method calls and preservation of the receiver;
- detached method calls;
- constructor calls and returned-object behaviour;
- normal-function `this` versus lexical `this` in arrows;
- `arguments` handling and nested arrow inheritance;
- zero, fewer-than-declared, and more-than-declared arguments;
- strict and non-strict execution where supported;
- named function-expression self-reference;
- function values passed as arguments, returned, and stored as object properties.

**Walkthrough**

Use one fixture per calling convention. Compare values and observable receiver identity, not function source formatting. Run a test through the compiler and then each backend. If a feature is not supported by the VM, ensure the eligibility analysis either leaves it in a correct compatibility path or produces a deliberate diagnostic.

**Exit gate**

Each supported calling convention has a direct test and produces the same observable result as Node.js.

### 1C. Expressions, coercion, and primitive semantics

The VM should implement the behaviour of JavaScript operations, not merely the result for ordinary integer inputs.

**Test families**

- addition with numbers, strings, and mixed operands;
- subtraction, multiplication, division, remainder, and exponentiation;
- comparisons and equality, including strict versus coercive equality;
- truthiness and conditional branches;
- `typeof`, `void`, `in`, and `instanceof`;
- bitwise operations and signed/unsigned shifts;
- negative zero, `NaN`, positive/negative infinity, and division by zero;
- number/string conversion edge cases relevant to the implemented operators;
- property-key conversion and computed property access;
- operator behaviour when an operand is an object with conversion hooks.

Do not assume every ECMAScript feature belongs in the VM. First establish which operations the compiler emits and which the lowerer intentionally transforms or excludes. The test matrix should distinguish “supported and correct” from “unsupported and rejected.”

**Walkthrough**

For each operation, include ordinary values and at least one edge case. Use `Object.is` where it distinguishes values such as negative zero and `NaN`; otherwise compare structured JSON output. Keep thrown exceptions in the result comparison rather than treating every non-zero exit as equivalent.

**Exit gate**

Every emitted VM operator has direct semantic tests for normal and boundary inputs, with explicit unsupported-feature behaviour.

### 1D. Objects, arrays, and property semantics

**Test families**

- object and array creation;
- read, write, and delete of properties;
- numeric, string, and computed property names;
- getters and setters;
- inherited properties and prototype lookup;
- property access on nullish or primitive values;
- array indexing, length, and common iteration patterns emitted by the compiler;
- `for...in` enumeration and key order where the runtime contract requires it;
- regular-expression creation and the supported operations performed on regex values;
- method invocation where a getter or proxy-like host object is involved, if such values are admitted by the VM boundary.

The objective is not to implement a complete JavaScript object model independently. It is to establish that all operations currently emitted by the compiler preserve the behaviour expected by the lowered program.

**Exit gate**

All compiler-emitted object/array/property operations selected for the Phase 1 baseline are represented in the coverage matrix and pass on the canonical native-only VM path or are explicitly excluded. Cross-backend parity is Phase 2.

### 1E. Control flow and exceptions

**Test families**

- conditional branches and nested branches;
- loops, early exits, `break`, and `continue`;
- switch fall-through;
- return through nested control flow;
- throw and catch;
- nested try/catch;
- finally after normal completion, return, and throw;
- exceptions thrown by called functions;
- exception propagation across VM function boundaries;
- malformed or unsupported control-flow structures rejected during compilation.

**Walkthrough**

Keep expected exception class and observable side effects in the fixture. A test that only asserts “the program failed” is too weak: an incorrect error can hide a compiler defect. Include cases where finally changes a result or records that it ran.

**Exit gate**

All control-flow and exception opcodes emitted by the compiler have direct tests, including unwind and cross-function cases.

### 1F. Module and host-context semantics

The bundler and launcher provide bindings that are not ordinary local variables. Audit these only after core VM semantics are stable.

**Test families**

- CommonJS exports and reassignment of `module.exports`;
- local require and cached modules;
- circular dependencies;
- JSON modules;
- `__filename` and `__dirname`;
- entry-module versus imported-module behaviour;
- partial-VM context bindings and missing-context diagnostics;
- host global reads and writes in strict and non-strict cases.

**Exit gate**

The module/context contract documented by the project is tested independently from core language semantics.

---

## 6. Phase 2 — Backend parity

**Status: COMPLETE (2026-12-29) for the seven-fixture semantic corpus and selected exception/key paths on this Linux x64 host.**

**Verification:** `tests/vm-conformance/phase2.test.cjs` — 3 focused tests passed. The identity test proved native, WASM, and fallback independently by constructing bundles containing exactly one VM payload; mixed-payload controls also identified native-to-WASM and forced-WASM-to-fallback downgrade paths; removing all payloads caused each selection mode to fail. The parity test ran all seven shared Phase 1 fixtures on native, forced WASM, and forced fallback (21 backend/fixture executions), and every structured result matched the original Node.js run. The error test compared thrown primitive, `TypeError`, and host `JSON.parse` exceptions across all three backends.

**Deliverables:** `tests/vm-conformance/phase1-fixtures.cjs` (shared fixture corpus); refactored `phase1.test.cjs`; `tests/vm-conformance/phase2.test.cjs`; Phase 2 entries closed in `tests/vm-conformance/TODO.md`. Existing key/precheck integration tests continue to check invalid runtime key and precheck rejection across native, WASM, and fallback.

**Scope limitation:** This is measured parity for the listed fixtures and selected failure paths, not exhaustive equivalence or full ECMAScript conformance. Platform-specific backend parity outside this Linux x64/Node toolchain remains untested.

**Priority:** After the semantic corpus is stable  
**Objective:** Prove that native, WASM, and pure-JavaScript execution produce equivalent observable behaviour for the same VM image.

The backend implementations share a bytecode model but use different host interfaces and storage representations. A test passing on the native backend is not evidence that the WASM or fallback implementation is correct.

### Work items

1. Define a backend matrix for every semantic fixture.
2. Run native execution using the normal native-capable build and, where useful, a native-only build to prevent fallback from hiding native failures.
3. Run WASM using the existing force-WASM control. Confirm that the WASM payload exists and that execution did not silently fall through to the fallback.
4. Run the JavaScript VM using the existing force-fallback control.
5. Compare normalized results across all backends and with the original Node.js execution.
6. Test both successful execution and failure paths: thrown exceptions, invalid context, unsupported operations, and initialization failures.
7. Record backend-specific differences that are intentional, such as function stringification or platform-specific error text. Normalize only those differences; do not normalize away semantic discrepancies.
8. Test deterministic behaviour across repeated invocations and worker contexts where the project claims support.
9. Add a test-only backend identity mechanism if the current launcher does not make backend selection provable. It must not alter production semantics or create a public security bypass.

### Required comparison record

For each fixture, record:

- source/runtime result;
- protected bundle result;
- backend proven to have executed;
- exit status;
- normalized stdout/stderr;
- exception type and relevant error code;
- difference classification;
- supported/unsupported status.

### Exit gate

The same semantic corpus passes on every supported backend. Any intentionally different behaviour is documented and tested as an explicit backend contract, not left as an accidental discrepancy.

---

## 7. Phase 3 — VM image, serialization, and integrity validation

**Status: COMPLETE (2026-12-29) — raw format documented, all three runtime readers validate malformed images before dispatch, launcher decompression is bounded, and the requested diagnostic-opacity revision is applied.**

**Priority:** After semantic and backend correctness  
**Objective:** Ensure the VM image is encoded and decoded consistently, and that invalid or corrupted inputs fail safely.

### 3A. Format and round-trip correctness

Inspect the VM image writer and each reader before designing tests. Document the constant pool, function records, instruction operands, code lengths, opcode mapping, and outer envelope. The audit confirmed the raw VM image has no magic or version field; the native/WASM envelope carries a per-build magic, raw length, CRC32, salt, and dispatch map.

**Test families**

- encode/decode round trip for a small VM image;
- images with multiple functions and constants;
- empty or minimal valid images where supported;
- boundary values for function indices, constant indices, slot counts, and code lengths;
- deterministic decode of the same image;
- raw image version/magic absence documented; outer-envelope magic and length checks retained and asserted in generated native/WASM source;
- truncated header, truncated records, and inconsistent lengths;
- unknown or invalid opcode values;
- invalid function/constant references;
- invalid jump targets and malformed instruction operands.

### 3B. Corruption and defensive parsing

Test corrupted input as untrusted data. The expected behaviour is a controlled rejection, not a crash, out-of-bounds access, unbounded allocation, or execution of partially decoded content.

Include:

- byte flips in header and payload;
- altered lengths and counts;
- truncated compressed data;
- malformed metadata;
- invalid opcode tables;
- decompression errors and oversized declared output;
- invalid function records and inconsistent record boundaries.

Use bounded inputs and resource limits in tests. Do not use enormous allocations as a test strategy.

### 3C. Cryptographic claims and integrity terminology

Review the implementation and documentation carefully. CRC32 can detect accidental corruption but is not a cryptographic authenticity mechanism. A SHA-256-derived stream construction and substitution layer should not automatically be described as authenticated encryption. Determine exactly which fields are keyed, what is checked before execution, and whether tampering can be detected without relying on a secret that is shipped in the same bundle.

If the project requires cryptographic authenticity, evaluate a standard authenticated-encryption construction with a clear key-management model. Treat that as a design decision requiring separate review, not as a small patch to the existing packager.

### 3D. Runtime diagnostic opacity — revision requested 2026-12-29

**Additional requirement for this phase:** remove descriptive internal error identifiers such as `ERR_JSC_*` from generated protected output. Replace them with one generic, non-semantic opaque code/message (`E0`) or omit the public error code when the runtime API allows it safely. Do not expose whether a failure came from proof validation, anti-debug checks, teardown, initialization, or a particular internal guard.

Apply this consistently to the native N-API error path and the generated JavaScript launcher. The ordinary production build must not contain `ERR_JSC_*` identifiers or detailed guard-reason strings. Explicit diagnostic/telemetry mode is a separately documented opt-in and must remain off by default; do not mistake opt-in telemetry output for the ordinary cloak contract.

Add output-level regression checks over generated launcher text and the native/WASM artefacts where directly available. Check error `code`, `message`, and the output itself. Preserve correct JavaScript exception propagation for application-originated errors; this revision applies to JSCloak's own infrastructure errors, not user-thrown exceptions.

**Scope qualification:** The objective is to suppress JSCloak-specific diagnostic clues from the default protected artefacts and failure surface. It is not possible to guarantee that a local executable leaves absolutely no observable clue: runtime behaviour, generic exception types, platform loader errors, memory state, and external instrumentation can still reveal information. Do not claim perfect concealment.

### Exit gate

The VM image parser rejects malformed inputs safely, round-trip tests pass, payload decompression is bounded, and documentation distinguishes CRC/corruption checks, proof-derived key checks, encryption, and authenticated encryption. The default generated launcher and runtime artefacts contain no descriptive `ERR_JSC_*` identifiers or detailed internal guard-reason strings; all JSCloak infrastructure failures expose the same opaque `E0` code/message while application-thrown exceptions retain their semantics.

---

## 8. Phase 4 — Runtime lifecycle, robustness, and resource safety

**Status: COMPLETE (2026-12-29).** Four focused test groups are implemented in `tests/vm-conformance/phase4.test.cjs`; the four executable LIFE-01–04 TODO placeholders have been retired. Full evidence and scope limits are in `reports/PHASE4_RUNTIME_LIFECYCLE.md`.

**Objective:** Verify nested execution, bounded recursive entry, exception-unwind behaviour, and repeated closure activity without state corruption or uncontrolled host-process failure.

### Results

1. **Nested VM entry from a host callback (LIFE-01):** A host callback invokes a VM closure while another VM frame is active. Normal return, host-thrown object propagation, catch/unwind, and subsequent invocation of the same closure pass on native, WASM, and fallback.
2. **Recursion and stack-exhaustion behaviour (LIFE-02):** All backends now enforce a shared maximum of 256 simultaneously active VM function invocations. With the fixture's exported wrapper frame, `descend(254)` succeeds at 256 active frames; `descend(255)` is rejected with `RangeError("Maximum call stack size exceeded")`. A later shallow call succeeds, confirming that the guard does not leave stale depth state.
3. **Exception unwind with live closures (LIFE-03):** A mutable closure retained by the caller remains valid across 120 caught exceptions from nested VM calls on all three backends.
4. **Repeated closure churn (LIFE-04):** Eight batches of 1,500 create/call/discard closures (12,000 total) produce deterministic expected results while a separate retained closure preserves its mutable state, on all three backends.

### Implementation

- Native: `VMState.exec_depth` is guarded at the common VM entry wrapper; the counter is decremented after both normal and exceptional returns.
- WASM: the JS bridge tracks `_runDepth` around each exported/closure VM invocation and decrements it in `finally`.
- Fallback: a shared `_exec` wrapper counts recursive VM entries and uses `finally` to restore the count.
- All three use the same 256-entry policy and the same `RangeError` type/message. The VM-specific cap is intentionally more restrictive than unrestricted Node.js recursion; programs requiring more than 256 simultaneous VM invocations are outside the supported resource boundary.

### Verification and limitations

- Focused Phase 4 tests: 4 passed, 0 failed, 0 skipped; each test proves backend identity and compares the protected result to a Node.js oracle for the supported behaviour.
- Final full suite: `npm test` — **51 total, 45 passed, 0 failed, 0 skipped, 6 TODO; 95.648 seconds**. Captured in `reports/PHASE4_FULL_SUITE_2026-12-29.txt`.
- Focused combined regression run: Phase 4 plus `[AUDIT-03]`, `[AUDIT-11]`, and `[AUDIT-11b]` — 7 passed, 0 failed, 0 skipped.
- A native addon built with `JSCLOAK_ASAN=1` completed boundary recursion, post-error recovery, 200 nested-exception iterations, and 10,000 closure create/call/discard operations under AddressSanitizer and UndefinedBehaviorSanitizer without a sanitizer report.
- The sanitizer workload is a single native synthetic fixture, not a complete sanitizer proof. The 256-entry guard bounds recursive VM entry depth; it is not an instruction/time limit or a formal bound on all per-frame memory use. Existing `[AUDIT-03]` remains the GC/handle plateau and abrupt worker-termination evidence. See `reports/PHASE4_RUNTIME_LIFECYCLE.md`.

---

## 9. Phase 5 — Protection-strength and reverse-engineering assessment

**Status: COMPLETE (2026-12-29) for synthetic fixtures on Linux x86_64 / Node.js v26.14.0.**

**Objective:** Test the claims in SECURITY.md against generated artifacts, runtime behaviour, and locally available analysis tools. Avoid treating the absence of a plaintext string or a debugger-triggered failure as proof of comprehensive resistance.

### Completed evidence groups

| ID | Result |
|---|---|
| PROTECT-01 — Artifact composition | Hybrid, no-WASM, and native-only payload declarations and actual execution selections were tested. Native-only omits WASM and JS fallback payloads; it still embeds an extractable native ELF add-on. |
| PROTECT-02 — Static disclosure | Plaintext markers were absent from direct launcher/ELF string scans, but the unkeyed hybrid fallback was decrypted and parsed; synthetic text, number, and property markers were recovered from its VM constant pool. ELF sections, dependencies, and Node-API exports were inspected. |
| PROTECT-03 — Key/precheck handling | Build-time key and expected precheck values were absent as plaintext in the tested output; keyed fallback decryption required the configured key/precheck-derived material. Correct inputs succeeded and wrong/missing inputs failed across native/WASM/fallback. The executing process could read its runtime key from process.env. |
| PROTECT-04 — Build variation | Fixed-seed builds reproduced the tested opcode map, image, and wrapper parameters; a different seed changed them. This is deterministic obfuscation variation, not cryptographic entropy evidence. |
| PROTECT-05 — Anti-debug | Linux native checks reject a benign no-op LD_PRELOAD and GDB tracing in this environment. Hybrid mode can fall back to WASM after native rejection; forced WASM/fallback still execute. Other platform branches were source-inspected only. |
| PROTECT-06 — Claim review | SECURITY.md was rewritten to distinguish evidence, inference, and untested assumptions. The native ELF's two defined dynamic Node-API symbols were recorded accurately. |

### Implementation and scope

- Added tests/vm-conformance/phase5.test.cjs and imported it into the normal npm test suite.
- Removed the six Phase 5 TODO placeholders only after all six evidence groups passed.
- Updated CLI help so --anti-debug states its native-tier scope and warns that hybrid execution may fall back.
- Updated SECURITY.md, tests/vm-conformance/TODO.md, reports/COVERAGE_MATRIX.md, and this roadmap.
- No VM compiler, interpreter, native C runtime, WASM runtime, or packager semantics were changed in Phase 5. The then-existing hybrid fallback policy was measured and documented; Phase 6 subsequently changed the profile default and fallback error policy.

**Verification:** focused Phase 5 suite — 7 passed, 0 failed, 0 skipped. Integrated npm test — 52 total, 52 passed, 0 failed, 0 skipped, 0 TODO; 116.051 seconds. Captured in reports/PHASE5_FULL_SUITE_2026-12-29.txt.

**Evidence:** reports/PHASE5_PROTECTION_ASSESSMENT.md. This assessment covers synthetic fixtures on one Linux x86_64 / Node.js environment; it is not a general reverse-engineering or cross-platform security proof.

**Post-Phase-5 policy change:** Phase 6 changes the old hybrid default into the explicit `portable` profile and makes `native` the default. The original Phase 5 downgrade observation remains historically accurate for the code tested then; Phase 6 adds new evidence that a loaded native addon rejecting VM/proof initialization now fails closed instead of silently selecting WASM/JavaScript. See `reports/PHASE6_BUILD_PROFILES.md`.

---

## 10. Phase 6 — Native-first build profiles and fallback policy

**Status: COMPLETE (2026-12-29) — focused and integrated tests passed.**

**Objective:** Make the least-disclosing VM artifact the default, make portability an explicit trade-off, and prevent backend integrity/proof failures from silently selecting a weaker execution tier.

### Implemented policy

1. The `native` profile is the default. It requires native compilation, includes the native VM payload, and omits WASM and JavaScript VM fallback payloads and their runtime loaders.
2. The `portable` profile is an explicit opt-in via `--profile portable`. It may include native, WASM, and JavaScript fallback tiers. `--no-compile` and `--no-wasm` are portable-profile controls.
3. The obsolete `--native-only` flag is rejected with a migration message because native is now the default.
4. Portable builds emit a build-time disclosure warning. Actual entry into the JavaScript fallback emits a runtime `stderr` warning; `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` suppresses only that notice.
5. Portable fallback is permitted when a higher tier is absent or unavailable. Payload decoding errors, errors after the native addon loads (including VM/proof initialization rejection), and WASM module/VM initialization errors propagate rather than being caught and silently downgraded.
6. The interactive prompt now asks for a profile, defaulting to native.
7. The security model, coverage inventory, CLI help, package description, and roadmap were updated to reflect the new default and evidence.

### Regression evidence

`tests/vm-conformance/phase6.test.cjs` verifies native-default artifact composition, portable opt-in and warnings, backend selection, fallback when higher tiers are unavailable, fail-closed payload/proof errors, native-profile compilation requirements, and removal of the old flag. The Phase 5 anti-debug matrix was updated to assert that a loaded native addon rejecting initialization no longer downgrades to WASM.

### Known boundary

The launcher distinguishes native unavailability from post-load rejection using the observable `process.dlopen` lifecycle. A loader failure occurring before successful addon load remains eligible for portable fallback. This is a practical loader boundary, not proof that every native initialization failure is perfectly classified. The policy does not make client-side code confidential or make the native binary unextractable.

**Focused verification:** `node --test tests/vm-conformance/phase6.test.cjs` — 6 tests passed, 0 failed, 0 skipped, 0 TODO.

**Integrated verification:** `npm test` — 58 total, 58 passed, 0 failed, 0 skipped, 0 TODO; 108.496 seconds. Output: `reports/PHASE6_FULL_SUITE_2026-12-29.txt`.

**Evidence:** `reports/PHASE6_BUILD_PROFILES.md`.

---

## 11. Phase 7 — Cryptographic inventory and design audit

**Status: COMPLETE (2026-12-29).**

**Objective:** Determine the actual properties of launcher transforms, VM-image envelopes, key generation, proof derivation, and integrity checks before changing cryptographic code.

### Completed audit

1. Traced the shared build PRNG and its consumers. The generator is xorshift64*, initialized from an 8-byte random seed unless deterministic --seed is supplied. It is not a cryptographically secure PRNG; key-like outputs have at most 64 bits of state entropy.
2. Traced launcher payload transformation: zlib, S-box substitution, SHA-256-derived counter stream, XOR, Base64 reversal. Key and inverse table are colocated with the payload; no nonce or authentication tag is present.
3. Traced native/WASM VM-envelope transformation: custom S-box and repeating-key/ciphertext-feedback transform. CRC32 is a corruption check, not authentication.
4. Identified that the envelope salt is stored but is not used as a nonce or in the inspected key derivation.
5. Traced --key, runtime environment key, precheck, external proof, and master-key derivation. The proof is an unkeyed SHA-256 consistency token, not a MAC, signature, or remote attestation. The direct key/precheck hashes are not password KDFs.
6. Compiled the emitted C SHA-256 implementation and compared it with Node.js for 21 deterministic vectors, including padding boundaries and the 72-byte derivation input. All matched.
7. Updated SECURITY.md and produced reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md.

### Design decision

Keep the existing transformations classified as obfuscation if they continue to serve the project's analysis-cost objective. Do not add custom crypto layers or call them secure encryption. Do not put secrets that must remain secret in client artifacts. Consider AEAD only when a genuine key-management model exists; consider signatures for publisher provenance with the private signing key kept outside the artifact. Any cryptographic redesign requires a separate written design and review.

### Verification

node --test tests/vm-conformance/phase7.test.cjs — 1 passed, 0 failed, 0 skipped. The test compiles the emitted C SHA-256 function and compares 21 vectors against Node.js crypto.

**Production changes:** none to cryptographic algorithms, key generation, payload formats, proof handling, or runtime decryption.

---

## 12. Phase 8 — Anti-debug detection and enforcement policy separation

**Status: COMPLETE (2026-12-29) — focused and integrated verification passed.**  
**Objective:** Separate environmental observations from policy decisions, remove anti-debug signals from cryptographic key derivation, and enforce an explicit native/portable policy contract.

### 12.1 Pre-Phase 8 baseline and resolved gaps

The source trace identifies four separate concerns currently coupled together:

1. **Detection generation:** Before Phase 8, the native probe generator was embedded in `src/runtime/vm_hardening.js`. It is now isolated in `src/runtime/anti_debug.js:emitAntiDebugC` and returns structured observations. Linux checks `/proc/self/status` for `TracerPid` and checks whether `LD_PRELOAD` exists. macOS checks `P_TRACED` and `DYLD_INSERT_LIBRARIES`. Windows checks `IsDebuggerPresent`.
2. **Key derivation:** Before Phase 8, `vm_bootstrap` called `jsc_env_probe()` and placed its result in the final four bytes of the 72-byte master-key derivation input. This made a detector signal change the decryption key and caused bootstrap failure indirectly. Phase 8 removed this dependency; the four bytes are now fixed to zero in the native build/runtime contract.
3. **Runtime enforcement:** Before Phase 8, `jsc_ad_tick_check` used a strike counter and, after repeated signals, mutated `disp_xor` and `run_salt`, poisoned the VM, and threw `E0`. Phase 8 replaced this with an explicit policy result and a latched `E0` rejection without deliberate dispatcher mutation.
4. **Build-profile coverage:** native OS probes do not run in WASM or the JavaScript fallback. Phase 8 made this limitation explicit in build validation and runtime notices: `enforce` is native-only, while portable `observe` is tier-scoped and warns when execution bypasses the native tier.

There is already a measured false-positive class: the Linux detector treats the mere presence of `LD_PRELOAD` as a positive signal. Phase 5 verified that a benign no-op preload library is rejected. This is an instrumentation/environment hint, not proof that a debugger or malicious library is present.

The executable environment evidence remains Linux x86_64 / Node.js. The macOS and Windows code paths have been inspected but not runtime-validated. Phase 9 owns cross-platform CI; Phase 8 must not overstate platform coverage.

### 12.2 Implemented policy contract

The implementation establishes and tests the following boundaries:

**A. Detector — observation only**

The native detector returns a side-effect-free `JSCEnvObservation` with two bitmasks. Its classification distinguishes:
- `clear`: all probes supported by this build completed and found no configured signal;
- `signal`: one or more configured signals were observed;
- `unavailable`: the relevant probe could not be completed or is unsupported on this target.

The result preserves the signal source, distinguishing process tracing/debugger indicators from environment-based instrumentation hints such as `LD_PRELOAD` and `DYLD_INSERT_LIBRARIES`. These instrumentation hints are not represented as proof of malicious activity.

A failed `/proc` read or failed macOS `sysctl` call is represented as unavailable rather than `clear`. Partial/unavailable observations remain distinguishable from a clean result. The detector does not mutate `VMState`, dispatcher maps, run salts, key material, or execution state.

**B. Policy — independent decision**

The CLI and runtime implement three explicit policy modes:

| Mode | Probe behaviour | Enforcement |
|---|---|---|
| `off` | Do not compile/run anti-debug probes | No anti-debug rejection |
| `observe` | Run probes and retain their structured result | Never blocks execution; diagnostics are opt-in |
| `enforce` | Run probes at bootstrap and existing periodic checkpoints | Rejects execution when a configured signal is observed; use the standard opaque `E0` failure |

`unavailable` is not equivalent to `clear`. `enforce` rejects on either `signal` or `unavailable` (fail closed); `observe` continues and retains the unavailable result for opt-in diagnostics. A probe that cannot run is never silently represented as clean. This is deliberately strict and may reject unusual containers or unsupported environments, so users should select `observe` when they need to assess compatibility before enforcement.

**C. Key derivation — independent of environmental observations**

The detector result has been removed from the VM master-key derivation input. The generated runtime derives the same VM key material regardless of whether an environment probe reports clear, signal, or unavailable. The build-time and runtime derivation layouts remain identical.

The detector may affect an enforcement decision, but it must not alter the decryption key or make a cryptographic failure stand in for an anti-debug policy result.

**D. Enforcement — explicit and non-destructive**

At bootstrap, the runtime evaluates the detector result through the selected policy before user bytecode executes. At periodic checkpoints, it applies the same policy to new observations.

In `observe` mode, a positive signal does not change dispatcher state or prevent execution. In `enforce` mode, a blocking result stops execution through the normal opaque infrastructure failure path. The implementation does not deliberately corrupt `disp_xor`, `run_salt`, or opcode dispatch as a substitute for a policy decision. A latched rejection prevents later re-entry separately from detector state and does not corrupt VM resources.

**E. Build profile and backend semantics**

The implemented build-profile contract is:
- `off` remains the default and is valid for both `native` and `portable` profiles.
- `observe` may be used with a portable artifact only if its documentation and output state explicitly that observation occurs on the native tier only; forced WASM/JavaScript execution cannot be represented as observed.
- `enforce` is restricted to the `native` profile. A portable artifact contains selectable tiers without equivalent native OS probes, so accepting an artifact-wide enforcement request would overstate what it does. A portable build requesting `enforce` fails at build time with an actionable diagnostic.
- `--anti-debug` is retained as a compatibility alias for `--anti-debug-policy enforce` on native builds. Unsupported combinations (including portable profile) are rejected clearly rather than silently degrading to observation or a weaker tier.

This is the shipped Phase 8 contract. If a later phase adds equivalent detection semantics to WASM or the portable launcher, the profile restriction may be reconsidered only with separate parity tests.

### 12.3 Completed work items and evidence

| ID | Work item | Implemented change | Evidence |
|---|---|---|---|
| AD-01 | Detector result model | Added `JSCEnvObservation` with separate signal and unavailable bitmasks in `src/runtime/anti_debug.js`. Linux probe read/parse errors and macOS sysctl failures now remain unavailable rather than becoming clear. | Phase 8 source tests validate status/source flags; Linux native smoke and preload integration exercise signal and clear cases. |
| AD-02 | Pure policy evaluator | Added `normalizeAntiDebugPolicy`, `classifyAntiDebugObservation`, and `evaluateAntiDebugPolicy`. `off` never rejects; `observe` continues; `enforce` rejects signal or unavailable. | Table-driven policy matrix covers all three policies and clear, signal, unavailable, and partial observations. |
| AD-03 | KDF decoupling | Removed `jsc_env_probe()` from native master-key derivation. The final four bytes of the 72-byte input are fixed to zero, matching build-time derivation and the WASM contract. | Native observe-mode artifact executes with benign `LD_PRELOAD`; the detector signal no longer changes the VM key. Existing key/precheck regressions pass. |
| AD-04 | Bootstrap enforcement | Added a distinct bootstrap observation before key derivation and bytecode execution. The selected policy controls rejection; failures use generic `E0`. | Clean native observe/enforce runs succeed; enforce rejects a benign instrumentation signal; observe continues. |
| AD-05 | Periodic enforcement | Routed scheduled periodic checks through structured observations and the same policy evaluator. Removed strike-counter dispatcher poisoning and mutations of `disp_xor` / `run_salt`; rejection is latched separately. Periodic checks remain on their configured schedule even when earlier observations were positive. | Updated `[AUDIT-02]` injects a post-init signal and verifies rejection in enforce mode and continued execution in observe mode. The harness forces a deterministic checkpoint; worker tests remain passing. |
| AD-06 | CLI/profile contract | Added `--anti-debug-policy off|observe|enforce`; retained `--anti-debug` as a native-profile enforce alias. Portable enforce and portable observe without native compilation are rejected. Portable observe emits build-time and bypass-runtime notices. | CLI validation tests cover invalid values, alias conflicts, portable restrictions, help, forced WASM and fallback notices. |
| AD-07 | False-positive and unavailable cases | Classifies `LD_PRELOAD` and `DYLD_INSERT_LIBRARIES` as instrumentation hints, not malicious activity. Probe failures map to unavailable. No new probe sources were added. | Benign no-op `LD_PRELOAD` test passes in observe and rejects in enforce; injected unavailable cases are covered by the policy matrix. |
| AD-08 | Lifecycle and diagnostics | Preserved worker/re-entry behaviour, opaque default rejection, and opt-in diagnostics through `JSCLOAK_AD_DIAGNOSTICS=1`. Periodic checks remain on their configured schedule even when prior observations were positive. | Full existing worker/re-entry and lifecycle integration suites pass; observe diagnostic output is tested. |
| AD-09 | Documentation and evidence | Updated `SECURITY.md`, roadmap, coverage matrix, TODO registry, and added the Phase 8 report and full-suite log. | Evidence and limitations are recorded in `reports/PHASE8_ANTI_DEBUG_POLICY.md`; full regression is 65/65. |

### 12.4 Verification and test strategy

Added `tests/vm-conformance/phase8.test.cjs` and imported it from `tests/test_jscloak.mjs`. The focused suite uses deterministic policy-result inputs plus Linux integration fixtures for benign instrumentation signals. Prefer deterministic injected detector results for policy matrix coverage; do not make the core policy tests depend on an actual debugger being available.

Retain and adapt the existing regression evidence rather than duplicating it:
- `[AUDIT-02]` already tests clean native execution, worker execution, absence of literal probe strings after GCC/Clang optimization, and simulated post-init tracer attachment.
- `[PHASE-5][PROTECT-05]` already covers clean Linux execution, benign `LD_PRELOAD`, GDB/ptrace where available, and the fact that WASM/fallback do not run the native probe.
- Phase 6 tests already establish that a loaded native addon rejecting initialization does not silently downgrade to a weaker tier.

The added Phase 8 suite covers detector result classification, the policy matrix, KDF independence under a benign preload signal, portable/enforce build rejection, and native/portable backend notices. The updated `[AUDIT-02]` regression covers post-init periodic enforcement in both `enforce` (rejects) and `observe` (continues) modes with an injected signal. A real GDB test remains conditional and is not the only positive-signal test.

**Focused verification:** `node --test tests/vm-conformance/phase8.test.cjs` — 6 total, 6 passed, 0 failed, 0 skipped, 0 TODO. The existing `[AUDIT-02]` post-init tracer simulation also passes after conversion to the structured detector result.

**Integrated verification:** `npm test` — 65 total, 65 passed, 0 failed, 0 skipped, 0 TODO; 126.735 seconds. Full output: `reports/PHASE8_FULL_SUITE_2026-12-29.txt`.

### 12.5 Exit criteria — all satisfied

Phase 8 closes because:
1. Detector code reports observations and has no enforcement side effects.
2. Policy evaluation is independently testable and all mode/result combinations have explicit outcomes.
3. Environmental probe results no longer participate in master-key derivation.
4. Bootstrap and periodic enforcement use the same policy contract.
5. Enforcement never relies on deliberate dispatcher corruption.
6. Portable-profile limitations cannot be mistaken for whole-artifact enforcement.
7. Benign instrumentation and unavailable-probe conditions are separately represented and documented.
8. Existing AUDIT-02, Phase 5 anti-debug, Phase 6 profile/fallback, key/precheck, worker, and full regression tests pass.
9. `SECURITY.md` and the Phase 8 report make no claim of universal debugger detection or resistance to a device owner.

### 12.6 Scope guard

Do not add more anti-debug probes, hide additional probe strings, introduce platform-specific evasion logic, or claim that a detector is tamper-proof. Do not modify WASM or JavaScript fallback to simulate native OS detection. Do not broaden this phase into cross-platform runtime support; Phase 9 owns that matrix. The purpose is policy correctness and clear semantics, not an arms race with debugging tools.

### 12.7 Delivered source and evidence files

Production files: `jscloak.js`, `src/runtime/anti_debug.js` (new detector and policy module), `src/runtime/vm_hardening.js`, `src/runtime/vm_core_tpl.js`, `src/runtime/vm_wasm_tpl.js`, `src/native_compiler.js`, and `src/packager.js`. Test integration: `tests/vm-conformance/phase8.test.cjs`, `tests/vm-conformance/phase5.test.cjs`, and `tests/test_jscloak.mjs` (including the updated `[AUDIT-02]` injection). Documentation and evidence: `SECURITY.md`, `reports/COVERAGE_MATRIX.md`, `tests/vm-conformance/TODO.md`, `reports/PHASE8_ANTI_DEBUG_POLICY.md`, and `reports/PHASE8_FULL_SUITE_2026-12-29.txt`.

**Execution scope:** Linux x86_64 / Node.js v26.14.0. No new platform probes were added, and macOS/Windows runtime behaviour remains a Phase 9 CI task.

---

## 13. Current test-suite organisation

The existing integration/regression suite remains in `tests/test_jscloak.mjs`. The approved TODO registry has now been added without changing the production implementation:

~~~text
tests/
  test_jscloak.mjs                 # existing integration/regression tests + registry import
  vm-conformance/
    todo.test.cjs                  # retained registry import; 0 active TODO placeholders
    phase1-fixtures.cjs            # shared source corpus for seven semantic fixtures
    phase1.test.cjs                # seven native-only Node-vs-protected semantic fixtures
    phase2.test.cjs                # backend identity, three-backend parity, and exception checks
    phase3.test.cjs                # image round-trip, corruption, parser, decompression, and opacity checks
    phase4.test.cjs                # nested entry, recursion bound, exception unwind, and closure churn
    phase5.test.cjs                # historical artifact composition, disclosure, key handling, variation, and anti-debug assessment
    phase6.test.cjs                # native-first profiles, explicit portability, warnings, and fallback failure policy
    phase7.test.cjs                # emitted C SHA-256 reference-vector verification
    phase8.test.cjs                # detector/policy matrix, KDF independence, and profile semantics
    TODO.md                        # detailed descriptions, dispositions, evidence and walkthroughs
~~~

The main test file imports todo.test.cjs and phase1.test.cjs through phase8.test.cjs. The Phase 1 runner and Phase 2 matrix share source definitions from phase1-fixtures.cjs. The normal `npm test` command runs the Phase 1–8 focused suites and current integration tests. All Phase 0–8 TODO placeholders have been retired; the registry remains available for future approved work.

---

## 14. Registered TODO suite

**Status: UPDATED — Phases 0–8 closed; 0 active TODO placeholders remain.**

The detailed registry is `tests/vm-conformance/TODO.md`. It retains the completed Phase 5 dispositions, Phase 6 profile-policy record, and historical Phase 0–4 records. `tests/vm-conformance/todo.test.cjs` currently registers zero active placeholders and remains imported by `tests/test_jscloak.mjs` for future approved work.

Every registry item has a stable ID, rationale, current evidence/gap, fixture design, ordered implementation walkthrough, expected behaviour, source paths to inspect, dependencies, acceptance criteria, and an explicit scope guard. The suite and completed implementation work are tracked across Phases 0–8:

- Phase 0: BASE-01 and BASE-02 completed; BASE-03 resolved without a helper; BASE-04 completed in Phase 2.
- Phase 1: all 27 candidates are completed or credited to existing regression evidence; seven focused fixtures were added.
- Phase 2: BACK-01 through BACK-04 completed with exclusive-payload identity, 21 fixture/backend comparisons, and selected error-path checks.
- Phase 3: IMAGE-01 through IMAGE-06 completed with raw-format documentation, runtime validators, payload bounds, and diagnostic-opacity verification.
- Phase 4: LIFE-01 through LIFE-04 completed with cross-backend lifecycle tests and a native ASan/UBSan sample.
- Phase 5: PROTECT-01 through PROTECT-06 completed with static/runtime evidence and an updated security model.
- Phase 6: native-default and explicit portable profiles, build/runtime fallback notices, fail-closed initialization handling, and Stage 6 conformance tests.
- Phase 7: cryptographic inventory, key/PRNG/proof trace, integrity classification, and C SHA-256 reference-vector regression.
- Phase 8: structured anti-debug observations, independent policy evaluator, KDF decoupling, bootstrap/periodic enforcement, profile validation, diagnostics, and integration tests.

The six Phase 5 entries are completed historical dispositions, not active TODOs. Their tests establish only the synthetic Linux/Node behaviours stated in the report; they do not prove general resistance or cross-platform support. Phase 8 likewise establishes tested Linux/Node policy behaviour, not macOS/Windows runtime parity. Future entries must be registered only after their specific scope and evidence gap are defined.

**Approval boundary:** Phases 0–8 have been executed and closed for their documented scope. Cross-platform runtime coverage remains unverified until Windows and macOS runners execute the suite.

---

## 15. Execution order and decision gates

| Order | Workstream | Main question | Do not advance until |
|---:|---|---|---|
| 0 | Baseline and coverage inventory | Can every result be reproduced and classified? | Existing tests pass; coverage gaps are mapped. |
| 1 | Semantic conformance | Does the VM preserve the supported JavaScript behaviour? | Core semantic corpus passes or unsupported cases fail explicitly. |
| 2 | Backend parity | Do native, WASM, and fallback agree? | Backend identity is proven and parity is measured. |
| 3 | Image and integrity | Are VM images safely parsed and validated? | Valid images round-trip; malformed images fail safely. |
| 4 | Runtime resilience | Are state and resources handled safely? | Lifecycle and error-path tests pass. |
| 5 | Protection assessment | Do measured results support security claims? | Claims are individually evidenced and scoped. |
| 6 | Build profiles and fallback policy | Does the artifact default to the narrower execution surface, and do failures fail closed? | Profile composition, warning behaviour, and fallback boundaries are tested. |
| 7 | Cryptographic audit | What properties do the current transforms and proof paths actually provide? | COMPLETE — key origin, exposure, primitives, and intended guarantees are documented before changes. |
| 8 | Anti-debug policy separation | Are detection signals separate from enforcement decisions? | COMPLETE — AD-01–AD-09 implemented; focused and integrated tests pass; platform limitations documented. |
| 9 | Cross-platform CI | Do supported builds work on Linux, Windows, and macOS? | Hosted runner matrix executes build and runtime tests with reported gaps. |
| 10 | VM-image fuzzing | Can malformed images expose parser/runtime faults? | Seeded native/JS differential fuzzing and sanitizer runs produce no unresolved defects. |

A defect discovered in a later phase may require returning to an earlier phase. The sequence is a priority order, not a ban on revisiting earlier work.

## 16. What is intentionally out of scope for the first implementation pass

- Rewriting the VM or replacing its bytecode format before tests show a concrete need.
- Adding more anti-debugging checks before correctness and false-positive behaviour are measured.
- Claiming full ECMAScript compliance. The target is the explicitly supported and compiler-emitted subset.
- Treating successful obfuscation or lack of visible plaintext as proof of strong cryptographic protection.
- Installing specialised reverse-engineering tools before the initial static-analysis inventory establishes a need.
- Modifying the original source directory.
- Implementing any of the planned TODOs before their tests have been specified and approved.

---

## 17. Immediate next action

Phases 0–8 are complete. Phase 9's workflow and cross-platform build/test adaptations are authored in `.github/workflows/ci.yml`; local Linux verification is 65/65. Next, place this workcopy in its GitHub repository and run the workflow. Review all six matrix jobs, especially Windows addon linking/loading and macOS detector/runtime compilation. Fix or document each failure, then update `reports/PHASE9_CROSS_PLATFORM_CI.md` with actual hosted-run URLs/results before marking Phase 9 complete. Until then, macOS and Windows remain unverified. Do not add further anti-debug probes before platform evidence is available. Any cryptographic redesign remains a separate, explicitly reviewed change.

**Phase 5 completion (2026-12-29):** Six protection evidence groups pass; SECURITY.md and the live TODO registry now reflect measured behaviour. The integrated suite reports 52 passed, 0 failed, 0 skipped, 0 TODO. Evidence: reports/PHASE5_PROTECTION_ASSESSMENT.md and reports/PHASE5_FULL_SUITE_2026-12-29.txt.
