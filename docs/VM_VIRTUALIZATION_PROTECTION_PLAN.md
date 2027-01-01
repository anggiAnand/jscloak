# JSCloak: Full-Program Virtualization and Interpreter Protection

**Document type:** Accepted architecture and implementation roadmap

**Status:** Stages 0–5 are implemented; Stage 6 local qualification is complete on `testing` (Node 26.14.0 full suite: 161/161). Hosted Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22.x / 24.x qualification remains pending; `experiments/vm-architecture` remains checkpointed at Phase 4.

**Plan date:** 2026-12-31

**Repository:** anggiAnand/jscloak

**Implementation branch:** `testing` (initially synchronized with `main` at `9edf9d03d9eb9ff9c9dcb4b484c928864a5fe10e074c7e57f2d0b17430870f2d`)

**Scope:** Full-program VM enforcement, generated JavaScript output obfuscation, portable interpreter hardening, VM diversification, and Standard/Maximum presets

> This plan describes a practical obfuscation and virtualization programme. It does not claim that a local program can be made impossible to reverse engineer. The objective is to make the generated artifact less immediately readable and to increase the work required to understand its application semantics and runtime implementation, while preserving program behavior and reasonable performance.

---

## 1. Executive summary

JSCloak already compiles supported JavaScript/TypeScript modules into a custom bytecode image and executes that image through one of three backends:

1. Native Node-API addon (.node).
2. WebAssembly VM.
3. JavaScript bytecode interpreter.

The native and WASM backends already have substantial generated-dispatch hardening, including per-build opcode assignment, dispatch-table diversification, trap entries, selected handler variants in intense mode, randomized state identifiers, MBA expressions, and opaque predicates. The JavaScript interpreter does not receive equivalent source-level treatment. Its generated implementation remains recognizable, and the production parser currently receives a readable opcode-name mapping.

There is also a policy inconsistency: locked builds request strict whole-module compilation, but ordinary portable VM builds can still take a partial-compilation path and package residual application JavaScript in an astSources object for execution through new Function().

This roadmap addresses those two gaps and makes output readability a first-class build concern.

### Accepted direction

- Every VM-enabled build must virtualize every bundled application module. No VM-enabled build may silently fall back to executing residual application AST/source.
- The existing AST-only mode remains a separate, explicit build mode; it is not a fallback tier of a VM build.
- Native, WASM, and JavaScript tiers continue to consume the same compiled VM image.
- The generated JavaScript artifact is finalized through a shared, syntax-aware output pipeline. Compact/minified output and safe runtime identifier mangling become normal behavior rather than opt-in features.
- The portable JavaScript interpreter receives dedicated attention because it is the most source-visible VM backend.
- Existing native/WASM VM hardening is retained and improved only where measurement and review justify additional complexity.
- Two user-facing presets are established: Standard (default) and Maximum (native-only). Runtime profile and obfuscation preset remain distinct concepts.
- The initial implementation preserves the existing VM image format. Instruction fusion or incompatible bytecode changes are deferred until there is a demonstrated need.

### Workstream sequencing

The encrypted-payload workstream is now closed: its completed changes were merged to `main`, and `testing` was fast-forwarded to the same reviewed baseline before this roadmap began. The canonical experimental/crypto-loader branch was closed. The Phase 4 implementation is checkpointed on `testing`; `experiments/vm-architecture` is created from that exact checkpoint and intentionally remains a Phase 4 research branch. `testing` is the integration line for Stages 5–6. `main` remains untouched. The experimental branch is local and is not pushed; future experimental work is integrated selectively only after evaluation and explicit authorization.

The roadmap's stage numbers are independent of:
- DEVELOPMENT_ROADMAP.md, whose Phase 10 is VM-image fuzzing.
- CRYPTOGRAPHIC_LOADER_PLAN.md, whose Phase 10 is documentation and experimental closure.

---

## 2. Product objective and threat boundary

### 2.1 Product objective

A casual user should not need to select a catalogue of obfuscation switches to obtain difficult-to-read output. A normal JSCloak VM build should automatically:

- Compile all supported application modules to the custom VM image.
- Avoid embedding residual application source as an execution fallback.
- Generate a compact/minified JavaScript artifact.
- Apply appropriate source-level transformations to the generated loader, interpreter, and runtime helpers.
- Use the existing per-build VM diversification and backend hardening.
- Preserve the selected runtime profile without changing the application's virtualized representation.

Advanced users may opt out of selected output transformations for compatibility or diagnostics. Such overrides should be few and meaningful; internal pass controls should not become dozens of public CLI flags.

### 2.2 What virtualization contributes

Virtualization replaces the application's ordinary JavaScript control and data representation with JSCloak's bytecode and VM execution model. A reviewer no longer sees the original function bodies as normal JavaScript statements in a VM-enabled artifact.

This is a substantial readability barrier, but it is not a confidentiality boundary after execution begins. The interpreter, native/WASM handlers, bytecode, constants, and runtime behavior are all available to the local process. A sufficiently capable analyst can instrument or study them and reconstruct program semantics.

The intended benefit is increased analysis cost, not impossibility of devirtualization.

### 2.3 Explicit limits

This work must not claim that:

- Local bytecode or interpreter behavior cannot be recovered.
- Runtime strings remain secret after they are materialized.
- Renaming, minification, dispatch randomization, or MBA expressions provide cryptographic security.
- A JavaScript interpreter can hide its own execution logic from a user controlling the Node.js process.
- Native-only builds are immune to debugging, binary analysis, memory inspection, or patching.
- Full ECMAScript compatibility exists beyond the compiler's explicitly supported subset.

Cryptographic payload encryption remains a separate protection mechanism. It protects the packaged VM payload at rest and authenticates it before execution; it does not replace VM hardening.

---

## 3. Existing implementation inventory

The implementation should build on the existing project rather than recreate working passes.

| Area | Existing location / implementation | Disposition |
|---|---|---|
| Opcode assignment | src/vm_compiler.js: createOpcodeTable() | Retain per-build randomization |
| Constant pool | src/vm_compiler.js: createConstPool() | Preserve deduplication and validation |
| VM image serialization | src/vm_compiler.js and src/vm_image.js | Preserve format initially |
| AST identifier renaming | src/ast_obf.js: renameModuleAST(), NameFactory | Reuse and improve where semantically applicable |
| AST constant concealment | src/ast_obf.js: encryptModuleConstants() | Retain for AST-only code and eligible generated snippets; do not mistake it for VM constant-pool protection |
| AST control-flow flattening | src/ast_obf.js: flattenModuleControlFlow() | Retain; do not create a duplicate general flattener |
| Native VM dispatch | src/runtime/vm_core_tpl.js | Retain existing generated dispatch and hardening |
| WASM VM dispatch | src/runtime/vm_wasm_tpl.js | Retain existing generated dispatch and hardening |
| Shared hardening generator | src/runtime/vm_hardening.js: buildDispatchPlan(), MBA helpers, predicate emitters | Extend only with backend-aware designs |
| JavaScript VM interpreter | src/runtime/vm_fallback.js: buildJsVmSource() | Major hardening target |
| VM-image runtime parser | src/vm_image.js: parseVmImageRuntime() | Preserve all validation; change production metadata representation carefully |
| Standard packager | src/packager.js | Remove residual AST execution from VM-enabled builds |
| Native locked loader | src/runtime/minimal_crypto_loader.js | Include in generated-artifact finalization |
| Portable locked loader | src/runtime/minimal_crypto_loader_portable.js | Include in generated-artifact finalization |
| CLI/build orchestration | jscloak.js | Add preset resolution and universal strict VM policy |

### 3.1 Current VM compiler policy gap

The normal build currently calls compileBundleToVM() with strictWholeModule enabled only for lockedBuild. Ordinary portable VM builds can therefore enter the partial/selective compilation path.

The compiler's partial path can return a module with vmEntryFnId set to null and patchedSource containing remaining JavaScript. The portable standard packager collects such code into astSources. The generated loader later looks up that source and evaluates it with new Function().

By contrast:
- Locked builds already enforce strict whole-module eligibility.
- Native profile builds already reject modules without VM entries.
- Ordinary portable VM builds are the inconsistent path that this roadmap closes.

### 3.2 Current JavaScript interpreter gap

buildJsVmSource() in src/runtime/vm_fallback.js generates the JavaScript backend as readable source. It contains a large _execImpl() function with a recognizable sequential opcode dispatcher.

It embeds a byteNames array derived from the per-build opcode table. parseVmImageRuntime() uses this mapping to identify instruction encoding categories, validate operand widths, and verify branch boundaries. The validation is valuable and must remain. The production interface should be changed from readable mnemonic names to generated numeric validation metadata.

The JavaScript VM source is inserted into standard and portable locked runtime templates. It does not currently receive a complete, shared final-artifact transformation after the assembled loader is formed.

### 3.3 Important distinction: application transformations versus interpreter transformations

When application modules are completely compiled into VM bytecode, ordinary local JavaScript variable names are generally represented as VM slots rather than emitted as local JavaScript identifiers. Renaming source locals before compilation therefore does not automatically provide the same benefit as renaming identifiers in a generated JavaScript loader.

Similarly, encryptModuleConstants() is an AST-source transformation. It is not the same as transforming the serialized VM constant pool. Once AST fallback is removed, that pass must not be described as the mechanism that protects all VM constants.

The work must distinguish:
- AST-only application obfuscation.
- Application-to-bytecode compilation and VM-image representation.
- Generated JavaScript runtime obfuscation.
- Cryptographic encryption of locked payloads.

These are related but separate layers.

---

## 4. Architectural decisions

The following decisions are accepted for this roadmap.

### 4.1 Full-program virtualization

Every build using the VM must compile every bundled executable application module into the VM image.

- No partially compiled module is accepted.
- No executable AST/source is packaged as a secondary VM execution path.
- Compiler ineligibility is reported before output artifact emission.
- The compiler's structured result is authoritative; CLI checks alone are insufficient.
- All runtime tiers execute the same VM image and module-entry manifest.

### 4.2 Explicit AST-only mode

The existing --no-vm mode may remain as a separate AST-obfuscation product mode for compatibility.

It is not:
- An implicit fallback.
- A VM tier.
- A way for a Standard or Maximum VM build to bypass whole-program compilation.

CLI validation must reject contradictory combinations rather than silently changing modes.

### 4.3 Portable means multiple VM backends, not mixed application representations

Portable artifacts may contain:
- Native VM when included and compatible.
- WASM VM when included and compatible.
- JavaScript bytecode interpreter.

They must not contain residual application AST source as an execution fallback.

A backend failure may move execution to another packaged VM backend under the existing portable tier-selection policy. It must not move execution outside the VM.

### 4.4 Generated JavaScript is a first-class transformation target

After a complete JavaScript artifact is assembled, it should pass through a shared finalization pipeline. This includes applicable ordinary launchers and both locked loader templates.

The finalizer must preserve:
- The executable hashbang.
- The required strict-mode directive and directive-prologue semantics.
- The exact Protected by JSCloak marker comment used by bundler re-entry detection.
- Node.js built-in module specifiers and externally observable runtime interfaces.
- Any required exported property names, dynamically accessed keys, or protocol fields.
- Error and exit behavior.
- Async/promise semantics and try/finally cleanup behavior.

### 4.5 Standard and Maximum

Standard is the default obfuscation preset. Maximum is a stricter native-only preset.

The runtime profile remains a separate concern for Standard:
- Native remains the default runtime profile.
- Portable is explicitly selected when WASM and JavaScript VM tiers are needed.

Maximum imposes native-only execution and must reject conflicting portable or no-compile options rather than downgrade.

### 4.6 Preserve the current bytecode format initially

The current VM image format and the existing native/WASM/JavaScript implementations should remain the baseline during the first three stages.

Any future incompatible instruction representation requires:
- A format/version decision.
- Parser and serializer changes.
- Native/WASM/JavaScript backend parity.
- Malformed-image and mutation testing.
- A clear compatibility policy.

---

## 5. Target architecture

### 5.1 Build pipeline

~~~text
JavaScript / TypeScript project
          |
          v
Bundling and syntax lowering
          |
          v
Full-program VM eligibility and compilation
          |
          +---- unsupported module/construct ---> clear build error
          |
          v
Serialized VM image + module manifest
          |
          v
Selected backend compilation
  +-------+------------------+
  |       |                  |
  v       v                  v
Native   WASM             JS VM source
  |       |                  |
  +-------+------------------+
          |
          v
Assemble selected loader and runtime
          |
          v
Final generated-JavaScript AST pipeline
          |
          v
Compact/minified protected artifact
~~~

The AST-only mode remains a separate path and does not enter the VM packaging contract.

### 5.2 Runtime architecture

~~~text
Protected artifact
       |
       v
Select a packaged VM backend under profile policy
       |
       +---- Native .node
       |
       +---- WASM VM
       |
       +---- JavaScript bytecode interpreter
       |
       v
Execute the same compiled VM image
       |
       v
Application behavior
~~~

Locked builds add their existing credential recovery, authenticated decryption, payload validation, and secret-cleanup sequence before VM backend initialization. This cryptographic lifecycle is not to be redesigned as part of the interpreter roadmap.

### 5.3 Shared model, backend-specific generated code

The compiler and hardening layer may share:
- Per-build opcode assignment data.
- A validated instruction schema.
- Function/image metadata.
- A seeded random source.
- Handler-variant selection metadata where meaningful.

They must not assume that a native or WASM dispatch structure can be copied mechanically into JavaScript. Backend implementations have different optimization behavior, calling costs, memory models, and constraints.

---

## 6. Preset specification

### 6.1 Standard — default

Purpose: fully virtualized, strongly obfuscated application output with practical runtime choice.

Required behavior:
- Complete VM compilation for all application modules.
- No AST application-source fallback.
- Existing per-build opcode assignment.
- Existing standard native VM hardening.
- Existing standard WASM hardening when that tier is included.
- Obfuscated JavaScript interpreter whenever that tier is included.
- Shared final-artifact identifier transformation and compact/minified output.
- Existing constant-pool, image, and runtime validation retained.
- Existing locked cryptographic payload behavior retained when a locked mode is selected.

Runtime selection:
- Default runtime profile remains native.
- Explicit portable profile includes eligible native, WASM, and JavaScript VM tiers according to existing build options and toolchain availability.
- Tier fallback remains within VM execution only.

### 6.2 Maximum — native-only

Purpose: prioritize a more aggressively hardened native VM and remove source-visible portable execution tiers.

Required behavior:
- Complete VM compilation.
- No AST application-source fallback.
- Native Node-API VM required.
- Intense native VM hardening by default.
- Standard generated-loader finalization and minification.
- Additional native handler/dispatch diversification only where it is implemented, measured, and qualified.
- No WASM application VM tier.
- No JavaScript bytecode interpreter tier.
- Build failure if the requested native toolchain or target is unavailable.
- No silent downgrade to Standard or portable execution.

Maximum is not a claim of immunity to native debugging, binary analysis, process instrumentation, memory inspection, or patching.

### 6.3 Advanced overrides

The normal user should not need individual flags for every transform. Internal pass configuration remains modular, but the public CLI should expose only a small number of useful overrides.

Candidate overrides:
- Disable final minification for diagnostics or compatibility.
- Disable selected runtime renaming if a demonstrated reflective-compatibility issue requires it.
- Explicitly select Standard or Maximum.
- Retain existing lower-level VM hardening controls only as advanced controls, with clear precedence against preset defaults.

The final flag names and conflict policy are decided during Stage 5. Do not proliferate one flag per opcode transform or handler variant.

### 6.4 AST-only mode

AST-only mode is explicitly outside the Standard/Maximum VM guarantee. It may retain and use the AST transformations already supported by JSCloak, together with final output formatting where compatible.

---

## 7. Stage 0 — Baseline and architecture contract

**Goal:** Record the current behavior, performance, source composition, and toolchain assumptions before making implementation changes.

### Work

1. Confirm the current compiler and packager paths for native, portable, locked, and AST-only builds.
2. Record which modules compile to VM entries and which currently reach astSources in a portable VM build.
3. Inspect generated artifacts for the JavaScript interpreter, embedded opcode names, source markers, and residual application source.
4. Record artifact sizes and build duration for representative small, medium, and larger projects.
5. Record startup and execution time for native, WASM, and JavaScript VM backends where available.
6. Preserve existing native/WASM/JavaScript semantic and security regression baselines.
7. Define the supported source subset and make unsupported cases fail explicitly under VM mode.

### Baseline workload classes

- Small: basic expressions, functions, imports, exports, and ordinary module initialization.
- Medium: closures, nested functions, exceptions, arrays/objects, JSON imports, and property operations.
- Larger: greater instruction count, multiple modules, repeated calls, and interpreter-heavy workloads.

Measure:
- Build time.
- Generated artifact bytes.
- Startup time.
- Steady-state runtime.
- Approximate memory behavior where practical.
- Actual selected backend, not merely process success.

### Exit criteria

- Baseline data is reproducible.
- Every current residual-source path is identified.
- Standard and Maximum composition is unambiguous.
- No source behavior is changed during baseline capture.

### Execution record — 2026-12-31

**Baseline revision:** `9edf9d03d9eb9ff9c9dcb4b484c928864a5fe10e074c7e57f2d0b17430870f2d`
**Environment:** Arch Linux, x86_64, Node.js v26.14.0, Clang/LLD 23.1.5. This is a local development measurement environment, not a supported-release matrix.

**Code-path inventory:**

- CLI/build path: `jscloak.js` collects and lowers the bundle, applies AST-source transformations where relevant, then calls `compileBundleToVM()`.
- VM serialization and opcode assignment: `src/vm_compiler.js` builds the VM image and creates a per-build shuffled opcode table.
- Runtime choices: native Node-API addon via `compileNativeNodeAddon()`; application WASM via `compileWasmModule()`; generated JavaScript interpreter via `buildJsVmSource()`.
- Locked artifacts use their separate native or portable minimal crypto-loader templates and authenticated payload flow.
- The prior ordinary portable packager collected modules lacking VM entries into encrypted `astSources`; the portable launcher could evaluate that residual source using `new Function()`. Native-profile builds already rejected non-VM modules, and locked builds already enforced strict whole-module compilation.
- The JavaScript interpreter uses a stack-oriented execution loop and a recognizable sequential opcode conditional chain. Its embedded parser receives a readable opcode-name table from `vm_image.js`. Native/WASM already use the project's generated dispatch hardening machinery; the JavaScript interpreter does not yet receive an equivalent generated dispatch treatment.
- Existing regression coverage includes VM semantic fixtures, backend-identity checks, parser/image mutation tests, stack-underflow tests, closures/lexical-environment tests, locked-loader qualification, and crypto-provider tests.

**Pre-change regression baseline:** `npm test` passed 146/146 tests with zero failures, skips, or TODOs (145.82 seconds).

**Synthetic workload benchmark:** baseline and current worktree were built and measured on the same machine, Node version, and seed. Small is one module with a 12,000-iteration arithmetic kernel; medium is three modules with two 10,000-iteration helper kernels; large is nine modules with eight 4,000-iteration helper kernels. Each runtime measurement used one warm-up followed by five process runs; in-program timing uses `Date.now()`, so millisecond granularity and short-kernel noise are material.

| Workload / backend | Baseline build ms | Current build ms | Baseline artifact bytes | Current artifact bytes | Baseline process median ms | Current process median ms | Baseline in-program median ms | Current in-program median ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Small / JS | 181.32 | 189.32 | 30,886 | 30,568 | 55.08 | 54.19 | 15 | 13 |
| Medium / JS | 29.69 | 31.29 | 31,030 | 30,708 | 64.01 | 69.46 | 23 | 26 |
| Large / JS | 50.43 | 62.74 | 31,288 | 30,966 | 68.20 | 73.74 | 31 | 29 |
| Medium / native | 842.25 | 825.03 | 46,503 | 46,503 | 68.82 | 68.45 | 19 | 20 |
| Medium / WASM | 267.17 | 257.36 | 65,492 | 65,170 | 95.69 | 92.56 | 46 | 45 |

The portable VM artifacts are 318–322 bytes smaller in these fixtures because the portable encrypted fallback object no longer serializes the empty `astSources` field/map. Native output size is unchanged; WASM output changed slightly because the generated artifact includes the updated portable VM packaging. These small kernels do not establish a general performance trend: differences of a few milliseconds are within the limitations of this simple benchmark, and build times are sensitive to toolchain/cache state. Use the numbers as a repeatable local reference, not a performance guarantee. Larger, representative application profiles and the supported CI Node versions remain necessary before setting performance budgets.

---

## 8. Stage 1 — Enforce complete VM compilation

**Goal:** Make full-program virtualization an invariant for every VM-enabled build.

### Primary files

- jscloak.js
- src/vm_compiler.js
- src/packager.js
- Relevant existing integration and VM conformance tests.

### Work

1. Set strict whole-module compilation for all VM-enabled builds, not only locked builds.
2. Preserve clear eligibility diagnostics from the compiler.
3. Validate every module's vmEntryFnId and confirm that each entry exists in the serialized VM image.
4. Reject residual patchedSource or other executable source fields in VM-enabled package inputs.
5. Remove astSources collection from VM-enabled portable packaging.
6. Remove the runtime path that evaluates residual application source with new Function().
7. Make module loading use validated VM entries only.
8. Make a portable build fail if no packaged VM backend can execute the image.
9. Keep AST-only mode separate and explicit.
10. Reject partial-selection options that contradict full VM execution; diagnostics should explain the conflict.

### Compiler-result invariant

For every VM-enabled build:

~~~text
For each bundled executable module:
    vmEntryFnId must be a valid VM function entry.

For the final VM package:
    No residual application source is executable or packaged as a fallback.
~~~

The packager must independently validate the compiler result. It must not rely exclusively on a prior CLI validation branch.

### JSON modules

JSON modules must continue through the existing deliberate compiler wrapper path. Do not accidentally classify them as permissible plaintext AST modules. Their data must be represented in the VM image or in another explicitly validated representation within the same protected artifact contract.

### Compatibility policy

Unsupported constructs become build errors in VM mode. Diagnostics should identify the source file and, when possible, the function or construct.

Do not silently restore AST fallback because an application uses an unsupported feature. The user may choose the separate AST-only mode, or the compiler can gain explicit support in a future change.

### Acceptance criteria

- Native VM build: every application module has a valid VM entry.
- Portable VM build: every application module has a valid VM entry.
- Native locked build: existing strict behavior remains intact.
- Portable locked build: existing strict behavior remains intact.
- No astSources field is emitted for VM-enabled artifacts.
- No new Function() application-source execution branch remains in VM-enabled launchers.
- Unsupported constructs fail before native/WASM compilation or artifact emission.
- Explicit AST-only build behavior remains distinct and functional.
- Native, WASM, and JavaScript backends still execute the same VM image.

### Execution record — 2026-12-31

**Status:** Implemented locally on `testing`; no commit or push has been made.

**Implementation:**

- `protectProject()` now invokes `compileBundleToVM()` with `strictWholeModule: true` for every VM-enabled build, not only locked builds.
- Compiler eligibility diagnostics now run for every VM-enabled build before native or WASM compilation and before artifact emission. Missing entries, unsupported constructs, async generators, and `@cloak-ast` exclusions fail with source/module diagnostics. The explicit AST-only path bypasses VM eligibility by design.
- The public CLI rejects `--selective`, `--vm-only`, and `--skip-vm` for VM builds. The former partial `--target-context` option is rejected as well. Help and README describe the removed options and distinguish AST-only mode.
- The standard portable VM payload now contains the serialized VM image only; it no longer creates an `astSources` map for residual application modules.
- The portable VM launcher always invokes a validated VM entry. It no longer branches to `new Function()` when a module lacks a VM entry. Failure to initialize an executable JavaScript VM tier now fails closed with the existing opaque runtime error.
- The explicit AST-only launcher remains separate and retains its own AST source representation. Its use of `new Function()` is intentional and does not form part of any VM-enabled artifact.
- The packager independently checks the compiler result: all module IDs and entry indices, complete module coverage, entry-module presence, absence of residual source fields, reported function count versus the parsed image, and the actual serialized bytecode image's structural/instruction validation. The standard packager runs this at its artifact boundary; locked builds call the same validation before native/WASM compilation because their payload uses separate minimal-loader packagers. It does not rely solely on the earlier CLI eligibility check.
- Existing VM bytecode format, native/WASM dispatch hardening, portable tier ordering, and locked-payload cryptographic lifecycle were not redesigned in this stage.

**Regression qualification:**

- `npm test`: final run passed 149/149, 0 failed, 0 skipped, 0 TODO; 135.30 seconds on the local Arch/Node 26.14 environment.
- Combined eligibility and VM-protection qualification: 20/20 passed across `tests/crypto/phase6-eligibility.test.cjs`, `tests/vm-conformance/phase5.test.cjs`, and `tests/vm-conformance/phase6.test.cjs`; after adding the locked-path validation call, the eligibility plus locked-loader subset passed 10/10.
- Focused native-profile and async-generator regression: passed. Native and portable VM builds now both reject unsupported async-generator modules before artifact emission; explicit AST-only output still executes the fixture.
- Portable VM artifact inspection confirms no `astSources`, no `new Function()`, and no synthetic application marker text in the generated launcher.
- `node --check` passed for modified JavaScript files; `git diff --check` passed.
- No hosted six-job cross-platform CI run has been triggered for this local diff. Stage 6 still requires that qualification before a release claim.

**Known compatibility impact:** Applications relying on the former portable residual-source route will now fail at build time if any bundled module is outside the VM-supported subset. This is intentional; users must use the separate `--no-vm` AST-only mode or wait for the missing syntax to be implemented in the VM compiler. The low-level partial-compilation implementation remains in the compiler for internal analysis/tests, but the public VM build path no longer uses it.

---

## 9. Stage 2 — Final generated-artifact pipeline

**Goal:** Make generated JavaScript compact and consistently obfuscated, including the loader and embedded runtime.

### Primary files

- src/packager.js
- src/runtime/minimal_crypto_loader.js
- src/runtime/minimal_crypto_loader_portable.js
- src/runtime/vm_fallback.js
- src/runtime/vm_wasm_tpl.js
- src/ast_obf.js
- jscloak.js
- A narrowly scoped new finalization module if needed.

### 9.1 One finalization boundary

Assemble the complete JavaScript artifact first, then pass it through a common finalizer.

The finalizer should:
1. Parse the complete generated artifact.
2. Apply scope-aware identifier mangling to eligible internal bindings.
3. Apply selected, semantics-preserving constant/string transformations only where appropriate.
4. Produce compact/minified output.
5. Reparse the result and reject syntax-invalid output.
6. Preserve all required runtime interfaces and source markers.
7. Return the finalized source for artifact emission.

Avoid independently minifying partial template fragments when a shared final-artifact pass can provide consistent results.

### 9.2 Minifier/printer selection

Evaluate a syntax-aware solution rather than regular-expression whitespace removal.

Candidate evaluation should consider:
- Supported Node.js baseline (currently >=18).
- Dependency and package-size impact.
- Reproducibility and maintenance status.
- Hashbang and directive-prologue support.
- Safe handling of strings, template literals, regular expressions, and comments.
- Control over property mangling (default: do not mangle externally observable properties).
- Preservation of function-name/arity behavior when required.
- Correct output for current CJS runtime artifacts.

The repository currently has no declared runtime dependencies and TypeScript is an optional peer dependency. Do not add a heavy mandatory dependency without evaluating its cost and compatibility. A separate minifier dependency is acceptable only if its benefit and supported runtime contract justify it.

### 9.3 Compact versus minify

These terms should not be conflated.

- Compact output removes comments/formatting and emits minimal syntax layout.
- Minification may also simplify syntax and mangle eligible local identifiers.

The initial implementation should prioritize stable compact output and identifier mangling. More aggressive compression is secondary and must be semantics-preserving.

### 9.4 Marker, hashbang, and directives

The finalizer must preserve:
- The first-line executable hashbang.
- The exact Protected by JSCloak marker comment used by src/bundler.js to reject accidental re-obfuscation.
- The strict-mode directive in the directive prologue.
- Any other required directive prologue semantics.

The marker must not be discarded by comment removal. It is a required build-system signal, not decorative output.

### 9.5 Identifier transformation boundaries

Mangle internal local bindings, function-local variables, and eligible internal function names where safe.

Do not blindly rename:
- Node.js built-in module specifiers (for example node:crypto).
- Externally visible object keys or exports.
- Dynamically accessed property names.
- Runtime manifest fields and protocol names.
- Required globals such as process, Buffer, require, module, exports, __filename, and __dirname.
- Strings whose exact contents are used by module resolution or external APIs.

Use AST/scope analysis, not text substitution.

### 9.6 String/constant scope

The existing encryptModuleConstants() pass is primarily an AST-source transform and is not a substitute for VM-image constant-pool protection.

For generated runtime JavaScript, conceal selected internal literals where the decoder remains correct and the additional runtime cost is justified. Preserve public error contracts, built-in module specifiers, dynamic keys, and format identifiers.

Do not add a decoder merely to conceal every string. Selective use is the default.

### 9.7 Artifact coverage

Apply finalization to:
- Standard native launcher.
- Standard portable launcher.
- Native minimal locked loader.
- Portable minimal locked loader.
- Generated JavaScript VM interpreter and any generated JavaScript bridge.
- Other generated JavaScript helpers included in the final artifact.

Native binaries and WASM binaries are not passed through the JavaScript minifier.

### Acceptance criteria

- [x] Generated JavaScript is compact/minified by default (syntax compaction and local/parameter mangling; semantic compression is disabled).
- [x] Internal runtime identifiers are consistently mangled where safe; package-level and public runtime inspection names remain stable.
- [x] The hashbang and Protected by JSCloak marker remain intact.
- [x] Node.js module and runtime interfaces remain valid.
- [x] All loader modes execute successfully from the finalized artifact.
- [x] Locked authentication, credential handling, error normalization, and cleanup semantics are unchanged.
- [x] No source-level transformation is treated as cryptographic protection.

### 9.8 Execution record (2026-12-31)

**Status:** The shared JavaScript finalizer is implemented locally on `testing` and is applied once to the complete generated launcher after standard or locked packaging has selected and assembled its payloads. The finalizer is not a security boundary; it is a syntax-aware output compaction and local-identifier transformation pass.

**Implementation.** `src/runtime/finalizer.js` uses the exact-pinned Terser 5.51.4 dependency and its synchronous `minify_sync()` API. `protectProject()` remains synchronous, so the synchronous API preserves the public build contract. `parse.shebang` is enabled; a controlled comment callback retains the exact `Protected by JSCloak` marker; output is checked for the original hashbang, marker placement, and strict-mode directive, then reparsed with `node:vm` `Script` without executing it. The finalizer runs after either standard or locked artifact construction and before the output file is written. Native `.node` and WASM payload bytes are not passed through Terser.

**Conservative transformation policy.** The finalizer emits compact JavaScript and mangles eligible function-local bindings and parameters. `compress` is deliberately disabled: the current stage does not perform semantic expression/control-flow compression, because initial full-suite results showed that top-level compression/mangling could invalidate the launcher's stable payload-inspection and tamper-test interfaces. `mangle.toplevel` and property mangling remain disabled. Top-level launcher bindings remain stable; selected inspection interfaces such as `_sealed` and `_opcodeSchema` are reserved. Function/class names are retained to avoid changing reflective `name` behavior. Node globals and module/runtime names are reserved. This is intentionally narrower than aggressive minification.

**Coverage and compatibility.** Finalization occurs after assembly for native, portable, native-locked, portable-locked, and AST-only outputs. Full integration tests cover launcher execution, payload extraction, proof/tamper rejection, credential errors, module loading, and the native/WASM/JS tiers. The test fixtures that inspect generated source were updated to parse compact declarations rather than depending on formatting whitespace; their underlying extraction, authentication, and mutation assertions remain in place.

**Artifact-size and build-time measurement.** A representative portable VM launcher was built four times without the finalizer and four times with it on each Node version; one warm-up build per mode was excluded. The fixture was the same 30,829-byte pre-finalization launcher, with application native/WASM tiers disabled to isolate generated JavaScript assembly. Finalized output was 17,051 bytes on every tested runtime: a reduction of 13,778 bytes (44.69%). After adding the explicit `vm.Script` syntax gate, the warmed median incremental finalizer build cost was 45.25 ms on Node 18.20.8, 30.54 ms on Node 22.24.0, 29.16 ms on Node 24.24.0, and 28.43 ms on Node 26.14.0. These are Linux/Arch measurements on one modest fixture, not a universal scaling guarantee.

**Local Standard budget.** For the measured ~30.8 KB launcher workload, set a working budget of no more than 50 ms additional median build time for finalization and no artifact-size growth. All four local Node versions met that budget; after the explicit syntax-reparse gate, the observed maximum incremental median was 45.25 ms. This is a bounded engineering acceptance target for this representative launcher class, not a claim that every arbitrarily large bundle has constant finalizer cost.

**Documentation research and rationale.** Terser's official API documents both asynchronous `minify()` and synchronous `minify_sync()`, the `parse.shebang` option, and explicit control over compression, mangling, and output comments. Its official options documentation also makes clear that top-level mangling is a separate opt-in surface; it remains off because launcher-level names participate in package inspection and tamper tests. Terser's current package metadata declares a Node engine lower than JSCloak's own minimum, so the dependency is compatible with the declared Node range. Node's official release table lists Node 22, 24, and 26 as LTS on 2026-12-31; all three passed the full suite. The official Node release table also records Node 18 as EOL.

**Full-suite qualification.** `npm test` passed 151/151 with no failures, skips, or TODOs on Node 22.24.0 (140.83 s), Node 24.24.0 (151.68 s), and Node 26.14.0 (148.22 s, final run after the explicit `vm.Script` syntax gate). On Node 18.20.8, 150/151 passed; only the pre-existing `[AUDIT-01]` `fs.writeFileSync` getter-trap case failed. The same failure was reproduced with `finalizeJavaScriptArtifact` explicitly replaced by a no-op through `NODE_OPTIONS`, proving it is not introduced by Stage 2. The new finalizer test, parser tests, package/loader tests and all other Phase 1–9 tests passed on Node 18.20.8. Node 18 is EOL according to the Node.js release table; the project currently still declares `engines.node >=18`, so that baseline mismatch should be treated as pre-existing compatibility debt rather than hidden by skipping the audit.

**Hosted matrix limitation.** The full suite was run locally on Linux only. The supported hosted Windows/macOS six-job matrix was not run against this uncommitted worktree; it would require a remote commit/branch update, which is not authorized by this execution. Do not treat local Node-version coverage as a Windows/macOS qualification.

---

## 10. Stage 3 — JavaScript interpreter hardening

**Goal:** Make the portable JavaScript bytecode interpreter less recognizable and more consistent with the project's per-build VM diversification approach.

### Primary files

- src/runtime/vm_fallback.js
- src/vm_image.js
- src/runtime/vm_hardening.js
- Existing parser/backend tests.

### 10.1 Production validation metadata

The current generated interpreter includes byteNames, a readable 256-entry mapping from encoded byte values to opcode mnemonics. parseVmImageRuntime() uses those names to select instruction layouts and validate bytecode.

Keep the validation. Change the production metadata contract.

Introduce a generated numeric validation schema derived from the current build's opcode table. It should represent:
- Valid opcodes.
- Operand layout category and width.
- Special operand formats.
- Constant/function reference constraints.
- Relative branch encodings.
- Any other instruction-boundary data required by the parser.

The production parser should consume numeric categories rather than readable mnemonic strings. The host-side compiler and developer inspection tools may retain named opcode tables.

Do not remove validation or infer a valid instruction from an unchecked numeric value. Unknown opcodes, truncated operands, invalid references, and branches into operand bytes must continue to be rejected.

### 10.2 Separate semantic metadata from readable labels

The runtime does need enough metadata to decode and validate the VM image. It does not need a string table of human-readable operation names.

Generate a per-build compact schema and pass it to the embedded parser. Keep the schema deterministic for a given VM build seed so reproducible builds and test fixtures remain possible.

This is an obfuscation/readability improvement, not encryption. An analyst can still reconstruct numeric instruction categories through observation.

### 10.3 Interpreter-specific dispatch generation

The existing JavaScript backend uses a recognizable sequential if/else opcode dispatcher in _execImpl().

Build a dedicated JS dispatch generator. Share the conceptual opcode/handler metadata with native and WASM hardening where useful, but generate a backend-specific JavaScript structure.

Evaluate:
- Generated dispatch tables and indirect handler selection.
- Per-build dispatch ordering and mapping.
- Selected alternative handler implementations for semantically equivalent operations.
- Controlled handler duplication.
- A runtime state representation that is generated per build.
- Fast paths for common operations where they reduce dispatch overhead without creating a stable universal structure.

Do not select a dispatch design solely because it looks more complicated. Benchmark V8/Node behavior. A design that forces deoptimization or multiplies function-call overhead may make Standard unusably slow.

### 10.4 Error and cleanup behavior

Preserve:
- Opaque infrastructure errors where already required.
- Application exception propagation semantics.
- VM exception-handler unwinding.
- Stack-depth limits.
- Operand-stack checks.
- Lexical environment and up-level slot checks.
- Parser bounds and instruction-boundary validation.

Do not obscure or remove safety checks to make the interpreter shorter.

### 10.5 Apply the finalizer

Once the interpreter source is generated, apply the Stage 2 finalization pipeline. Ensure that the runtime generator and finalizer cooperate rather than applying conflicting or duplicate renaming.

### Acceptance criteria

- [x] Production generated source no longer embeds the mnemonic byteNames array as the parser's validation interface.
- [x] Numeric validation metadata retains complete parser checks.
- [x] The interpreter's dispatch is generated per build.
- [x] Generated interpreter code receives identifier mangling and compact output through the shared finalizer.
- [x] The same VM image retains semantic parity on native, WASM, and JS tiers.
- [x] Existing Phase 9 parser and operand-stack protections remain effective.
- [x] Interpreter dispatch stays within the local Standard smoke budget: no more than 2% median regression versus the conditional-chain reference on Node 18/22/24/26.
- [x] Invalid or mutated images still fail before unsafe dispatch.

### 10.6 Execution record (2026-12-31)

**Status:** The core interpreter/parser and shared finalizer are implemented locally on `testing`. The local Standard smoke-test budget is met on Node 18/22/24/26. Hosted Windows/macOS qualification remains outstanding; Node 18's full legacy suite has one pre-existing AUDIT-01 failure reproduced with finalization disabled.

**Numeric parser contract.** `src/vm_image.js` now defines the numeric schema categories and `createVmOpcodeSchema()`. A generated `Uint8Array(256)` contains the operand-format category in its low nibble and the stack-arity mode in its high nibble. The schema represents all 62 currently defined compiler opcodes; unused byte values remain invalid. The categories cover no-operand instructions, 16-bit immediates, constant/local/function references, the `SET_GLOBAL` constant-plus-flag form, lexical upvalue depth/slot operands, and signed relative branches. The runtime parser validates schema type/length and each entry, takes a stable schema snapshot, then continues to verify image bounds, operand lengths, references, instruction starts, and branch destinations. `parseVmImageRuntime()` no longer accepts a mnemonic-name array.

**Interpreter dispatch.** `src/runtime/vm_fallback.js` now generates a `switch (_op)` dispatcher for production JS VM artifacts. The handler bodies are extracted from the canonical internal template and emitted in a deterministic shuffled order derived from the build's already-randomized opcode mapping. The layout derivation does not consume the shared build PRNG; identical opcode maps therefore produce identical output, while different seeds change the generated handler order. The numeric schema also supplies stack-underflow arity, removing the interpreter's previous readable opcode-name grouping. A conditional-chain mode remains available internally for controlled benchmarking only. The VM image format and opcode assignments remain unchanged.

**Backend boundary.** `src/runtime/vm_hardening.js` and the native/WASM dispatch generators were inspected but not changed. Their dispatch plan targets native C/WASM state machines, including dispatch slots and native handler variants; forcing those structures into the JavaScript interpreter would not preserve the same cost model. No JavaScript handler clones, fake states, or function-table indirection were added without evidence that they improve the protection/performance trade-off.

**Documentation research applied.** V8's Ignition documentation describes native threaded dispatch: bytecode handlers are compiled into native machine code and dispatch through a table. That is useful as a model for explicit instruction schemas, handler boundaries, and operand decoding, but is not the same mechanism as a JavaScript `switch` or JS function table. V8's optimizing tiers collect runtime feedback, so a benchmark must warm the runtime and sample after tier-up rather than use a single cold timing. Node's stable `node:perf_hooks` API provides `performance.now()` for high-resolution measurements. References are listed in Section 20.7.

**Cross-runtime dispatch benchmark (directional, one synthetic workload).** Environment: Arch Linux x86_64. A two-function VM fixture (255-byte VM image) exported a loop kernel. Each dispatcher was warmed with 100 invocations; 15 alternating batches each timed 30 calls of a 3,000-iteration VM loop. Results were measured with `node:perf_hooks`:
| Node version | Switch median | Chain median | Switch vs chain |
|---|---:|---:|---:|
| 18.20.8 | 22.070 ms | 22.284 ms | -0.96% |
| 22.24.0 | 17.527 ms | 17.894 ms | -2.05% |
| 24.24.0 | 19.486 ms | 19.473 ms | +0.07% |
| 26.14.0 | 21.033 ms | 23.054 ms | -8.77% |

The p10–p90 sample ranges overlapped on each version. This does not establish a broad throughput advantage, but it meets the local Standard smoke budget of no more than a 2% median regression versus the conditional chain on this workload. A separate 62-handler arithmetic dispatch microbenchmark measured medians of 55.910 ms (switch), 77.037 ms (chain), and 52.377 ms (function table) for 5,000,000 operations per sample. That synthetic test omits JSCloak's state/context handoff, so it does not justify adding per-opcode function calls or handler clones. Production therefore keeps the switch.

**Regression evidence.** On the final Stage 2/3 source state:
- `node --test tests/vm-conformance/phase3.test.cjs`: 7/7, including finalizer header/interface and runtime equivalence coverage.
- `node --test tests/crypto/phase9-security.test.cjs`: 17/17.
- `node --test tests/vm-conformance/phase5.test.cjs`: 7/7.
- Full `npm test`: Node 22.24.0, 151/151; Node 24.24.0, 151/151; Node 26.14.0, 151/151. Each run had zero failed, skipped, or TODO tests.
- Node 18.20.8: 150/151; only the legacy `[AUDIT-01]` `fs.writeFileSync` getter-trap case fails. Re-running that targeted test with finalization replaced by a no-op produces the same failure. The Phase 3 finalizer/parser tests and the other 150 tests pass on Node 18, so this is pre-existing runtime/audit compatibility debt, not a finalizer regression.
- The Phase 3 test runs one compiled VM image through native, WASM, and JS readers; checks malformed-image rejection, numeric-schema tampering and proxy inputs; and compares switch/chain execution. Phase 9 retains malformed-image, upvalue, stack-underflow, and memory-boundary coverage.

**Remaining Stage 3 qualification.** Local parser, dispatcher, finalizer, cross-backend parity, and the Standard smoke-performance criteria are met. The hosted Windows/macOS matrix remains pending; local Linux runs cannot substitute for those jobs.

---

## 11. Stage 4 — VM instruction diversification research and measured extensions

**Goal:** Improve per-build variation of the VM image and handlers without rewriting the VM prematurely.

This stage is an extension, not a prerequisite for delivering Stages 1–3.

### 11.1 Preserve existing machinery

Retain:
- Per-build opcode assignment in createOpcodeTable().
- Existing buildDispatchPlan().
- Native/WASM randomized dispatch tables.
- Existing trap slots and invalid-opcode behavior.
- Existing selected handler clones in intense mode.
- Existing randomized state identifiers and decoys.
- Existing MBA state/constant expressions and opaque predicates.

Do not create a duplicate general control-flow flattener. The native/WASM dispatcher and AST control-flow pass serve different backends and should remain distinct.

### 11.2 Investigate instruction fusion

Instruction fusion may represent selected instruction sequences as alternative virtual operations. It can change bytecode patterns and may reduce interpreter dispatches, but requires coordinated compiler and backend support.

Before implementation, define:
- Which instruction sequences are eligible.
- How branch targets and exception boundaries interact with fusion.
- Whether fused forms are selected per build or by deterministic optimization.
- How each backend validates and executes the forms.
- How malformed and truncated encodings are rejected.
- How the VM image version/compatibility contract changes, if at all.

Do not implement fusion until the compiler, validator, and all three backends have a clear shared specification.

### 11.3 Handler variants

Evaluate expanding equivalent handler variants beyond the current intense-mode selection.

Prioritize only operations where:
- Variants are genuinely semantically equivalent.
- The generated implementation remains maintainable.
- The dispatch metadata remains bounded and validated.
- Artifact growth and runtime cost are measured.

### 11.4 Constant-pool and operand representation

Consider changes only after Stage 3:
- Per-build constant-pool ordering or indexing.
- Alternative operand representation.
- Additional encoding variation that is compatible with strict validation.

Do not claim encoding variation is encryption. Do not introduce a secret key as a substitute for the existing cryptographic envelope.

### 11.5 Bytecode format compatibility

V1 remains byte-for-byte stable for legacy images. The initial Stage 4 fused instruction grammar is the only current reason to emit V2, and V2 is explicitly marked with the `JSC2` magic and version field. Do not silently reinterpret an existing image layout.

Any future incompatible instruction representation requires another explicit format/version decision, coordinated serializer/parser/native/WASM/JS updates, and rejection tests for unsupported versions.

### Acceptance criteria

Any Stage 4 transform must demonstrate:
- A defined improvement over the existing representation.
- Backend parity.
- Valid parser boundaries and malformed-image rejection.
- Acceptable build size and runtime costs.
- Reproducible behavior for a fixed seed.
- Correct version/compatibility behavior.

A feature that adds code but produces no measurable benefit should be dropped.

### 11.6 Execution record (2026-12-31)

**Status:** The initial Stage 4 implementation is complete on the local `testing` worktree. It extends the existing stack VM; it does not replace it with a register VM. Native, WASM, and JavaScript execution paths have local conformance coverage. Cross-platform hosted qualification remains pending.

**Research-driven scope refinement.** The Stage 4 plan was reread together with the compiler, serializer, numeric schema, parser, native/WASM templates, and JavaScript fallback. V8 Ignition's bytecode writer/verifier reinforces that instruction widths, branch patching, and instruction-boundary validation must be treated as one contract. Superinstruction research reinforces selecting frequent, simple sequences rather than generating an indiscriminate handler catalogue. Therefore the first implementation uses a narrow side-by-side extension to the existing stack VM: constant-pool permutation plus selected `CONST, CONST, <binary-op>` superinstructions. A register VM, general operand recoding, function/module-index permutation, and broader handler families remain separate research items rather than prerequisites.

**Independent deterministic diversification stream.** Stage 4 derives a local PRNG stream from the sorted per-build opcode map. It does not consume the shared build PRNG, so enabling image diversification does not perturb unrelated native/WASM hardening randomness. Fixed opcode mappings produce fixed permutations and fusion selections; different build seeds vary the resulting map and decisions.

**Constant-pool permutation.** After all application functions are compiled and the pool is complete, the compiler shuffles the constant records and remaps every relevant operand before serialization. The remap covers direct constant references (`CONST`, global-name reads, and `TYPEOF_GLOBAL`) plus the constant-index/strict-flag form used by `SET_GLOBAL`. It operates over every compiled function. This is a layout transformation, not encryption; the pool remains recoverable by a parser. Pool-only builds remain V1 and require no extra header.

**Superinstruction family.** The compiler now recognizes 22 operation-specific forms (`CONST_PAIR_ADD` through `CONST_PAIR_INSTANCEOF`) for contiguous `CONST, CONST, <binary-op>` sequences. A seeded selection fuses a subset of eligible occurrences. Both original operands are constant-pool indices, so the fused form has no intervening application side effects. The transformation skips a candidate if a branch/exception target lands on either consumed interior instruction. Every retained branch target is remapped through the rewritten instruction-boundary map and relative branch offsets are repatched. Each fused operation replaces three instructions (seven bytes) with one instruction (five bytes), removing two dispatches and two bytecode bytes per occurrence.

**Explicit bytecode versioning.** Existing V1 remains readable and unchanged. A V2 image is emitted only when at least one fused instruction is selected and uses the `JSC2` magic followed by version `2`, then the existing constant/function records. V2 adds the shared kind-9 operand contract: two little-endian `u16` constant indices. JavaScript, native, and WASM validators check version, both constant references, operand bounds, and instruction boundaries. A V2-only opcode presented in a V1 image is rejected. If no fused instruction is selected, the image stays V1 even when its constant pool is permuted.

**Backend implementation and specialization.** Native handlers reuse the existing operation-specific semantic handlers with the base opcode context; WASM handlers use the existing binary-operation helper with a fixed operation ID; the JS fallback emits direct operation expressions. The generated native/WASM dispatch plans and C validators include only fused operations present in the validated image. The JS fallback similarly omits inactive fused cases and marks their schema entries invalid. Intense-mode handler clones are created only for active fused operations. This avoids adding 22 unused handlers and dispatch slots to every generated artifact. The existing base instruction handlers and V1 path are retained.

**Local conformance evidence.** `tests/vm-conformance/vm-diversification.test.cjs` verifies fixed-seed byte-for-byte reproducibility, different-seed artifact variation, constant-pool remapping, active-handler pruning, V1 pool-only execution, V2 fused semantics, standard/intense/off native and WASM paths, JS fallback parity, serializer round-tripping, and fail-closed rejection of malformed fused constant indices, unknown opcode bytes, V2 instructions without a V2 header, and branch targets inside fused operands. The focused Stage 4 suite passes 3/3. The full `npm test` suite was rerun on the final Phase 4 worktree after the latest active-handler pruning and `IN`/`INSTANCEOF` coverage additions. On Node `v26.14.0`, it completed with **154 passed, 0 failed, 0 skipped, 0 TODO** (duration approximately 154 seconds). This final run includes the current Stage 4 diversification suite and all broader crypto/VM regression tests. This is local Linux qualification only; hosted Windows/macOS qualification remains pending.

**Directional performance/size sample.** Environment: Arch Linux x86_64, Node `v26.14.0`. Control and Stage 4 images used the same build seed (`0x4b1d`); the control disabled VM diversification, while Stage 4 enabled the default seeded transformations. Workload: a 50,000-iteration VM loop with repeated constant arithmetic. Each backend received 12 warm-up calls, then nine alternating baseline/Stage 4 samples of four calls each; medians were compared. The selected image had seven constant records moved, three eligible fusion candidates, and two fused instructions (46 to 42 instructions in the fixture function). Bytecode bytes fell from 104 to 100. The complete VM image rose from 200 to 204 bytes because the eight-byte V2 header outweighed the four bytecode bytes saved by two fusions. Median execution changed as follows:

| Backend | V1 median | Stage 4 median | Difference |
|---|---:|---:|---:|
| Native | 225.026 ms | 209.117 ms | 7.07% faster |
| WASM | 197.336 ms | 187.712 ms | 4.88% faster |
| JavaScript | 36.238 ms | 29.639 ms | 18.21% faster |

This is one synthetic arithmetic-heavy workload on one local runtime. It is directional evidence, not a broad performance claim or a measurement of reverse-engineering resistance. Cross-platform measurement, representative object/closure/exception/host-API workloads, startup/build overhead, and Windows/macOS CI remain part of integrated qualification.

**Accepted/deferred boundary.** Constant-pool permutation and the 22 operation-specific fused forms are implemented. The register-plus-accumulator/register-only VM prototype mentioned in Section 20.5 is explicitly separate and deferred; no architecture rewrite is implied. Broader operand encoding variation and generalized handler diversification remain subject to additional evidence.

### 11.7 Stage 5–6 forward-compatibility contract

The Phase 4 experimental work is being isolated on `experiments/vm-architecture`, created from the finalized Phase 4 checkpoint. That branch is intentionally a Phase 4 research line; it must not absorb Stage 5 preset work or Stage 6 integration qualification. `testing` remains the integration line for Stages 5–6.

Design Stages 5–6 as though any evidence-backed Phase 4 experiment may already have been merged into `testing` before those stages are completed. In particular:

- Preset resolution and runtime selection must express product policy (Standard/Maximum, native/portable, locked/unlocked) independently of the VM's internal architecture or bytecode representation.
- Compiler/package metadata should describe the capabilities actually emitted: image format/version, instruction/operand schema, VM architecture where applicable, and supported backend requirements. Consumers should use this metadata rather than duplicate fixed opcode counts, static active-opcode lists, or assumptions that every image is a stack VM or only V1/V2.
- Backend eligibility and fallback must be capability-checked. A backend may execute an image only when it supports that image's architecture, format, and instruction schema. If no eligible VM backend remains, fail closed; never fall back to residual application AST/source.
- Keep the public CLI small. Do not add one flag per experimental architecture, operand encoding, handler family, or fusion strategy. Expose only stable user-facing policy choices.
- Do not build a speculative universal VM framework for experiments that have not been accepted. Add the narrow internal abstraction needed when a second real representation or backend contract is integrated, and keep the ordinary path efficient.
- Preserve the Stage 4 stack-VM implementation as the reference baseline for comparisons until an alternative has passed correctness, compatibility, performance, and analysis-resistance evaluation.

Stage 6 qualification must derive its cases from the supported capability matrix rather than a hard-coded current opcode catalogue. It should cover every accepted architecture/image-format/backend combination and important feature interactions, while using pairwise or otherwise risk-based combination coverage to avoid an unnecessary full Cartesian explosion. Every backend test must prove which backend actually executed. Serializer/parser mutation tests must be scoped to the active schema and reject unsupported combinations explicitly.

This contract is intentionally prospective: it does not claim that any experiment has been accepted or merged, and it does not require production support for an experimental feature before that feature demonstrates value.

---

## 12. Stage 5 — Standard/Maximum preset and CLI integration

**Goal:** Make the improved protection the ordinary behavior without exposing dozens of options.

### Proposed user experience

~~~bash
# Default Standard preset and existing default native profile
jscloak app.js

# Standard preset with portable runtime tiers
jscloak app.js --profile portable

# Maximum preset: native-only and intense native VM hardening
jscloak app.js --preset maximum
~~~

### 12.1 Preset resolution

Standard is the default when no preset is supplied.

Maximum selects:
- Native-only runtime composition.
- Intense native VM hardening.
- No WASM or JS VM artifact.
- No silent fallback when native compilation is unavailable.

The exact internal configuration should be centralized and resolved once in the build orchestration layer. Do not duplicate preset defaults across compiler, packager, and template modules. Per Section 11.7, this policy resolution must remain independent of internal VM architecture and consume the capabilities of the compiled package instead of assuming a fixed bytecode family or backend feature list.

### 12.2 Conflict handling

Reject contradictory combinations with explicit diagnostics:
- Maximum plus portable profile.
- Maximum plus no native compilation.
- Maximum plus no VM.
- Any VM-enabled build option that would leave application code outside the VM.

Do not silently downgrade a preset.

### 12.3 Small advanced override surface

Potential opt-outs:
- Disable final minification for diagnostic/compatibility purposes.
- Disable a selected runtime rename transformation if a specific compatibility case requires it.
- Explicitly select the preset.

Do not expose every internal pass, handler, predicate, or opcode mapping as a public CLI flag.

Existing flags such as --no-rename, --no-const-enc, and --no-flatten must be reviewed for their actual scope. If they only affect AST-only application source or selected launcher snippets, their help text and behavior must say so. Do not imply they control the entire VM image or generated runtime unless they actually do.

### 12.4 Preserve distinct policies

Keep these independent:
- Obfuscation preset: Standard or Maximum.
- Runtime profile: native or portable.
- Locked packaging: key/password/recipient encrypted payload mode.
- VM hardening override: advanced low-level setting, subject to preset policy.
- Anti-debug policy: separate runtime enforcement/observation policy.
- AST-only mode: separate non-VM execution strategy.

### Acceptance criteria

- Standard is automatic and requires no individual transformation flags.
- Maximum is explicitly native-only and fails closed.
- Runtime profile remains understandable and orthogonal for Standard.
- Contradictory CLI options are rejected.
- Existing locked credential and envelope options retain their semantics.
- Help output describes actual feature scope accurately.

### 12.5 Execution record (2026-12-31)

**Status:** Implemented and locally qualified on `testing`; hosted platform qualification remains part of Stage 6.

**Centralized policy resolution.** `resolveBuildPolicy()` in `jscloak.js` is the single normalization point for Standard/Maximum, runtime profile, VM use, native/WASM compilation intent, hardening level, and finalizer minification. Standard preserves the existing native-default / portable-opt-in behavior. Maximum resolves to native-only, intense native hardening, no application WASM tier, and no JavaScript fallback. It rejects an explicitly portable profile, `--no-compile`, `--no-vm`, and a conflicting explicit `--vm-hardening` value. It does not silently repair contradictory user input. The public CLI adds only `--preset` and `--no-minify`; it does not expose experimental VM architecture or handler knobs.

**Diagnostic finalization opt-out.** `--no-minify` bypasses Terser output compaction and the finalizer's local identifier mangling while retaining hashbang/marker/strict-directive checks and the non-executing `node:vm` syntax gate. The normal minified path retains the Stage 2 Terser configuration. The `--no-rename`, `--no-const-enc`, and `--no-flatten` help/documentation now accurately describe their pre-compilation AST-source / eligible launcher-snippet scope rather than presenting them as VM dispatcher, constant-pool encryption, or handler controls. Pre-compilation renaming can change source-level names later represented in the image, but does not choose the VM instruction schema.

**Compiler-owned capability descriptor.** `compileBundleToVM()` now returns `vmCapabilities` beside the exact `vmImage`. The descriptor currently identifies the stack architecture, VM image format and emitted format version, instruction schema (V1 for V1 images and V2 when fused V2 operand forms are present), operand encoding, and interpreter backends compatible with that image. Orchestration checks capability declarations before choosing native/WASM tiers; native profiles fail closed without native compatibility, while Standard portable profiles require a compatible JavaScript fallback and omit optional native/WASM tiers if the compiler does not declare compatibility. The CLI policy itself does not depend on the current architecture, opcode count, fused-opcode catalogue, or a hard-coded V1/V2 decision. A future experimental architecture must update the compiler-owned descriptor and matching backend implementation; Stage 5 policy remains unchanged.

**Metadata and locked compatibility.** Ordinary bundle metadata records the preset and the compiler-emitted capability descriptor inside its existing protected metadata envelope. AST-only artifacts identify their mode as `ast-only` rather than claiming a VM preset. Native V1 and portable V2 locked manifests accept an optional, bounded capability descriptor; the existing locked payload magic/header versions are unchanged, and legacy manifests without the descriptor remain readable. The capability fields are validated and frozen on parsing. This is additive metadata, not a claim that every declared compatible backend is packaged in a particular artifact; the manifest describes VM-image/backend compatibility, while the existing payload fields identify which binaries are actually present.

**Documentation research.** The implementation follows the official Terser API contract for disabling compression, configuring binding mangling independently from property/top-level mangling, preserving function names, and enabling shebang parsing. The CLI continues to use Node's documented `process.argv` model. References are listed in Section 20.7.

**Local test evidence.** The focused Stage 5 test file passed 6/6, the Phase 3/finalizer suite passed 7/7, the locked loader/VM eligibility/portable runtime integration suites passed 17/17, and Stage 4 diversification plus Stage 5 capability integration passed together 9/9. The full `npm test` suite passed **160/160, 0 failed, 0 skipped, 0 todo** on Node 26.14.0 (Arch Linux). An additional assertion in the actual locked multi-module integration test checks that the emitted authenticated payload contains the expected architecture, image format/version, instruction-schema ID, and compatible backend list; that focused integration file was rerun after the full-suite result.

---

## 13. Stage 6 — Integrated qualification and acceptance

**Goal:** Verify that the new output is harder to read without damaging application behavior or runtime reliability.

### 13.1 Full-program VM enforcement

Verify:
- All modules have valid VM entries.
- Unsupported constructs fail before artifact emission.
- No astSources field or residual-source execution path exists in VM builds.
- JSON modules are represented through the validated VM path.
- AST-only mode remains separate and functional.
- Locked builds retain their existing strict eligibility contract.

### 13.2 Backend parity

Use the same VM image and behavioral fixtures across:
- Native .node.
- WASM.
- JavaScript interpreter.

Tests must prove which backend actually executed. A successful run through a hybrid launcher is not sufficient evidence for a specific backend if it may silently fall through to another tier. The qualification matrix must be derived from the accepted VM architecture, image-format, instruction-schema, and backend capabilities (Section 11.7), not a fixed assumption that the current Stage 4 stack-VM format is the only supported representation.

Retain the existing semantic and Phase 9 malformed-image/stack-validation corpus. Extend it only where new metadata or dispatch behavior creates a new risk.

### 13.3 Generated artifact inspection

Inspect actual generated output for:
- Compact/minified layout.
- Required hashbang and Protected by JSCloak marker.
- No readable application source or astSources fallback in VM builds.
- No obvious readable internal runtime identifiers where safely mangled.
- No production mnemonic opcode-name table used as the parser interface.
- No loss of Node.js module identifiers or externally observable properties.
- Correct behavior for ordinary, portable, native locked, and portable locked artifacts.

### 13.4 Performance and size

Measure before/after:
- Build time.
- Artifact size.
- Node startup time.
- VM initialization time.
- Interpreter throughput.
- Native/WASM execution performance to detect accidental regression.
- Memory allocations and peak behavior where practical.

Agree on practical Standard preset performance budgets based on Stage 0 data. Maximum may accept more overhead, but still requires measurement and a stated trade-off.

### 13.5 Cross-platform matrix

Use the current supported hosted matrix:
- Ubuntu 24.04.
- Windows 2022.
- macOS 26.
- Node.js 22.x and 24.x.

The full six-job matrix is appropriate for changes that alter compiler behavior, generated artifact shape, native/WASM parity, or runtime initialization. It is not required for every tiny localized correction.

### 13.6 Repository hygiene

Use the existing test organization and add only durable coverage for real behavioral boundaries.

Do not:
- Create a new test item for every minor code edit.
- Add a standalone documentation file for every small implementation detail.
- Introduce TODO registry entries before the scope and evidence gap are understood.
- Trigger CI for a trivial change that does not justify it.

When a small fix is made without a new test or documentation change, briefly explain it in the commit description. Larger compiler/runtime changes deserve representative regression coverage and cross-platform qualification.

### 13.7 Execution record (2026-12-31)

**Status:** Local Phase 6 qualification completed on `testing`; the supported hosted matrix is still an acceptance gate. No commit, push, merge, or change to `main` was made.

**Phase 0–5 audit.** The review covered the whole-program VM eligibility and packager boundary, final artifact generation, VM image serialization/parsing, V1/V2 diversification and fused-instruction remapping, native/WASM/JavaScript interpreter paths, preset resolution, standard and locked packaging, and credential/authentication lifecycle. The existing regression suite exercises malformed image/envelope/manifest inputs, operand and branch bounds, closure-parent validation, stack underflow, cross-backend semantics, authenticated payload rejection, native-loader lifecycle, and secret cleanup. No confirmed Critical or High severity vulnerability was found in the reviewed implementation. This is a repository-level engineering audit supported by the stated tests, not an independent penetration test or a proof that no vulnerabilities exist.

**Finding fixed before qualification.** The audit found one Medium-severity forward-compatibility/correctness weakness in Stage 5: the orchestration layer verified that a declared backend name had a build adapter, but did not verify that the adapter actually supported the descriptor's architecture, image format, version, instruction schema, and operand encoding. The current compiler emits a supported stack-VM tuple, so no current artifact mismatch was demonstrated. However, a future compiler change could have been accepted by policy and fail only when the backend parsed the image. `VM_BACKEND_ADAPTERS` now contains explicit tuple-compatibility predicates for native, WASM, and JavaScript adapters; unsupported architecture, format/version/schema combinations, and operand encodings fail closed before packaging. Focused tests cover those negative cases. The public Standard/Maximum policy remains independent of VM architecture; a future image family must be explicitly implemented by the relevant adapters.

**Low-severity policy API edge fixed.** The public resolver previously treated an own `vmHardening` property whose value was `undefined` or `null` as an explicit hardening override. This could reject a Maximum preset when a caller forwarded an optional-but-undefined field. Omitted-value semantics now treat both values as no override; explicitly supplied conflicting values are still rejected. Focused regression assertions cover both cases. This was an API usability defect, not a security vulnerability.

**Interaction coverage added.** Added `[STAGE-6][MAXIMUM-LOCKED-01]` to the existing preset integration test file. It builds a Maximum `--key` artifact, checks that it uses the stripped native locked loader rather than the ordinary multi-tier launcher, and successfully executes it with the recovery key. Wrong-key rejection and interactive retry behavior remain covered by the dedicated credential-flow tests; the new test deliberately does not launch an interactive wrong-key prompt in a noninteractive test process.

**Full local regression result.** After both audit fixes and the Maximum-locked integration test, `npm test` completed on Arch Linux x86_64 / Node `v26.14.0`: **161 passed, 0 failed, 0 cancelled, 0 skipped, 0 TODO** (approximately 160.0 seconds). This includes the existing VM-conformance, image-mutation, locked-payload, cryptographic-provider, lifecycle, and generated-artifact regression coverage. The focused preset file passed 7/7. `git diff --check` and `node --check` on the changed JavaScript files also passed.

**Artifact/build sample.** A single local build sample of the same arithmetic-heavy fixture produced compact/minified artifacts:

| Profile | Build time | Artifact bytes | Packaged runtime tiers |
|---|---:|---:|---|
| Standard native | 1,101.74 ms | 43,099 | Native |
| Standard portable | 1,423.49 ms | 74,419 | Native + WASM + JavaScript fallback |
| Maximum | 1,223.35 ms | 48,455 | Native |

Maximum was 5,356 bytes (about 12.4%) larger than Standard native in this fixture, consistent with its more intensive native hardening. Portable was 31,320 bytes (about 72.7%) larger than Standard native because it packages additional execution tiers. These are one-build measurements, not stable build-time averages.

**Runtime sample.** On Node `v26.14.0`, the workload was eight calls to a 100,000-iteration arithmetic/modulo/bitwise kernel. All three backends returned the same result (`5374726`). After one warm-up and seven measured process runs, medians were:

| Backend | Process startup + initialization + work | In-program VM work |
|---|---:|---:|
| Native | 1,188.96 ms | 1,139.80 ms |
| WASM | 1,375.13 ms | 1,292.08 ms |
| JavaScript | 265.53 ms | 227.13 ms |

This narrow workload ran faster through the JavaScript interpreter than through native or WASM. The result illustrates why backend performance cannot be inferred from implementation language alone; per-instruction host-boundary costs, JIT optimization, workload shape, and VM semantics matter. It does not establish a general backend ranking. Build time was sampled once per artifact; runtime numbers are medians of seven process samples. Peak memory/allocation measurements were not collected in this run, and representative application workloads remain desirable before setting tighter performance budgets.

**Cross-platform gate not yet run.** The local machine provides only Linux / Node 26.14.0. The six hosted jobs (Ubuntu 24.04, Windows 2022, and macOS 26, each on Node 22.x and 24.x) have not been executed against this final local worktree. The current workflow runs Ubuntu and Windows on pushes to `testing`; the macOS pair requires the workflow-dispatch `include_macos: true` input (or its configured experimental-branch trigger). Because the changes are uncommitted and no push was authorized, no hosted result is claimed. Stage 6 is locally qualified, not fully accepted for release until that matrix passes.

**Threat-boundary note.** Native-only, virtualization, minification, randomized dispatch, and encrypted locked payloads raise analysis cost or protect data before authentication; none prevents an analyst controlling the local process from instrumenting execution or observing materialized runtime data. This remains a documented design limit, not a newly discovered defect.

### Final acceptance criteria

- Every VM-enabled build is fully virtualized.
- No implicit AST application fallback remains in VM artifacts.
- Standard output is compact/minified and generated runtime identifiers are safely transformed.
- The portable JS interpreter has a per-build, validated dispatch representation and receives final-artifact obfuscation.
- Native/WASM/JS execute the same VM image with established behavior.
- Maximum is native-only and uses intense native hardening by default.
- Locked payload authentication, format validation, and secret lifecycle are unaffected.
- Performance and artifact-size trade-offs are measured and documented.
- The supported hosted matrix passes for the final integrated revision.
- No security claim exceeds the evidence.

---

## 14. Explicitly deferred or excluded features

The following are not part of the initial implementation commitment.

| Feature | Disposition | Reason |
|---|---|---|
| Opaque predicate framework for every backend | Defer | Existing native/WASM predicate support exists; broad expansion needs evidence |
| Dead-code injection | Exclude initially | Adds noise and output size without addressing the primary gap |
| Runtime-generated functions (RGF) | Defer | Compatibility, eval/CSP, and runtime behavior costs |
| Variable masking | Defer | Complex interaction with closures, lexical scopes, reflection, and performance |
| Generic AST Scrambler | Defer | Too broad without a precise semantics-preserving specification |
| Object Extraction | Defer | Getters, setters, computed properties, ordering, and object semantics |
| Declaration movement | Defer | Hoisting, TDZ, and scope behavior risks |
| Global concealing | Optional future research | May affect platform APIs and dynamic lookup behavior |
| General licensing locks | Separate product feature | Domain/date locks are not core source obfuscation |
| Self-defending transformations | Exclude initially | Not necessary for the current readability and interpreter gap |
| Second control-flow flattener | Exclude | Improve existing transforms; avoid duplicate engines |
| New bytecode format | Defer | No current evidence justifies a rewrite |
| New cryptographic scheme | Out of scope | Use the separately reviewed locked-payload construction |

The JS-Confuser feature taxonomy and Luraph/VMProtect virtualization concepts are references for evaluating useful ideas, not a mandatory feature checklist or implementation dependency.

---

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| VM compiler does not support a construct used by portable users | Clear build-time eligibility diagnostics; add compiler support deliberately rather than restoring AST fallback |
| Minifier changes execution semantics | Syntax-aware transforms, conservative initial settings, reparsing, differential runtime tests |
| Finalizer renames public/dynamic properties | Scope-aware binding analysis; preserve external interfaces and dynamic keys |
| Marker/hashbang/directive is removed | Explicit preservation contract and artifact-level regression |
| Numeric opcode metadata weakens parser validation | Preserve all current bounds and semantic checks; only change metadata representation |
| JavaScript dispatch becomes slower | Benchmark candidate generators and preserve fast paths; Standard has a performance budget |
| More handler variants enlarge binaries | Measure size/throughput and limit variants to useful operations |
| Different backends diverge | Same VM image, differential fixtures, explicit backend identity |
| Bytecode transformation breaks branches or exception tables | Keep current format initially; validate instruction boundaries and version incompatible formats |
| Portable users interpret removal of AST fallback as a regression | Explain that portable now means multiple VM backends; show unsupported constructs at build time |
| Obfuscation claims become overstated | Document analysis-cost objective and runtime observability limits |
| Scope expands to every JS-Confuser option | Maintain explicit exclusions and require demonstrated value for additions |

---

## 16. Execution order and dependencies

| Order | Stage | Dependency | Exit gate |
|---:|---|---|---|
| 0 | Baseline and architecture contract | Current crypto-loader branch closed and reviewed | Reproducible output/performance baseline |
| 1 | Full VM compilation enforcement | Stage 0 | No residual application source in VM artifacts |
| 2 | Final generated-artifact pipeline | Stage 0; may proceed after Stage 1 policy is stable | All generated JS artifacts compact and valid |
| 3 | JavaScript interpreter hardening | Stages 1 and 2 | Numeric schema, generated dispatch, backend parity |
| 4 | VM instruction diversification | Stage 3 and measured baseline | Initial pool permutation/superinstruction implementation locally qualified; broader architecture experiments remain deferred |
| 5 | Preset/CLI integration | Stable Stages 1–3; Stage 4 optional | Standard/Maximum behavior and conflict handling |
| 6 | Integrated qualification | Implemented stages | Tests, performance, artifact inspection, hosted matrix |

The initial Stage 4 implementation is now locally executed on `testing`; it does not gate Stage 5 on additional register-VM or operand-format experiments. Stage 5 should expose only the stable pool-permutation/superinstruction behavior, not a catalogue of experimental pass controls. Stage 6 remains responsible for the supported hosted cross-platform matrix.

### Sequencing relative to the completed encrypted-payload workstream

The crypto-loader implementation and M1/Phase 10 closeout are complete and already integrated into the base revision recorded above. The experimental branch has been closed. The accepted VM roadmap is now being executed on `testing` only.

The current Stage 0–6 changes remain local and uncommitted. Local Stage 6 qualification does not imply hosted matrix success. No commit, push, pull request, or merge is implied by this execution record.

---

## 17. Branch and commit policy

- The encrypted-payload workstream is closed; its reviewed merge is the base for this roadmap.
- Continue virtualization work on `testing`; do not modify `main` as part of this roadmap.
- Keep all Stage 0–6 modifications local until explicitly asked to commit or push.
- Do not commit unrelated working-tree changes together.
- Prefer focused commits aligned with the accepted stages.
- Do not push or merge experimental changes unless explicitly authorized.
- Do not treat a green CI run on an earlier commit as qualification for a later diff.
- Keep the local plan document available and updated as execution proceeds; its presence in the worktree does not authorize committing it.

---

## 18. Definition of done

The initial JSCloak virtualization/interpreter protection programme is complete when:

- [x] Every VM-enabled build enforces whole-program compilation.
- [x] No VM-enabled artifact embeds or executes residual application AST/source.
- [x] AST-only mode remains explicit and separate.
- [x] Native, WASM, and JavaScript tiers execute the same VM image.
- [x] A shared final-artifact pipeline applies syntax-aware identifier transformation and compact/minified output.
- [x] Hashbang, marker, directives, Node.js built-ins, and external runtime interfaces are preserved.
- [x] The JS interpreter production parser consumes generated numeric validation metadata rather than a readable opcode-name mapping.
- [x] The JS interpreter has backend-specific, per-build dispatch generation.
- [x] Existing parser, stack, exception, and lexical-environment validation remains intact.
- [x] Standard is the automatic default.
- [x] Maximum is native-only, uses intense native hardening by default, and fails rather than downgrading.
- [x] Runtime profile, locked packaging, anti-debug policy, preset, and AST-only mode remain conceptually separate.
- [x] Initial Stage 4 constant-pool permutation and superinstructions have demonstrated local value and native/WASM/JS parity; register-VM and broader encoding experiments are explicitly deferred.
- [x] Artifact size and performance are measured.
- [ ] The supported six-job hosted CI matrix passes on the final integrated revision.
- [x] Documentation accurately describes what is implemented and avoids impossible-protection claims.

---

## 19. Reference concepts

The following products and projects informed the architecture discussion. They are references, not dependencies or proof of security.

- Luraph: commercial Lua virtualization and obfuscation; useful reference for differentiated VM protection profiles.
- VMProtect: native code virtualization concepts and custom virtual instruction/dispatcher design.
- Code Virtualizer: virtual instruction architecture and per-protected-program VM concepts.
- JavaScript Obfuscator / Obfuscator.io VM protection: direct JavaScript-to-bytecode virtualization references.
- JS-Confuser: feature taxonomy for identifier, string, data, control-flow, function, lock, and output transformations.

The project should independently evaluate each proposed technique against JSCloak's supported language subset, backends, performance requirements, and maintenance capacity.

---

## 20. JavaScript VM obfuscation research and implementation recommendations

This section records implementation research relevant to Stages 2–4. It distinguishes production-runtime engineering, academic results, proof-of-concept projects, and vendor documentation. These sources inform experiments; none proves that a particular obfuscation technique is secure or optimal for JSCloak.

### 20.1 What production JavaScript engines teach us

**V8 Ignition — compact bytecode, register operands, and verification.** V8 documents Ignition as a register-based bytecode interpreter. Its bytecode operands refer to virtual registers, with an implicit accumulator used for common operations. The bytecode writer also handles operand-width scaling and jump patching. Its verifier checks instruction boundaries and jump targets, operand/register bounds, constants, and context slots. This is a useful model for the *engineering discipline* around bytecode: the compiler, serializer, parser, verifier, and interpreter must agree on one instruction schema.

The important caveat is that V8's design is optimized for a production language runtime, not code protection. A register VM is not automatically more difficult to reverse engineer, faster in every workload, or a better fit for a small custom compiler. JSCloak's existing stack VM should not be replaced merely because V8 uses registers. A register-plus-accumulator backend is a research candidate for a measured later-stage experiment, not a Stage 1 prerequisite.

**Instruction validation is a security and correctness boundary, not optional overhead.** V8's verifier is a strong reminder that a bytecode parser must validate instruction starts, operand encodings, branch destinations, and register/constant references before execution. JSCloak already has meaningful VM-image validation across JavaScript, native, and WASM readers. The future numeric-schema work must preserve the complete checks; changing mnemonic labels to numeric categories must never become a reason to trust malformed bytecode.

### 20.2 Research on JavaScript virtualization and backend-specific costs

**JSPro (Wang et al., IEEE Access, 2019), “Leveraging WebAssembly for Numerical JavaScript Code Virtualization.”** This work explores translating numerical JavaScript kernels to WebAssembly for virtualization. Its evaluation is workload-specific: numerical loops are a better fit than object-heavy or DOM-interactive code, where object representation and interaction with the host environment can erase the benefit. The practical lesson is to choose and benchmark VM tiers by workload, not to assert that WASM is universally faster or more protective than a JavaScript interpreter.

**JavaScript virtualization prototypes.** Projects and articles such as Willbold's JavaScript virtualization discussion, Rusty-JSYC, and small JavaScript VM generators illustrate common pipelines: parse/compile selected JavaScript into a custom instruction stream, serialize that stream, then execute it in a runtime with a virtual instruction pointer and virtual context. Some prototypes use register-oriented bytecode, randomized opcode IDs, altered handler order, or a second ordinary obfuscation pass on the generated runtime. These are useful implementation samples, but their supported syntax is often narrow and their security/performance claims are not independent evidence. A prototype that virtualizes only marked functions is not evidence that a whole application can safely be virtualized without coverage gaps.

**Vendor VM documentation.** Obfuscator.io documents root-level and comment-selected VM targets, warnings when no functions can be virtualized, and exclusions for performance-critical hot paths. This shows a real product trade-off: selective virtualization can preserve performance by leaving hot code outside the VM, but it also intentionally leaves some application logic in ordinary JavaScript. JSCloak has chosen a different contract: every VM-enabled build is fully virtualized or rejected, while `--no-vm` is a distinct AST-only mode. The vendor guidance remains useful when profiling performance, but does not override that product invariant. This is product documentation, not an independent comparison of protection strength.

### 20.3 What deobfuscation research implies for protection design

**Static and dynamic semantic recovery is increasingly capable.** JSIR (arXiv:2612.14022, December 2026) combines an AST-preserving MLIR representation with SSA-style dataflow and dynamic execution of designated decoder functions. Its authors report 99.99% structurally identical AST round-tripping over 37,314 JavaScript files and recovery of 99.0% of obscured constants on a 1,000-program obfuscation corpus versus 47.5% for a rule-based baseline. JSIMPLIFIER (NDSS 2026) combines AST static analysis, dynamic execution tracing, and LLM-assisted renaming; its authors report 88.2% code-complexity reduction on their 44,421-sample corpus. Google's CASCADE combines LLM-assisted identification of common decoder/prelude functions with deterministic IR transformations to recover strings and API names. These are author-reported evaluations on specific corpora, not universal success rates against arbitrary commercial VMs. Earlier work on dynamic slicing and trace-based simplification reaches the same broad conclusion: deterministic string decoders, arithmetic disguises, renamed identifiers, and control-flow transformations can often be simplified when an analyst can execute or model the program.

The implication is not that virtualization is useless. It is that the objective should be to increase the cost of reconstructing application semantics and interpreter behavior, not to assume that syntax noise or a hidden string table creates secrecy. A local analyst can instrument the JavaScript process, observe decoded instructions/constants, and study VM execution. Locked-payload encryption protects data at rest and authenticates it before execution; it does not make the runtime interpreter secret after decryption.

### 20.4 Generated JavaScript finalization

**Prefer a syntax-aware finalizer.** Terser documents AST parsing, compression, identifier mangling, and output controls. Closure Compiler documentation likewise shows why dynamic JavaScript and external references complicate safe renaming. For Stage 2, Terser is a reasonable first candidate to evaluate because it is a JavaScript-oriented parser/printer/minifier with explicit controls, but it should not be added as a mandatory dependency until a prototype has measured dependency cost, supported Node versions, output reproducibility, and compatibility.

The first finalization pass should be conservative:
- Preserve the hashbang, strict directive prologue, and exact `Protected by JSCloak` marker.
- Mangle only lexical bindings whose scope is known; do not blindly rename properties.
- Reserve Node.js globals and module bindings such as `require`, `module`, `exports`, `process`, `Buffer`, `__filename`, and `__dirname`.
- Preserve Node built-in specifiers, exported API keys, manifest/protocol fields, dynamically accessed property names, and reflective names/arity where relevant.
- Keep comment handling explicit so the re-cloaking marker is not discarded.
- Reparse the emitted artifact and run behavioral differential tests for ordinary, portable, native-locked, and portable-locked paths.

Property mangling should remain disabled by default. Runtime interfaces, CommonJS modules, string-based property access, reflection, and external callers make property renaming much more fragile than local-variable mangling.

### 20.5 Recommended JSCloak technical direction

**Stage 1 (completed): coverage before complexity.** Make whole-module VM eligibility a build invariant, fail before artifact emission, remove AST application-source fallback from VM-enabled portable packages, and keep `--no-vm` distinct. This has now been implemented and locally qualified as recorded under Stage 1.

**Stage 2: transform the assembled artifact, not fragments.** Introduce one syntax-aware finalization boundary after the complete launcher/runtime is assembled. Benchmark Terser and at least one alternative against the current output. The comparison must include correctness, output size, build duration, startup, VM initialization, and representative runtime performance. Keep property mangling off unless a later compatibility model proves it safe.

**Stage 3: harden the JavaScript interpreter without weakening validation.**
1. Generate a compact per-build numeric validation schema from the opcode table. Encode validity, operand width/layout, special formats, and branch interpretation numerically. Stop passing readable mnemonic labels into the production parser.
2. Keep the readable opcode table in build-time compiler/debug tooling only.
3. Generate a JavaScript-specific dispatcher from validated build metadata. Benchmark at least a `switch` form, a generated conditional form, and a table/function-handler form under the supported Node/V8 versions. Function-table dispatch can add call overhead; a very large branch chain can stress parsing/optimization; no single shape should be assumed optimal.
4. Preserve parser bounds, instruction-boundary verification, stack underflow checks, lexical-environment checks, branch validation, and exception behavior.
5. Use differential fixtures to prove that native, WASM, and JS tiers consume the same VM image and return the same values/errors.

**Stage 4: diversify the existing instruction model before contemplating a rewrite.** The initial execution now uses deterministic constant-pool remapping and selected operation-specific superinstructions in the existing stack VM, with explicit V1/V2 compatibility and per-artifact backend specialization. A register-plus-accumulator or register-only VM remains a separate future architecture experiment; it is not required by the accepted Stage 4 implementation. Any future incompatible encoding requires a format/version decision and coordinated serializer, parser, native, WASM, and JS updates. Do not introduce an incompatible format just to make bytecode look unusual.

### 20.6 Experimental protocol and decision rules

For every Stage 2–4 candidate:
- Use small arithmetic, object-heavy, closure-heavy, exception-heavy, multi-module, and host-API workloads.
- Record actual backend identity; a successful portable run alone does not prove which tier executed.
- Measure build duration, artifact bytes, process startup, VM initialization, steady-state throughput, and memory/allocations where practical.
- Use multiple warm-ups and repeated samples; separate compiler/toolchain time from runtime time.
- Test on supported Node.js release lines and the hosted OS matrix before promotion.
- Compare semantic output and thrown-value identity against the untransformed baseline.
- Reject techniques that add significant runtime cost without a demonstrated increase in analysis difficulty or coverage.
- For Stage 4, compare the V1 control and transformed images under the same opcode-map seed, alternate warm measurement batches, and report bytecode bytes separately from whole-image bytes so the V2 header cost is visible.
- Do not treat raw binary inequality as a security metric. A future cross-build similarity study should normalize opcode IDs and constant references before comparing recovered instruction structure.

### 20.7 Research references

- V8 team, [*Ignition: V8's Bytecode Interpreter*](https://chromium.googlesource.com/v8/v8/+/HEAD/docs/interpreter/interpreter-ignition.md) — register operands, accumulator use, operand scaling, bytecode writing, verifier design, and native threaded dispatch. Its dispatch implementation is native code and must not be treated as a direct JS-source implementation recipe.
- Gregg and Waldron, *Primitive Sequences in General Purpose Forth Programs* (2002) — superinstructions as replacement primitives for frequently occurring instruction sequences; supports measuring sequence frequency and semantic simplicity before adding fused handlers.
- V8 team, [*Maglev: V8's Fastest Optimizing JIT*](https://v8.dev/blog/maglev) — tiered execution and runtime feedback, relevant to warm-up and sampling when benchmarking generated JavaScript.
- Node.js, [Performance measurement APIs (v18)](https://nodejs.org/download/release/v18.8.0/docs/api/perf_hooks.html) and [Performance measurement APIs (v26)](https://nodejs.org/download/release/v26.10.0/docs/api/perf_hooks.html) — stable `node:perf_hooks` and high-resolution `performance.now()` timing.
- Wang et al., [*Leveraging WebAssembly for Numerical JavaScript Code Virtualization*](https://eprints.whiterose.ac.uk/id/eprint/155806/), IEEE Access 7 (2019) — workload-specific WASM virtualization.
- Willbold, *JavaScript Virtualization* (2019), and the Rusty-JSYC project — examples of JavaScript-to-bytecode virtualization architecture.
- Tan et al., [*JSIR: A Reversible Intermediate Representation for JavaScript Analysis and Transformation*](https://arxiv.org/abs/2612.14022) (2026) — AST-preserving IR, dataflow analysis, and decoder execution.
- Zhou et al., [*From Obfuscated to Obvious: A Comprehensive JavaScript Deobfuscation Tool for Security Analysis*](https://doi.org/10.14722/ndss.2026.242198), NDSS 2026; and Jiang et al., [*CASCADE: LLM-Powered JavaScript Deobfuscator at Google*](https://arxiv.org/abs/2507.17691) — static/dynamic semantic analysis and recovery of obfuscated JavaScript.
- Terser, [API Reference](https://terser.org/docs/api-reference/) and [official README/options](https://github.com/terser/terser/blob/master/README.md) — synchronous `minify_sync()`, shebang parsing, explicit compression/mangling controls, preserved function names, and comment filtering. These contracts informed the shared finalizer; the implementation intentionally keeps compression and top-level/property mangling disabled.
- Terser, [Options](https://terser.org/docs/options/) — confirms `parse.shebang`, explicit `compress: false`, and independent control of mangling and property mangling; consulted for the Stage 5 diagnostic no-minify path.
- Node.js, [Process `argv`](https://nodejs.org/api/process.html#processargv) — defines the command-line argument array consumed by the existing custom parser; consulted for the additive `--preset`/`--no-minify` CLI options.
- Node.js, [release status table](https://nodejs.org/en/about/previous-releases) — as of 2026-12-31, Node 22, 24, and 26 are LTS while Node 18 is EOL; used when interpreting the local runtime matrix and its legacy Node 18 audit failure.
- Google Closure Compiler documentation — additional reference for constraints around dynamic properties and external interfaces.
- [Obfuscator.io VM documentation](https://obfuscator.io/docs/vm-obfuscation) and JS-Confuser documentation — product feature taxonomies and coverage limitations; use as product references, not independent security evaluations.

---

**Planning status:** On 2026-12-31, Stages 0–5 are implemented and Stage 6 local qualification passed on `testing` (Node 26.14.0: 161/161 tests). The Medium-severity Stage 5 backend-capability tuple validation gap found during the Phase 0–5 audit was corrected and regression-tested. Hosted Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22.x / 24.x qualification remains pending before full Stage 6 acceptance. `experiments/vm-architecture` remains at the Phase 4 checkpoint. This roadmap does not authorize changes to `main`, commits, or pushes by itself.
