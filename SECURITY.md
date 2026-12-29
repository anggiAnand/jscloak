# JSCloak Security Model & Threat Assessment

This document describes how **JSCloak** protects JavaScript and TypeScript code across its three execution tiers, and gives an honest assessment of what it blocks versus where determined attackers or current implementation gaps still bypass it.

---

## 1. Fundamental Client-Side Boundary

Any code executed locally on an untrusted device must eventually resolve to machine instructions, WebAssembly, or V8/JSC operations in RAM. Therefore:

- **Obfuscation raises reversing time and tooling requirements—it is not a secret vault.**
- Master API keys, private signing keys, database credentials, and authoritative license checks belong on a **remote server**, never inside client-distributed `.js`, `.wasm`, or `.node` bundles (unless key-derived via `--key` / `--precheck` where the secret is supplied only at runtime on authorized hosts).

---

## 2. Layered Protection Architecture

1. **Pre-VM Lowering (`src/lowerer.js`):**
   - Lowers ES2023 and TypeScript constructs (`async`/`await`, `function*` generators, `class extends` + `super`, optional chaining, nullish coalescing, destructuring) into ES5 state machines and closures so production code compiles into the custom VM without needing JS source at runtime.
2. **Custom Shuffled-Opcode Bytecode VM (`src/vm_compiler.js`):**
   - Assigns a fresh per-build randomized 0–255 byte opcode table and packs compiled functions + constant pools into a binary VM image wrapped inside an authenticated `[magic, crc32, len, salt]` integrity envelope.
3. **Hardened Native Node-API Tier (`src/runtime/vm_core_tpl.js`, `src/runtime/vm_hardening.js`, `src/native_compiler.js`):**
   - **Dispatcher Obfuscation (`--vm-hardening off|standard|intense`, default `standard`):** Dispatches VM opcodes indirectly through a 256-entry function-pointer table populated with trap/decoy handlers (plus cloned trampoline handlers in `intense` mode), wrapped inside a flattened MBA-encoded 32-bit state machine guarded by unsigned opaque predicates.
   - **Encrypted Helpers & Key-Derived Decryption:** `h_src` (`H_SRC_JS`) and internal diagnostics are encrypted with randomized S-boxes and decrypted inside `vm_init_call` after deriving the active key via pure-C SHA-256 over split MBA key shares, static table CRC-32 digests (`JSC_INV`, `JSC_H_INV`), and the host proof token (`_D_M` digest + launcher checks + optional `--key` / `--precheck` + optional `--anti-debug` probe). Plaintext buffers inside `vm_bootstrap` are cleared via volatile `jsc_memzero` before freeing.
   - **Stripped ELF Binary:** Compiled with `-O2 -g0 -fvisibility=hidden -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections`, linked with `-Wl,--gc-sections -Wl,-s` and a version script exporting **only** `napi_register_module_v1`, and stripped with `strip --strip-all`. Compiled functions are native `[native code]` callbacks.
4. **Portable WebAssembly Middle Tier (`src/runtime/vm_wasm_tpl.js`):**
   - Compiles the same indirect `call_indirect` + flattened dispatcher VM and pure-C SHA-256 KDF + CRC-verified envelope into standalone `.wasm` via `clang --target=wasm32 --strip-all`, using randomized per-build `env` import identifiers and an AST-obfuscated JS-to-WASM bridge.
5. **Encrypted Container & AST Fallback (`src/ast_obf.js`, `src/packager.js`):**
   - Compresses (`zlib`), S-box substitutes, and SHA-256 CTR XORs all embedded payloads (`_D_M`, `_D_N`, `_D_W`, `_D_F`).
   - Launcher integrity check (`_atBad`) inspects `Function.prototype.toString` on `process.dlopen`, `Function.prototype.toString`, and `WebAssembly.Instance` and mixes `_D_M` + `--key` + `--precheck` digests into `.node`, `.wasm`, and `_D_F`.
   - **`--native-only`** omits `_D_W`, `_D_F`, and all `new Function` / JS fallback loaders completely.

---

## 3. Threat Model: Script Kiddie to Skilled Reverse Engineer

| Attacker Profile | Typical Tools | Hybrid Mode Outcome | `--native-only` (+ `--key` / `--anti-debug`) Outcome |
| :--- | :--- | :--- | :--- |
| **Casual Snooper** | Editor, `grep`, `strings` | **Blocked on user code, helpers & probe strings.** Zero plaintext user strings, numbers, `h_src` helpers, or `-O2`-folded probe strings at rest. | **Blocked.** Same opacity with zero JS/WASM fallback payloads. |
| **Script Kiddie / JS Unpacker** | Prettier, `webcrack`, `synchrony`, `restringer` | **Blocked on `.node` / `.wasm`.** Standard JS AST deobfuscators cannot parse native `.node` or `.wasm` bytecode; WASM bridge imports are randomized and AST-mangled. | **Blocked.** No `new Function` / `eval` / JS VM exists inside the launcher. |
| **Intermediate Analyst** | Extracting `_D_F`/`_Jv`, `Proxy` hooks, mutating `_D_M` | **Unkeyed `_D_F` + `_Jv` exposes bytecode & opcode map; `Proxy`/getter hooks & `_D_M` tampering fail closed (`ERR_JSC_ENV` / wrong KDF).** Without `--key`/`--precheck`, extracting `_D_F` + `buildJsVmSource` reveals `vmImageB64` and the `0..255` opcode mapping. | **Forced into native RE.** `_D_F` and `_D_W` do not exist; `Proxy` wrappers and accessor traps on `process.dlopen`, `WebAssembly.Instance`, `fs`/`crypto`/`zlib`, and `globalThis.Proxy` abort with normalized `ERR_JSC_ENV` before `napi_run_script`. |
| **Skilled Reverse Engineer** | `Ghidra`/`IDA`, `gdb`, `Frida`, `LD_PRELOAD` | **Same as `--native-only` once targeting native, or trivial via `_D_F` when unkeyed.** | **High static cost, raised runtime cost.** Indirect dispatch + flattened MBA states + arithmetic opaque predicates + encrypted `disp_map`/`h_src` + runtime `TracerPid` re-checks raise analysis effort; however, deep libc/kernel hooks (`LD_PRELOAD` before init or kernel-level ptrace masking) and memory dumping remain outside client-side software's control. |

---

## 4. Hardening Controls & Known Scope Boundaries

1. **JS-Host & N-API Hook Guards (`AUDIT-01` Implemented):**
   - Bootstrap-captured `util.types.isProxy`, `Object.getOwnPropertyDescriptor`, `Object.getPrototypeOf`, and `Function.prototype.toString` inspect descriptors (failing closed without triggering getters) and reject same-realm or cross-realm `Proxy` wrappers on `process.dlopen`, `WebAssembly.Instance`, `fs`, `crypto`, `zlib`, `Function.prototype.toString`, and `globalThis.Proxy` before `napi_run_script`, normalizing failures to `ERR_JSC_ENV` (with optional `--debug-telemetry` + `JSCLOAK_DEBUG=1` gated logging).
   - Native `vm_bootstrap` also verifies `Object.getOwnPropertyDescriptor(globalThis, "Proxy")` has no accessor traps and native stringification immediately prior to `napi_run_script`.
2. **Unkeyed Hybrid Exposure (`_D_F` + `_Jv`):**
   - When `--key` / `--precheck` is omitted in Hybrid mode, `_K_F` and `_I_F` ship inside the bundle alongside `buildJsVmSource` (`_Jv`), enabling offline extraction of both `vmImageB64` and the shuffled opcode byte mapping. Always use `--native-only` (and/or `--key`) when you cannot afford JS fallback exposure.
3. **`--anti-debug` Probe Encoding & Post-Init Tracer Checks (`AUDIT-02` Implemented):**
   - Probe strings (`"LD_PRELOAD"`, `"/proc/self/status"`, `"TracerPid:"`, `"r"`, `"DYLD_INSERT_LIBRARIES"`) are rolling-key XOR encoded, decoded through `volatile` memory/anchor barriers under `-O2`, and wiped immediately via `jsc_memzero`.
   - `jsc_runtime_tracer_check` runs both at KDF bootstrap (`jsc_env_probe`) and periodically across jittered VM call/opcode strides inside native `vm_exec` (`jsc_ad_tick_check`), tolerating one transient miss before poisoning state and throwing `ERR_JSC_ENV`. Note: `--anti-debug` remains user-space (`getenv`/`/proc/self/status`/`sysctl`/`IsDebuggerPresent`); kernel-level stealth tracers are outside client-side scope.
4. **Compiler-Resistant Opaque Predicates & Proof Wiping (`AUDIT-04` Implemented):**
   - `emitOpaquePred` uses modular quadratic non-residue and factorial congruence identities (`mod 4`, `p ≡ 3 mod 4`, Legendre non-residues, and `x*(x+1)*(x+2) mod 6`) without bit-0 OR patterns, verified un-folded under Clang `-O2 -emit-llvm`.
   - `jsc_memzero` uses `explicit_bzero` (glibc/BSD), `SecureZeroMemory` (Windows), `memset_s`, or a memory-clobber barrier, invoked via `JSC_INIT_RET` on every `vm_init_call` exit path and on `vm_cleanup`.
5. **Lifecycle, Spec Fidelity & `--selective` Partial-VM Contract (Phases 1–2 Implemented):**
   - **Temporary `.node` Cleanup:** Staging uses `0o700` `mkdtempSync` + `0o600`/`wx` exclusive creation and immediately unlinks the temp file and directory after `process.dlopen` on POSIX (retaining an exception-safe `exit` fallback if immediate unlink fails or on Windows).
   - **Single-Flight Init & Handle Reclamation:** `_addon.exports` enforces an atomic `UNINIT -> IN_PROGRESS -> READY` state machine (`ERR_JSC_REENTRY` on re-entrant init), and native `EnvFrame`/`ClosureCtx` plus `.wasm` `_vals` slots are reclaimed deterministically via N-API finalizers and `FinalizationRegistry`.
   - **Runtime Semantics Parity:** `SET_GLOBAL` encodes strict-mode state per instruction (throwing `ReferenceError` on undeclared writes and `TypeError` on read-only globals while keeping sloppy `Reflect.set`), and native `.node` `JSC_OP_POW` enforces ECMAScript `1 ** ±Infinity === NaN` / `(-1) ** ±Infinity === NaN` rules.
   - **`--selective` Partial-VM Binding Policy (`--target-context`):** Functions referencing `exports`, `module`, `__filename`, `__dirname`, or rewritten `__jsc_req` receive them through an explicit 4th context argument (`GET_CTX`, preserving `arguments`) and fail fast at VM entry with `ReferenceError` if stripped; compiling such functions with `--target-context esm|browser|stripped` fails loudly at build time naming the missing binding(s).
6. **WASM Bridge Boundary:**
   - While `.wasm` hides opcode dispatch, constant decoding, and branches behind `call_indirect`, flattened states, and randomized import names, calls crossing into JS objects still traverse the JS host boundary (`buildWasmBridgeSource`).
7. **Anti-Debug Portability & Key Handling:**
   - Portable integrity checks run across Node, Bun, Linux, Termux, macOS, Windows, and Docker; `--anti-debug` is opt-in so CI/containers/debuggers are not broken unexpectedly.
   - When using `--key <secret>` (read at runtime from `JSCLOAK_KEY` or `--key-env`), never embed the secret inside client config or build scripts distributed to untrusted users.
