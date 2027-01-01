# JSCloak Security Model

This document defines the security boundary, runtime backends, hardening mechanisms, cryptographic behavior, and verified test scope in JSCloak. JSCloak is a build-time obfuscation and locked-packaging tool, not a trusted execution environment.

## 1. Security boundary

**Client-side code protection is not a security boundary.** A user who controls the host machine can inspect, instrument, and patch code or memory inside the process. JSCloak raises the effort needed to read or alter an artifact, but it does not keep client-side code or runtime data secret from the machine owner.

Keep authoritative authorization checks, API secrets, database credentials, and private signing keys on servers you control.

Terms such as *encrypted*, *hidden*, and *protected* refer to specific build transforms and tested artifact layouts. None of them prevent a determined analyst from recovering behavior or plaintext once code unlocks and runs on a host they control.

## 2. Build profiles and backend selection

JSCloak packages two runtime profiles:

| Profile | Native VM | WASM VM | JavaScript VM | Locked crypto provider |
|---|---|---|---|---|
| `native` (default) | Required | Omitted | Omitted | Native Node-API provider |
| `portable` (opt-in) | Included if built | Included unless `--no-wasm` | Included | Freestanding WASM helper |

The `native` profile requires native compilation and native VM execution. If the native `.node` addon is missing, incompatible, or fails initialization, execution stops without falling back to WebAssembly or JavaScript. Builds under `--preset maximum` lock the profile to `native` and lock VM hardening to `intense`.

The `portable` profile favors compatibility across environments:

- **Standard portable builds** package the standard launcher with available native/WASM VM tiers and the JavaScript VM fallback.
- **Locked portable builds** authenticate the envelope first, then probe packaged tiers in order: native `.node`, `.wasm`, then JavaScript VM. Missing or incompatible higher tiers advance to the next packaged tier. Application exceptions raised after tier selection propagate instead of triggering tier switching.
- Setting `JSCLOAK_FORCE_WASM=1` skips `.node`, and `JSCLOAK_FALLBACK=1` runs the JavaScript VM tier. On a client-controlled host, callers control those environment variables.

The obsolete `--native-only` flag returns an error because `native` is the default. Opt into fallback tiers with `--profile portable`.

### Locked-artifact profile

Passing `--key`, `--password`, or `--recipients <file.json>` selects the Minimal Cryptographic Loader path (`src/runtime/minimal_crypto_loader.js` for native, `src/runtime/minimal_crypto_loader_portable.js` for portable).

Locked builds enforce whole-module VM compilation before native or WASM compilation runs:

- Every bundled module, including JSON wrappers, must receive a valid VM entry function.
- Unsupported syntax prints module/function diagnostics and stops the build.
- JSCloak rejects `@cloak-ast`, async generators, `--precheck`, `--selective`, `--vm-only`, and `--skip-vm`.
- Locked builds omit unencrypted AST source fallbacks and the standard self-decrypting launcher.

The selected profile controls the encrypted payload format inside the v1 AEAD envelope:

- **Native profile (`v1` payload, `JSCVMN1\0`):** Stores the manifest and the platform/architecture-bound native `.node` addon.
- **Portable profile (`v2` payload, `JSCVMP2\0`):** Stores the manifest, optional `.node` addon, optional `.wasm` VM module, and required JavaScript VM image.

Portable locked builds embed a freestanding `wasm32` cryptographic helper compiled from the pinned HACL and Monocypher C sources, with zero WASI or host imports. It exports allocation/reset, ChaCha20-Poly1305, Argon2id, HPKE, and X25519 public-key functions over a linear memory starting at 2 MiB and capped at 512 MiB.

Before every helper invocation, the JS adapter (`src/crypto/wasm_provider.js`) budgets aligned inputs and Argon2 workspace against a 508 MiB cap (reserving 4 MiB under the linear-memory ceiling) and rejects Argon2id parameters above 64 MiB memory, 10 passes, 16 lanes, or 256 MiB-passes total work at both JS and C boundaries. The WASM binary links with `--stack-first`, a fixed 1 MiB stack, and mutable `__stack_pointer` / `__heap_base` exports. After each call returns, the adapter zeroes the dedicated 1 MiB stack region and restores `__stack_pointer` inside a `finally` block. Using `--no-wasm` omits the application VM's `.wasm` tier while keeping this crypto helper. Because host JavaScript can inspect WebAssembly linear memory, this isolation covers stack cleanup behavior, not host secrecy.

At runtime, the minimal loader initializes the crypto provider, opens and authenticates the AEAD envelope, parses the inner payload manifest, and selects a packaged VM tier. Authentication failure aborts execution and triggers zero fallback tiers. On POSIX, JSCloak unlinks the staged temporary `.node` file right after `dlopen`; on Windows, where mapped binaries remain locked, cleanup retries on process exit.

### Publisher signatures

`jscloak sign` writes a detached Ed25519 signature sidecar over the streamed SHA-256 digest of the final `.js` bytes. `jscloak verify` checks that digest and signature against one or more out-of-band trusted public keys. Direct `node artifact.js` execution skips verification, so your deployment step must run `verify` using a trusted binary and trusted key store before running the artifact. Detached signatures do not prevent rollback to older signed artifacts or local runtime inspection.

### Credential handling and OS storage

| Mode | Build input | Runtime env var | Validation and encoding |
|---|---|---|---|
| Symmetric key | `--key` (generated 32-byte key printed to stderr) | `JSCLOAK_KEY` (or `--key-env`) | Unpadded base64url, 32 bytes |
| Password | `--password` (`JSCLOAK_BUILD_PASSWORD`) | `JSCLOAK_PASSWORD` | UTF-8, 1 to 1,024 bytes |
| Recipients | `--recipients <file.json>` (1 to 16 public keys) | `JSCLOAK_PRIVATE_KEYS` | JSON array of base64url 32-byte keys, max 4,096 UTF-8 bytes |

The loader treats malformed credential syntax as a separate error class from authentication failures so invalid env values do not masquerade as corrupt files, while wrong keys and tampered ciphertext share the generic unlock failure. In recipient mode, a key-fingerprint match serves as a lookup hint; one failed HPKE open lets later supplied keys still run.

When the environment credential fails or is absent, the loader prompts via the controlling terminal without reading application stdin or echoing to stdout (at most two attempts). After successful unlock, running with `--remember` offers to save the 32-byte DEK in Linux Secret Service (`secret-tool`), Windows Credential Manager, or macOS Keychain. `--forget` removes that entry and exits before VM startup. When an OS credential store is unavailable, JSCloak prints a stderr notice and skips persistence without writing a plaintext file. Any process running under the same user credential policy can access a remembered DEK.

### Provider memory zeroization

JSCloak patches the vendored HACL and Monocypher sources (`vendor/crypto/README.md`) to wipe reviewed stack arrays, intermediate HMAC/HKDF/AEAD/HPKE buffers, HPKE context keys after AEAD completion, and Argon2 workspaces on both success and failure paths (`src/crypto/secure_zero.h`). Native Linux links `explicit_bzero`, Windows calls `SecureZeroMemory`, and other targets use a volatile-store fallback.

The six-job hosted qualification in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150) (`ebd2e113`) and the latest six-job matrix in [run 53208973649](https://github.com/anggiAnand/jscloak/actions/runs/53208973649) (`f698aa3`) verify these paths on Ubuntu 24.04, Windows 2022, and macOS 26 (Node.js 22.x and 24.x). This cleanup does not erase compiler scalar spills, CPU registers, V8/JIT copies, JavaScript immutable strings, swap/crash-dump pages, or decrypted plaintext held in memory after unlock.

### Portable fallback notice

Portable builds warn at build time and when entering the JavaScript VM tier at runtime (`JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` hides the notice without changing the code). In a locked portable build, the loader stores the JavaScript VM image inside the encrypted v2 payload on disk and decrypts it into process memory after unlock.

## 3. Payload transforms and cryptographic limitations

Standard (non-locked) launchers and internal VM wrappers use custom obfuscation transforms rather than authenticated encryption:

- **PRNG (`src/ast_obf.js`):** Uses `xorshift64*` seeded from `crypto.randomBytes(8)` or `--seed`. It is non-cryptographic.
- **Outer launcher wrapper (`src/packager.js`):** Combines deflate compression, shuffled S-box substitution, a SHA-256 counter stream, and reversed Base64, keeping the wrapper key material inside the artifact.
- **VM image wrapper (`src/runtime/vm_hardening.js`):** Uses a custom S-box/feedback transform and a CRC32 header inside `.node`/`.wasm`. CRC32 detects accidental corruption; it does not authenticate payloads.
- **Legacy proof (`--legacy-key-proof` / `--precheck`):** Uses SHA-256 combinations over `JSCLOAK_BUILD_LEGACY_KEY` / `JSCLOAK_LEGACY_KEY` and local precheck results. It is not a password KDF, MAC, or remote attestation. Locked builds reject prechecks and `--legacy-key-proof`.

The generated C SHA-256 helper passed 21 deterministic reference vectors against Node `crypto`.

## 4. Anti-debug policy

Anti-debugging defaults to `off` via `--anti-debug-policy off|observe|enforce` (`--anti-debug` aliases `enforce`).

| Policy | Behavior |
|---|---|
| `off` | Runs no anti-debug probes |
| `observe` | Collects native probes without blocking execution |
| `enforce` | Rejects execution on positive probes or unavailable required probes (`native` profile only) |

`src/runtime/anti_debug.js` checks Linux `TracerPid` and `LD_PRELOAD`, macOS tracer/dylib state, and the Windows `IsDebuggerPresent` API. Portable enforcement returns a build error because WASM and JS tiers lack native OS checks. Detection uses a latched rejection flag decoupled from dispatcher keys so false positives or environment preload variables abort via normal error handling rather than corrupting opcodes. A host owner, kernel debugger, or binary patch can bypass all user-space probes.

## 5. Runtime and VM hardening

The launcher checks selected host globals and descriptors against proxies or tampering before initialization. Inside `.node` and `.wasm`, `src/runtime/vm_hardening.js` applies indirect 256-slot dispatch, MBA-masked state transitions, control-flow flattening, trap handlers, and cloned opcode handlers (`intense`), while `src/vm_compiler.js` permutes the constant pool and fuses constant-pair binary ops into `JSC2` superinstructions. `src/runtime/vm_fallback.js` packs operand specs into a byte table (`_opcodeSchema`) and shuffles `switch` cases, and `src/runtime/loader_obfuscator.js` splits and encodes loader strings.

These layers raise static and casual inspection cost. They do not stop an analyst who patches the loader, binary addon, WASM module, or Node runtime.

## 6. Image validation and resource bounds

`src/vm_image.js` and generated C/WASM validators parse little-endian constant and function records and validate optional v2 magic bytes (`JSC2`) or legacy v1 headers, schema opcodes, record lengths, constant tags, operand bounds, and branch targets before execution starts.

The raw VM image and standard deflated launcher outputs cap at 64 MiB; locked v1 envelopes cap plaintext at 256 MiB. Lifecycle tests verify a 256-frame nested VM invocation cap (`tests/vm-conformance/`). These bounded tests do not establish general memory safety or full ECMAScript parity for unsupported syntax.

## 7. Cross-platform validation

The GitHub Actions matrix in `.github/workflows/ci.yml` tests Ubuntu 24.04, Windows 2022, and macOS 26 on Node.js 22.x and 24.x. Passed runs cover `475015d` ([run 52888822268](https://github.com/anggiAnand/jscloak/actions/runs/52888822268)), `ebd2e113` ([run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150)), and `f698aa3` ([run 53208973649](https://github.com/anggiAnand/jscloak/actions/runs/53208973649)), establishing clean provider builds and regression execution on those exact runners and toolchains. Certain integration fixtures remain OS-scoped, such as Linux `LD_PRELOAD` anti-debug tests.

## 8. Implementation and verification references

- Compilers and image format: `src/native_compiler.js`, `src/runtime/anti_debug.js`, `src/runtime/vm_hardening.js`, `src/vm_image.js`
- Cryptographic providers and locked loaders: `src/crypto/secure_zero.h`, `src/crypto/crypto_provider_wasm.c`, `src/crypto/wasm_provider.js`, `src/runtime/minimal_crypto_loader.js`, `src/runtime/minimal_crypto_loader_portable.js`
- Conformance and security suites: `tests/vm-conformance/phase5.test.cjs`, `tests/crypto/phase5-loader.test.cjs`, `tests/crypto/phase6-eligibility.test.cjs`, `tests/crypto/phase7-runtime-integration.test.cjs`, `tests/crypto/phase9-security.test.cjs`, `tests/crypto/m1-zeroization.test.cjs`
- Specifications and records: [LOCKED_ARTIFACT_FORMAT.md](LOCKED_ARTIFACT_FORMAT.md), [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md), and [CRYPTOGRAPHIC_LOADER_PLAN.md](CRYPTOGRAPHIC_LOADER_PLAN.md)
