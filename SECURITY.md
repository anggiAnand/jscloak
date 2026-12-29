# JSCloak Security Model & Threat Assessment

**Assessment status:** Phases 0–8 completed for the documented synthetic Linux x86_64 / Node.js environment.  
**Evidence:** reports/PHASE5_PROTECTION_ASSESSMENT.md, reports/PHASE6_BUILD_PROFILES.md, reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md, and reports/PHASE8_ANTI_DEBUG_POLICY.md.  
**Scope:** This document describes observed protection properties and their limits. It is not a guarantee against reverse engineering.

---

## 1. Fundamental client-side boundary

JSCloak is an obfuscation and code-analysis-cost tool. **Client-side code protection is not a security boundary.** It is not a trusted execution environment, a secret vault, remote attestation, or a substitute for server-side authorization. Code executing on a machine controlled by its user can ultimately be observed or modified while it runs.

Do not distribute authoritative API credentials, private signing keys, database credentials, payment secrets, or license decisions in client bundles. Move those operations to a server that the client does not control.

The terms *encrypted*, *hidden*, and *protected* describe implementation mechanisms and measured artifact properties. They do not mean that a determined analyst cannot extract or reproduce the relevant information.

## 2. Build profiles and artifact composition

JSCloak now exposes two VM build profiles. The default is **native**; portability must be requested explicitly with **--profile portable**.

| Build profile | Native _D_N | WASM _D_W | JS fallback _D_F | Runtime policy |
|---|---|---|---|---|
| native (default) | Required | Omitted | Omitted | Native backend only. A target mismatch, unavailable addon, requested alternate tier, or native initialization failure stops execution. |
| portable | Included when compiled, unless --no-compile | Included when compiled, unless --no-wasm | Included | The launcher may use another tier when a higher tier is unavailable or absent. Errors after native loading or during WASM decoding/initialization propagate instead of silently downgrading. |

The --no-compile and --no-wasm options are meaningful in the portable profile. The native profile requires a native addon and rejects a build that disables native compilation. Native-profile builds require all modules to be represented in the native VM; syntax or modules that require a JavaScript AST execution path are rejected rather than silently included.

The old --native-only flag has been removed because native-only is now the default. Supplying the old flag produces a migration error; users who need the alternative tiers must opt in with --profile portable.

The --no-vm option remains an AST-only compatibility mode; it is not a VM protection profile.

### Portable-profile warnings

A portable build emits a build-time warning that its JavaScript fallback representation can be extracted from the local artifact. If execution actually enters that JavaScript fallback, the generated launcher writes a runtime warning to stderr. JSCLOAK_SUPPRESS_FALLBACK_WARNING=1 suppresses only the runtime notice; it does not remove the fallback or change the selected backend.

### Fallback boundary

The portable launcher does not treat every backend failure as permission to downgrade:

- A native target mismatch or an unavailable native loader can make the native tier unavailable.
- Once the addon has loaded, an exception from its exported VM initialization or proof checks is propagated.
- Native payload decoding errors are propagated.
- WASM payload decoding and WASM module/VM initialization errors are propagated.
- If a tier is absent, bypassed by the explicit portable runtime selector, or unavailable, the next included tier may be considered.
- If execution reaches the JavaScript VM fallback, a warning is emitted unless explicitly suppressed.

The boundary is based on the launcher's observable loading lifecycle. A failure during process.dlopen before the addon reports a successful load is classified as native-tier unavailability and may permit a portable fallback. This is not a general guarantee that every possible native initialization failure is distinguished from loader failure.

The runtime selector variables JSCLOAK_FORCE_WASM=1 and JSCLOAK_FALLBACK=1 are portable-profile controls. A native-profile artifact omits the requested tiers and rejects attempts to force them.

### Phase 6 evidence

The Phase 6 suite checks native-default payload omission, portable opt-in and warnings, forced native/WASM/JS selection, fallback when higher tiers are unavailable, and failure propagation for corrupted payloads and invalid runtime proof inputs. The test report records the exact local environment and command.

## 3. Launcher payload transformation and observed disclosure

The wrapper payload transform in src/packager.js compresses data, substitutes bytes through an S-box, XORs a SHA-256-derived counter stream, and encodes the result as reversed Base64. The corresponding 32-byte key and inverse substitution table are embedded beside each wrapped payload. The key and S-box are generated by the shared xorshift64* build PRNG, whose state is at most 64 bits; the nominal 32-byte values are not 256 bits of independent cryptographic entropy. The counter stream has no per-payload nonce or authentication tag. Reusing the same explicit build seed reproduces corresponding keys, S-boxes, and streams. This is reversible at-rest obfuscation, not independent cryptographic confidentiality or authenticated encryption.

The native and WASM runtimes use a separate custom feedback/substitution transform for their VM-image envelopes. Their CRC32 field detects accidental corruption; it is not a cryptographic authenticity guarantee. The stored envelope salt is not used as a nonce or in the inspected key derivation; it is distinct from the separate run_salt dispatcher value used by runtime hardening logic. The native/WASM key shares are also generated by the shared non-cryptographic build PRNG and are embedded in the generated runtime. These transformations must not be described as standard encryption or AEAD. Recovering the embedded ELF add-on does not, by itself, mean the VM image has already been decoded, but it does give an analyst the native binary for further static and runtime analysis.

### Phase 7 cryptographic audit

The build PRNG in src/ast_obf.js is xorshift64*, initialized by an 8-byte cryptographic random seed unless --seed is supplied. The xorshift64* generator is not a cryptographically secure PRNG. It is suitable for reproducible obfuscation variation, not cryptographic key generation. All generated wrapper keys, S-boxes, and native/WASM key shares derive from this shared PRNG.

The launcher-side key/precheck hashes and external proof are unkeyed SHA-256 constructions. The external proof is a local initialization-consistency token, not an HMAC, digital signature, or remote attestation. The runtime master key is derived with a custom SHA-256 input construction rather than a standardized KDF. The direct SHA-256 handling of --key and --precheck-expected has no password-hardening salt or work factor; do not use low-entropy human passwords as though this were a password KDF. Runtime values remain visible to the client process.

The generated C SHA-256 implementation was compared with Node.js crypto for 21 deterministic vectors, including padding boundaries and the 72-byte master-key input; all matched. This is narrow implementation evidence, not certification of the surrounding custom transforms. See reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md.

Phase 5 assessed the prior hybrid artifact, which corresponds to the current portable profile's three-tier composition. The synthetic marker fixture used a distinctive string, number, property name, and function name. The inspected Linux ELF exposed two defined dynamic Node-API symbols: napi_register_module_v1 and node_api_module_get_api_version_v1.

| Artifact / technique | Observation | What it establishes |
|---|---|---|
| Portable launcher plaintext scan | The four test markers were not present as literal plaintext | These exact marker strings were not found by a direct source substring scan |
| Portable, unkeyed _D_F | Launcher-contained key and inverse table decrypted the fallback payload; the VM image and opcode-name table were recoverable | Portable output exposes recoverable VM bytecode and constant-pool structure to straightforward local extraction |
| Recovered fallback image | The synthetic string, number, and property markers were present in VM constants | Plaintext scanning alone understated disclosure; transformed constants remained recoverable |
| Decrypted native payload | _D_N decrypted to an ELF shared object; dynamic symbols, sections, and dependencies were inspectable | Native payload is extractable from the launcher; it is not an opaque blob beyond analysis |
| Native ELF strings scan | The synthetic source markers were not found as plaintext in the tested ELF | A simple strings scan did not reveal these exact markers; this does not establish non-recoverability |
| Native-profile output | No _D_W, _D_F, WASM bridge, or generated JS VM interpreter loader was present; native ELF remained extractable | Native profile removes the JS/WASM fallback surfaces, not the possibility of native binary analysis |

A keyed portable bundle changes the derivation used for the fallback payload. It does not transform a client-controlled process into a trusted environment. The executing program and other code in the same process can inspect the process environment and runtime state.

## 4. Runtime key and precheck semantics

These options have different build-time and runtime roles:

- **--key <secret> is a build-time input.** The CLI receives it in its argument list and derives a SHA-256 proof component from it. The raw value was not found as plaintext in the synthetic generated artifacts inspected in Phase 5. However, command-line arguments may be visible to local process inspection, shell history, CI logs, or build tooling. Avoid using a production master secret as this value.
- **--key-env <name> selects the runtime environment variable name** (default JSCLOAK_KEY). The expected runtime value is read from process.env and contributes to proof/key derivation. The synthetic tests showed that missing or incorrect values fail initialization on native, WASM, and fallback paths.
- **--precheck <file> or an inline precheck embeds its implementation in the generated launcher in transformed form.** The precheck executes locally; its result is hashed and bound to the expected build-time value supplied with --precheck-expected. The expected value was not found as plaintext in the synthetic artifacts tested. This is a local gating condition, not remote attestation: an analyst who controls the client can inspect or alter the process and the precheck execution.
- **Runtime process visibility remains.** The synthetic VM program could read the configured runtime key from process.env while executing. Code in the same process can therefore access that value; operating-system-level process inspection may expose it as well.

A successful key/precheck test establishes that the tested inputs were required by the tested builds. The SHA-256 prefix hashes are not password KDFs and the combined external proof is not a MAC or signature. They do not establish that the key remains secret after it is supplied to an untrusted client process. See the Phase 7 audit for the full derivation trace and design recommendations.

## 5. Anti-debug detection and policy

Anti-debugging is opt-in. The default policy is **off**. The CLI accepts `--anti-debug-policy off|observe|enforce`; the legacy `--anti-debug` flag remains an alias for `enforce` on native-profile builds.

| Policy | Behaviour |
|---|---|
| `off` | Probes are not emitted or run. This is the default for native and portable profiles. |
| `observe` | Native probes run at bootstrap and at periodic VM checkpoints. Signals are retained but never block execution. Structured diagnostics are opt-in through `JSCLOAK_AD_DIAGNOSTICS=1`. |
| `enforce` | Available only in the native build profile. A signal or unavailable probe rejects initialization or execution through the generic `E0` path. |

Detector results distinguish `clear`, `signal`, and `unavailable`, with separate signal and unavailable flags. A failed or unsupported probe is not treated as a clean environment. In `enforce`, both a positive signal and an unavailable probe fail closed. This can reject environments where the required OS observation cannot be made; use `observe` to assess compatibility before enforcement.

The native detector currently observes:

- Linux/Android: `/proc/self/status` `TracerPid` and presence of `LD_PRELOAD`.
- macOS: the process tracing flag and presence of `DYLD_INSERT_LIBRARIES`.
- Windows: `IsDebuggerPresent`.

The environment-variable checks indicate instrumentation/preload presence, not malicious intent and not necessarily debugger attachment. In particular, a benign `LD_PRELOAD` library is classified as an instrumentation signal. It is not proof that the library is malicious.

**Portable-profile boundary:** `enforce` is rejected at build time for portable artifacts because WASM and JavaScript fallback do not run the native OS probes. Portable `observe` is allowed only when the native tier is included; the build warns that forced WASM/JavaScript execution is not observed, and those paths emit a runtime notice. This is a tier-scoped observation policy, not whole-artifact enforcement.

The detector is now separate from policy evaluation. It records observations without mutating dispatcher state or key material. Environment probe results are no longer part of the 72-byte VM master-key derivation input; its final four bytes are fixed to zero in the native build/runtime contract. Enforcement uses a latched rejection through the ordinary `E0` path rather than deliberately changing `disp_xor` or `run_salt`.

These are user-space observations, not a barrier against kernel-level tracing, process memory inspection, API hooking, a modified runtime, or a device owner who can patch the artifact. Only Linux x86_64 with Node.js was runtime-tested in Phase 8. The macOS and Windows branches were source-inspected but not runtime-validated. Phase 9 owns cross-platform CI; do not infer platform parity from conditional compilation branches.

## 6. Runtime hardening controls and boundaries

### 6.1 Launcher and host API checks

The launcher captures selected host functions and checks descriptors, proxy status, and native stringification for relevant APIs before loading/running the VM. These checks make some simple same-process monkey-patching attempts detectable. They do not provide a complete integrity guarantee against a process owner who can patch the launcher, native module, Node runtime, or operating system.

### 6.2 Native VM dispatcher

The native runtime has indirect dispatch, shuffled opcode mappings, flattened control flow, decoy/trap handlers, opaque predicates, and transformed helper material. These are reverse-engineering cost mechanisms. Their presence does not establish a quantitative reversing-time increase or resistance to every static/dynamic analysis technique.

### 6.3 WebAssembly bridge

The WASM VM moves dispatch and bytecode handling into a WebAssembly module, but host object and function access still crosses the JavaScript bridge. WebAssembly is not an enclave; imports and runtime state remain observable to the surrounding process.

### 6.4 Lifecycle and execution boundaries

Phases 1–4 add evidence for tested VM semantics, backend parity, malformed-image rejection, bounded decompression, selected lifecycle cleanup paths, and a 256-active-invocation limit. Those tests cover their specified fixtures and host environment. They do not establish full ECMAScript conformance, general memory safety, arbitrary resource limits, or absence of all lifecycle defects.

## 7. VM image integrity and diagnostics

The raw VM image is a little-endian record stream, not a self-describing file container: it has no independent magic number or version field. It contains a constant-pool count and tagged constants, followed by a function count and length-prefixed function/code records. The native, WASM, and JavaScript fallback readers validate counts, record boundaries, constant tags, instruction widths, operand references, and branch destinations before dispatch. The raw image is capped at 64 MiB; the launcher also caps decompressed payload output at 64 MiB. See reports/VM_IMAGE_FORMAT.md.

The native/WASM envelope checks a per-build magic value, raw length, and CRC32. CRC32 is a corruption check, not a cryptographic authenticity guarantee. The payload transform and proof-derived key path are not a standard AEAD construction. A determined analyst with control of the client process can patch checks or inspect runtime state.

**Default diagnostics:** JSCloak infrastructure failures expose a generic opaque code/message (E0) in the tested default paths. This reduces JSCloak-specific diagnostic detail; it does not hide platform loader messages, general runtime behaviour, side channels, memory inspection, or external instrumentation.

## 8. Evidence and reassessment

Phase 5 dispositions: **PROTECT-01** artifact composition; **PROTECT-02** static disclosure; **PROTECT-03** key/precheck handling; **PROTECT-04** seeded variation; **PROTECT-05** original anti-debug scope and false positives; **PROTECT-06** claim-to-evidence review. These historical observations are documented in reports/PHASE5_PROTECTION_ASSESSMENT.md. Phase 6 changed the build-profile default and fallback error policy. Phase 8 subsequently separated detection, policy, key derivation, and enforcement; see reports/PHASE8_ANTI_DEBUG_POLICY.md.

- reports/PHASE2_BACKEND_PARITY.md — positive backend identity, negative controls, and a bounded semantic parity matrix.
- reports/PHASE3_IMAGE_INTEGRITY.md and reports/VM_IMAGE_FORMAT.md — image format, validation, decompression bounds, and diagnostic opacity.
- reports/PHASE4_RUNTIME_LIFECYCLE.md — nested entry, recursion boundary, unwind, closure churn, and sanitizer observations.
- reports/PHASE5_PROTECTION_ASSESSMENT.md — original artifact-composition, static-disclosure, key/precheck, seeded-variation, and anti-debug evidence (before Stage 6 fallback-policy changes).
- reports/PHASE6_BUILD_PROFILES.md — default profile, portable opt-in, warning behaviour, tier availability, and fail-closed regression tests.
- reports/PHASE7_CRYPTOGRAPHIC_AUDIT.md — key generation, custom transforms, runtime proof, integrity classification, and SHA-256 reference checks.
- reports/PHASE8_ANTI_DEBUG_POLICY.md — detector result model, independent policy modes, KDF decoupling, tier scope, and periodic enforcement tests.
- reports/PHASE9_CROSS_PLATFORM_CI.md — cross-platform CI configuration and its current evidence boundary. The Linux test suite has been rerun; macOS and Windows results are pending hosted execution and are not claimed as validated.

The assessments used synthetic fixtures on Linux x86_64 with Node.js v26.14.0 and locally available toolchains. They did not evaluate a real adversary, production application, production credentials, or every supported platform. The reports distinguish direct observations from source-level inspection and untested assumptions.

**Operational conclusion:** The default native profile removes the WASM and JavaScript VM fallback representations and fails rather than selecting omitted tiers. The explicitly requested portable profile includes a recoverable JavaScript VM representation and emits build/runtime warnings accordingly. Portable fallback is limited to unavailable or absent higher tiers; payload decoding and post-load VM/proof failures propagate. The native binary remains extractable and client-side code remains observable to a sufficiently capable machine owner. Use server-side controls for anything that must remain secret or authoritative.
