# JSCloak: Encrypted VM Payload and Minimal Cryptographic Loader

**Document type:** Implementation plan and architectural decision record  
**Status:** Phases 0–9 are complete. The integrated M1/provider-zeroization and native-loader correction revision `ebd2e113` passed the full six-job Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 hosted matrix in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150). The final local suite passed 146/146 on Arch Linux / Node 26.14.0; the Phase 5 locked-loader suite passed 3/3. Phase 10 source review and documentation cross-check are complete; final PR checks and merge to `main` are the remaining closeout steps.
**Work branch:** experimental/crypto-loader  
**Plan location:** Repository root  
**Stable baseline:** b1b92a1 (origin/testing and origin/main at plan creation)  
**Last updated:** 2026-12-31

> This document plans an optional encrypted-payload capability for JSCloak. It does not authorize or describe a general-purpose vault manager, commercial licensing service, or remote authorization system.

## Execution record — 2026-12-30

- **Phase 0 — Complete.** The experimental branch was created from `origin/testing` at `b1b92a1`, pushed, and verified independently from `main` and `testing`. The CI baseline and the macOS runner-capacity limitation are recorded below.
- **Phase 1 — Complete.** Repository, fallback, legacy CLI, compiler-eligibility, profile, and local toolchain audit is documented in [`CRYPTOGRAPHIC_LOADER_AUDIT.md`](CRYPTOGRAPHIC_LOADER_AUDIT.md). No source behavior was changed.
- **Phase 2 — Provider evidence recorded; implementation risk accepted.** The HACL/Monocypher candidate passed the recorded native/WASM vector spike. HACL's HPKE API is experimental; this risk is accepted and isolated behind an adapter rather than used to gate Phase 4. Cross-platform qualification remains follow-up work. See [CRYPTOGRAPHIC_LOADER_PROVIDER_SPIKE.md](CRYPTOGRAPHIC_LOADER_PROVIDER_SPIKE.md).
- **Phase 3 — Complete.** The v1 envelope, canonical serializer/parser, authenticated context, format specification, golden header, and malformed-input tests are implemented. See [CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md](docs/CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md).
- **Phase 4 — Complete as a cryptographic foundation.** Native Node-API C adapter, payload AEAD, symmetric/password/recipient key envelopes, generated recovery-key API, provider pinning, and all-mode round-trip/vector tests are implemented. The native addon exports only the two Node-API registration symbols.
- **Phase 5 — Implemented and hosted-qualified.** Dedicated minimal loader, locked payload framing, explicit packager selector, CLI modes for key/password/recipients, authenticated native VM handoff, and static/runtime tests are implemented. The old proof-only behavior is explicitly isolated behind `--legacy-key-proof`; hosted Ubuntu/Windows Node 22/24 qualification passed as recorded below.
- **Verification:** `npm test` passed **86/86** on the Arch Linux x86_64 development machine with Node 26.14.0 after Phase 5 integration. The focused Phase 5 loader suite passed **3/3**; legacy Phase 5/6 conformance checks passed after migration to the explicit legacy flag. A dedicated Ubuntu/Windows Node 22/24 GitHub Actions run remains pending; macOS is deliberately excluded from that run.
- **Phase 5 — Hosted CI qualified.** The final Phase 5 commit fe30afc passed the full Ubuntu 24.04 / Node 22 and 24 suites (86/86 each), and Windows 2022 / Node 22 and 24 (84 passed, 2 Linux-only anti-debug tests skipped on each). The Windows provider build initially exposed an omitted HACL Karamel header closure and then unused SHA-1/BLAKE2 HMAC/HKDF references. Both were corrected by explicitly vendoring four required headers and compiling the unchanged pinned SHA-256-only HMAC/HKDF source bodies. CI run 52765600955 passed 4/4. An opt-in macOS 26 / Node 22/24 CI lane was added separately. Its first run exposed that Homebrew distributes LLD separately from LLVM 20; the workflow now installs lld@20 explicitly. The corrected Phase 5 qualification run 52770420751 is queued on commit 3bf3a3f, whose changes since the Phase 5 source commit are workflow-only.
- **Phase 6 — Strict locked-build compiler integration implemented.** Locked builds now request strict whole-module compilation directly from the VM compiler. The compiler records unsupported AST constructs and source locations, returns structured per-module eligibility results, and never enters the partial JavaScript rewrite path in strict mode. The packager gate verifies every bundled module has a valid VM entry recorded in the VM image and rejects residual executable source before native compilation or artifact emission. Imported JavaScript and JSON modules are covered. Locked --selective, --vm-only, --skip-vm, @cloak-ast, async generators, and prechecks are rejected; ordinary non-locked selective mode is unchanged. New tests cover fully eligible multi-module projects and ineligible entry/imported modules.
- **Phase 6 verification:** the focused Phase 5/6 locked-loader suite passed 7/7. Full npm test passed **90/90, 0 failed, 0 skipped** on the Arch Linux x86_64 development machine with Node 26.14.0. Hosted run `52770916268` subsequently passed Ubuntu 24.04 and Windows 2022 on Node 22.x/24.x (4/4 required jobs).
- **Phase 7 — Runtime integration complete.** Portable locked v2 payloads, freestanding WASM cryptographic helper, native/WASM/JavaScript runtime selection, password/recipient unlocking, and authentication-before-VM initialization are implemented. Hosted run `52778433186` passed the required Ubuntu 24.04 and Windows 2022 jobs on Node 22.x and 24.x (4/4); the optional macOS lane was intentionally skipped.
- **Phase 7.2 — H1–H3 hardening complete locally.** The WASM provider now derives all operation lengths from normalized typed-array copies and validates each C pointer span against its specific active allocation. `secure_zero.h` uses platform/feature-aware selection, including an Apple and old-glibc volatile fallback. Native and WASM VM stack/try-stack allocators now check overflow and allocation failure, preserve prior allocations on failed growth, bound argument counts, and propagate failures rather than dereferencing null pointers. The three regression tests in `tests/crypto/phase7-hardening.test.cjs` pass; the Phase 7.2 full local suite passed 100/100 on Arch Linux x86_64 / Node 26.14.0. Cross-platform test-harness fixes are incorporated in Phase 7.3.

## Execution record — 2026-12-31

- **Phase 7.4 — Remaining intermediate audit findings implemented locally.** Recipient iteration, portable WASM helper caching/atomic publication, typed credential errors, JSON/ESM lowering, portable cloak marker/replacement safety/fallback warning, BigInt bootstrap failure handling, native `Uint8Array` support, crypto-provider linker flags and custom WASM linker discovery, and credential-size/diagnostic cleanup are covered by regression tests. M1 (HACL stack temporaries and WASM shadow stack) remains explicitly unproven and open; no unsafe broad stack wipe was added.
- **Phase 7.4 verification:** focused intermediate suite passed **11/11**; targeted native BigInt bootstrap-failure regression passed **1/1**; full `npm test` passed **112/112, 0 failed, 0 skipped, 0 TODO** on Arch Linux x86_64 / Node 26.14.0. The native crypto addon exports only `napi_register_module_v1` and `node_api_module_get_api_version_v1`. The six-job Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 hosted qualification is pending.
- **CI qualification trigger:** pushes to `experimental/crypto-loader` now automatically run the six-job Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 matrix. The existing `workflow_dispatch` macOS opt-in remains available for other branches.
- **Initial six-job run `52805220960`:** Ubuntu 24.04 / Node 22 and 24 and macOS 26 / Node 24 passed. Both Windows jobs built the native and WASM providers successfully and completed 109 tests with two Linux-only skips; their sole failure was the new L5 test asserting a POSIX `:` PATH separator on Windows, where Node correctly uses `;`. The regression now compares against `path.delimiter`; the focused Phase 7.4 suite passes 11/11 after this correction. macOS / Node 22 was still queued when this record was updated. Hosted qualification remains pending until the corrected commit's six jobs complete.
- **Remaining implementation boundary:** Interactive TTY credential handling, bounded retries, and remember/forget OS credential storage (Phase 8) remain outstanding.
- **Post-Phase 7.4 envelope bound follow-up — implemented locally.** `toEnvelopeBuffer` now checks the intrinsic typed-array byte length against both the minimum envelope size and the maximum accepted size before creating a Buffer view or copying a non-Buffer `Uint8Array`. The prior oversized-view test used a subclass getter and did not exercise the intrinsic length; it was replaced with a genuine typed-array regression that verifies no `Buffer.from` wrapping/copy occurs on rejection. Focused Phase 3/4 tests passed 18/18; the full local suite passed 112/112, 0 failed, 0 skipped, 0 TODO on Arch Linux x86_64 / Node 26.14.0.
- **M1 layout audit — initial assessment before the 2026-12-31 implementation.** Inspection of the local Clang/LLD 23.1.5 WASM provider build (1 MiB configured stack) with temporary linker-symbol exports reported `__stack_pointer = 0x100000` and `__data_end = __heap_base = 0x100100`, with 2 MiB initial linear memory. At that point the layout evidence alone did not justify relying on an unbounded `w_reset()` wipe or assuming the same layout across CI linker versions, so no stack wipe had yet been added. The subsequent M1 implementation explicitly exports and validates `__heap_base`, verifies the no-import contract, and wipes only the fixed stack-first 1 MiB region after the exported call returns. HPKE `ctx_key`, `ctx_nonce`, and `ctx_exporter` remain live until `sealBase`/`openBase` finish their AEAD operation; the later implementation clears them at that lifetime boundary. Current evidence and residual caveats are recorded in the 2026-12-31 M1 execution record below.

- **Phase 8 — Credential UX, remember/forget, and cleanup implemented locally.** Both minimal loader profiles now resolve credentials through one shared flow: mode-specific environment credentials are removed from process.env before application execution; JSCLOAK_KEY and custom --key-env remain supported; absent credentials use hidden input through the controlling terminal rather than stdin/stdout; the prompt shows a public bundle fingerprint and mode-specific format hint; wrong credentials receive at most two interactive retries and collapse to the generic unlock error. --remember asks after successful authentication and stores only the 32-byte DEK; --forget deletes the bundle-specific entry and exits before VM loading. Linux uses Secret Service via secret-tool with the credential transported over stdin; Windows uses Credential Manager; macOS uses Keychain with a device-only accessibility class. Missing OS credential storage never falls back to a file and does not block use of the credential already acquired. Accessible credential/DEK buffers are cleared on cleanup paths. No keyfile, stdin credential transport, arbitrary fd, or --unlock mode was added.
- **Phase 8 verification:** 14 focused credential UX tests passed, including bounded retries, generic authentication failure, environment cleanup, DEK-copy ownership, TTY raw-mode restoration on success/overlength/Ctrl-C, Linux Secret Service transport/no-file-fallback, cross-platform store adapter contract, piped application stdin/stdout preservation, and --forget exiting before application execution. Focused Phase 5/7 loader/runtime and Phase 7.4 intermediate groups passed (21/21 and 11/11 respectively). Full npm test passed **126/126, 0 failed, 0 skipped, 0 TODO** on Arch Linux x86_64 / Node 26.14.0. The Linux native provider was rebuilt successfully; the Windows credential-store C branch also compiled locally to an x86-64 COFF object with MinGW. At this Phase 8 checkpoint the six-job Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 hosted matrix was still pending; that historical gate was subsequently satisfied by the integrated final-diff run 52927751150.

- **Phase 9 — Security testing and runtime hardening implemented locally.** Added the Phase 9 security regression suite at tests/crypto/phase9-security.test.cjs and registered it in the repository test entrypoint. The suite includes deterministic mutation corpora for the envelope, locked payload manifest, and VM image; native/WASM AEAD and HPKE differential tests; KDF preflight checks; authentication-before-side-effect checks; output-copy and plaintext cleanup fault injection; serializer-width/manifest invariants; and TTY/runtime cleanup regressions.
- **Phase 9 — Confirmed VM boundary defects fixed.** Operand-stack underflow checks now run in native handler dispatch, native baseline dispatch, WASM handler dispatch, WASM baseline dispatch, and the JavaScript fallback. The regression corpus exercises every stack-consuming opcode against native and WASM in both vmHardening off and standard modes, plus the fallback. Up-level lexical accesses now reject missing parent frames and out-of-range parent slots consistently across tiers. This work protects the VM execution operand stack; it is not the HACL/WASM provider-stack zeroization work tracked by M1.
- **Phase 9 — Parser, format, and cleanup hardening.** The VM image parser now uses intrinsic typed-array dimensions, rejects oversized byte views before copying, and parses from a stable snapshot. The serializer rejects invalid constant tags/types, unsupported numeric widths, invalid function dimensions, and images over the format limit rather than silently truncating fields. Locked manifest module/function identifiers are bounded to their encoded widths. UTF-8 leading U+FEFF is preserved across VM, WASM, and AST constant decoding. Crypto open paths validate provider plaintext lengths and wipe untransferred plaintext; WASM provider outputs are wiped on copy/reset failure, and input policy limits are enforced before copying. The portable fallback clears the original decrypted VM image after building its own parser snapshot and clears packaged runtime buffers after tier selection, including incompatible tiers.
- **Phase 9 verification:** the dedicated security suite contains 17 tests. Its deterministic parser mutation corpus performs 8,000 envelope, 8,000 locked-payload, and 5,000 VM-image mutations; cryptographic differential coverage includes 128 AEAD cases and 32 HPKE cases. The focused Phase 3/VM + Phase 9 run passed 22/22; the Phase 7 runtime + Phase 8 credential UX + Phase 9 integration run passed 38/38. Full npm test passed 143/143, 0 failed, 0 skipped, 0 TODO on Arch Linux x86_64 / Node 26.14.0. The final portable-loader cleanup adjustment was subsequently rechecked in the 38-test integration run. Clang static analysis completed without findings in src/crypto/provider_napi.c and src/crypto/crypto_provider_wasm.c; JavaScript syntax and git diff --check passed. A temporary-lockfile npm audit reported zero advisories; the package declares no runtime dependencies.
- **Initial Phase 9 hosted qualification boundary — superseded by the final run below:** GitHub Actions run `52870016417` was for pre-Phase-9 commit `33fbc1e...`, not the new Phase 9 diff. It provided partial baseline platform evidence only. A subsequent final-diff matrix on the CRLF-corrected Phase 9 revision `475015d` passed all six Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 jobs in run `52888822268`, as recorded immediately below. Do not use the earlier run as Phase 9 qualification evidence.
- **Residual limitations recorded at Phase 9 closure:** the mutational parser harness is deterministic and seeded, not a coverage-guided libFuzzer/AFL campaign. Complete upstream HACL/Monocypher suites and HPKE mode/sequence progression still require separate qualification. At that Phase 9 checkpoint, M1 remained unimplemented and open; its subsequent local source/stack cleanup work and the remaining hosted gate are recorded below.

- **Phase 10 boundary at Phase 9 closure:** user-facing and maintainer documentation, final experimental review, and merge readiness remained outstanding. Documentation has since been drafted locally; complete cross-check and M1 CI remain open.

- **Phase 9 final hosted qualification — complete.** The Windows failures on the first Phase 9 run were caused by an LF-only source-regex assertion in the test harness; the generated native/WASM runtime tests had passed. The assertion now accepts both LF and CRLF. Corrected commit `475015dbdd61071c9009ffbc85f606477d2f59099339451b72cc1e293f0e6495` passed all six required GitHub Actions jobs in [run 52888822268](https://github.com/anggiAnand/jscloak/actions/runs/52888822268): Ubuntu 24.04, Windows 2022, and macOS 26 on Node.js 22.x and 24.x. Phase 9 is hosted-qualified for that exact commit and is closed.
- **M1 — source-level cleanup implemented and hosted-qualified.** Added reviewed secure-zero calls to the selected HACL SHA-256, SHA-256 HMAC/HKDF, X25519/Curve25519, ChaCha20, ChaCha20-Poly1305/Poly1305, and HPKE paths. Cleanup includes invalid-DH exits, standalone SHA-256 and Poly1305 streaming APIs, owned streaming state on free, copied digest states, Monocypher Argon2's indexing block, and provider-owned Argon2 workspaces. HPKE `ctx_key`, `ctx_nonce`, and `ctx_exporter` are kept alive through AEAD and cleared only after their last use, including failure paths. No wipe is performed over a live C frame. The final six-job hosted qualification is run 52927751150.
- **M1 — bounded WASM stack cleanup implemented locally.** The crypto-only helper is linked `--stack-first` with a fixed 1 MiB stack and exports mutable `__stack_pointer`. The actual local module has no imports; the adapter validates the initial stack-pointer contract and exported `__heap_base` (strictly above 1 MiB), calls `w_reset()`, then wipes exactly `[0, 1 MiB)` and restores the stack pointer in nested `finally` cleanup after each exported operation. The linker places the data/heap region above the stack and the adapter enforces that boundary at runtime. This is a post-return provider-stack wipe, not a live-frame sweep and not an isolation boundary from host JavaScript. The M1 regression validates stack pointer, heap-base separation, zeroed stack bytes, and no imports on the actual built module.
- **M1 verification — hosted-qualified on the integrated branch revision.** Both native and WASM providers rebuild successfully. `tests/crypto/m1-zeroization.test.cjs` passes **3/3**; it checks source cleanup anchors, the actual WASM no-import/stack contract after X25519, AEAD, Argon2id, and HPKE success/authentication-failure paths, and bidirectional native↔WASM HPKE interoperability for five non-empty payload sizes. The complete repository suite passed **146/146, 0 failed, 0 skipped, 0 TODO** on Arch Linux x86_64 / Node 26.14.0. Clang static analysis completed with no diagnostics for ten patched/native provider translation units and the freestanding `crypto_provider_wasm.c`; nine patched HACL/Monocypher units also compiled to Windows x64 COFF objects with MinGW (compile sanity only). The final integrated revision `ebd2e113` passed all six hosted jobs in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150): Ubuntu 24.04, Windows 2022, and macOS 26 on Node.js 22.x and 24.x. This qualifies the tested provider build and regression matrix, not general process-memory erasure.
- **M1 residual boundary — retained limitation, not a merge blocker.** Native scalar temporaries, compiler-generated spills, CPU registers, runtime/JIT copies, immutable host strings, swap/crash-dump copies, and plaintext after successful decryption cannot be proven erased by these source changes. No native process-stack scan or live-frame wipe is attempted. The Argon2 workspace and selected explicit array/state lifetimes are cleared, but this is not a proof of whole-process memory erasure. A trap-specific synthetic WASM fixture and broader upstream HACL/Monocypher conformance suites remain additional assurance opportunities; they are not claimed as completed.
- **Phase 10 documentation and review — complete.** README, SECURITY, DEVELOPMENT_ROADMAP, the locked-artifact and envelope specifications, and vendor provenance notes describe the implemented credential modes, TTY behaviour, remember/forget storage, locked-profile distinctions, format and compatibility boundaries, M1 implementation and residual limitations. The source/test diff was reviewed; the final six-job push workflow passed on the integrated source revision. A separate native-loader regression verifies that a valid authenticated portable-v2 payload is rejected by the native-only loader with a generic error before native target dereference and with parsed payload buffers cleared.

## 1. Executive summary

JSCloak provides an optional cryptographic packaging path that encrypts its serialized VM payload and emits a dedicated **Minimal Cryptographic Loader**. The loader obtains a credential, recovers the payload encryption key, authenticates and decrypts the complete locked payload, and only then parses the payload manifest and initializes an allowed VM tier. The integrated source revision is hosted-qualified across Ubuntu, Windows, and macOS on Node 22/24; M1's bounded cleanup improvements and their residual limits are recorded above.

The feature is deliberately narrower than a full vault mechanism. Its responsibilities are limited to:

1. Protecting the serialized VM payload at rest in the packaged artifact.
2. Obtaining the credential needed to recover the payload key.
3. Authenticating the complete encrypted payload before execution.
4. Handing authenticated plaintext to an allowed VM runtime.
5. Providing minimal local usability features: environment-variable input, an interactive terminal prompt, optional OS-backed remembering, forgetting, generic authentication errors, bounded retries, and best-effort memory cleanup.

The implemented construction uses **ChaCha20-Poly1305** for payload and DEK wrapping, **Argon2id** for password-derived wrapping keys, and **RFC 9180 HPKE Base mode** with X25519/HKDF-SHA256/ChaCha20-Poly1305 for recipient wrapping. The selected HACL HPKE API is still documented upstream as experimental, so the dependency status remains an explicit accepted risk.

A fresh random 256-bit Data Encryption Key (DEK) is generated per protected artifact. The DEK encrypts the locked payload; the selected user credential protects or recovers that DEK. Payload encryption is therefore independent of whether the user chooses a generated recovery key, a passphrase, or recipient public keys.

Every locked build uses a dedicated minimal loader template rather than the normal self-decrypting launcher. The locked artifact excludes embedded outer metadata keys, the ordinary outer metadata decryption machinery, and AST fallback. Locked builds are **strict VM-only**: any executable source content that remains outside the VM causes a clear build failure before artifact emission.

## 2. Scope and non-goals

### 2.1 In scope

- Optional encrypted VM payload packaging.
- A versioned binary envelope with authenticated metadata.
- Fresh per-build DEK generation.
- Symmetric high-entropy key mode.
- Passphrase mode using Argon2id.
- Multi-recipient mode using a standards-compliant HPKE implementation.
- A separate Minimal Cryptographic Loader template selected by locked-mode flags.
- Native, WASM, and Node.js VM execution tiers, respecting existing build-profile policy.
- Environment-variable credential acquisition.
- Hidden interactive TTY credential prompt.
- Optional OS credential-store persistence through remember/forget behavior.
- Generic authentication errors, limited interactive retries, and secret-buffer cleanup.
- Regression, negative-authentication, parser, dependency, and cross-runtime tests.
- Documentation of security guarantees and limitations.

### 2.2 Explicitly out of scope for v1

- Browser execution of the JavaScript VM tier.
- A general-purpose credential manager or standalone vault product.
- Online licensing, activation servers, remote attestation, remote revocation, or subscription enforcement.
- Hardware fingerprinting as a source of cryptographic entropy.
- TPM integration as a required feature.
- Custom machine-bound encryption or a proprietary plaintext .seal format.
- Literal secrets passed through command-line arguments, including a proposed --unlock option.
- Runtime keyfile, stdin, or arbitrary file-descriptor acquisition interfaces in the initial loader UX.
- An encrypted mixed VM/AST execution format.
- A promise that decrypted code cannot be inspected, copied, patched, or redistributed by a user controlling the execution machine.

Future scope additions must be separately reviewed. They must not be smuggled into the initial loader as incidental complexity.

## 3. Architectural principles

1. **Kerckhoffs's principle:** security must depend on secret key material and established cryptographic constructions, not hidden algorithms or proprietary code.
2. **Separation of concerns:** VM compilation and obfuscation are distinct from cryptographic confidentiality and authentication.
3. **Minimal loader:** locked builds emit only the bootstrap and runtime components needed to obtain a credential, authenticate the payload, and execute the VM.
4. **One payload key hierarchy:** a random DEK protects the VM image; key modes only determine how the DEK is recovered.
5. **Common format:** every supported runtime consumes the same versioned envelope and shared conformance vectors.
6. **Fail closed:** invalid credentials, malformed envelopes, or authentication failures terminate execution; they never trigger an unencrypted or AST fallback.
7. **Profile separation:** the vault/loader packaging decision is independent of the selected runtime build profile.
8. **No custom cryptography:** do not retain the existing custom byte cipher, S-box construction, CRC32 authentication substitute, or bespoke recipient protocol for security-sensitive operations.
9. **Honest security claims:** encryption protects the packaged payload before authorized execution; it cannot guarantee secrecy after the plaintext is available to the local runtime.
10. **Backward compatibility outside locked mode:** ordinary non-locked JSCloak packaging must retain its current behavior unless a separately approved change is made.

## 4. Target architecture

### 4.1 Build-time pipeline

~~~text
JavaScript / TypeScript source
          |
          v
Existing JSCloak transformations and VM compilation
          |
          v
Strict locked-build eligibility check
          |
          v
Serialize VM image
          |
          v
Optional compression
          |
          v
Generate fresh random 256-bit DEK
          |
          +------------------------------+
          |                              |
          v                              v
ChaCha20-Poly1305 payload AEAD      Key-envelope creation
          |                              |
          v                              v
Ciphertext + tag                 --key / --password / --recipients
          |                              |
          +---------------+--------------+
                          |
                          v
             Minimal Cryptographic Loader
             + public envelope metadata
             + encrypted VM payload
                          |
                          v
                  Protected artifact
~~~

Compression, if enabled, occurs before encryption. The runtime authenticates and decrypts before decompressing. Decompression must enforce strict output-size and resource limits.

### 4.2 Runtime pipeline

~~~text
Start Minimal Cryptographic Loader
          |
          v
Resolve credential
  1. Environment variable
  2. Remembered OS credential (if configured)
  3. Interactive controlling-terminal prompt
          |
          v
Recover the DEK using the selected envelope
          |
          v
Authenticate and decrypt the entire payload
          |
          +---- failure ---> generic auth error and exit
          |
          v
Clear temporary credential / KEK / wrapping buffers
          |
          v
Decompress if declared and permitted
          |
          v
Initialize the selected VM runtime
          |
          v
Execute program
          |
          v
Clear DEK and release plaintext when no longer needed
~~~

No VM entry point, bytecode dispatch, decompressor, or AST execution path may consume partially decrypted or unauthenticated plaintext.

### 4.3 Responsibilities and boundaries

| Component | Responsibility | Must not do |
|---|---|---|
| VM compiler | Produce the serialized VM image | Implement encryption or key policy |
| Payload module | Encrypt/decrypt and authenticate the image | Select launcher templates |
| Key-management module | Generate/recover DEKs for supported modes | Implement a bespoke cipher |
| Envelope parser | Validate format and bounded metadata | Trust attacker-controlled lengths or KDF costs |
| Packager | Select standard or minimal loader template | Mix locked components into the standard template |
| Minimal loader | Acquire credential and coordinate unlock | Expose source/AST fallback |
| Runtime adapter | Execute authenticated VM data | Bypass authentication on fallback |
| Remember/forget adapter | Use OS credential storage for the DEK | Store plaintext credentials on disk |

## 5. Cryptographic design

### 5.1 Data Encryption Key

- Generate a fresh 32-byte DEK with a cryptographically secure random-number generator for every protected artifact.
- Use the DEK only for the artifact's payload AEAD operation.
- Do not embed the DEK in the artifact.
- Do not mix MBA shares, table digests, S-box state, build metadata hashes, or other obfuscation values into the cryptographic key derivation path.
- Keep the DEK separate from the key-encryption key (KEK), passphrase, recipient private key, and VM obfuscation seeds.
- Avoid key reuse across artifacts. Rebuilding should normally produce a new DEK and payload ciphertext.

### 5.2 Payload AEAD: ChaCha20-Poly1305

ChaCha20-Poly1305 is the preferred v1 payload construction because Tier 3 is explicitly Node.js-only for the initial release and Node's node:crypto supports the algorithm. The same algorithm can be implemented in the selected native C provider and compiled for WASM.

Requirements:

- Use the IETF construction with a 256-bit key, 96-bit nonce, and 128-bit authentication tag.
- Generate the nonce using a cryptographically secure source.
- Never reuse a nonce with the same DEK.
- Authenticate the complete selected header and public payload metadata as associated data (AAD).
- Keep decrypted output private until the final authentication check succeeds.
- Do not expose error differences that reveal whether an authentication failure resulted from an incorrect credential or modified ciphertext.
- Verify the selected library's implementation, API semantics, test vectors, and optimized-build behavior.
- Do not claim ChaCha20-Poly1305 is automatically constant-time; constant-time behavior is an implementation property that must be assessed for the chosen provider.

AES-256-GCM is not selected for v1 merely to accommodate browser Web Crypto. Browser execution is out of scope. Reconsider the payload suite only if browser support becomes an explicit product requirement or a concrete implementation constraint justifies a change.

### 5.3 Password mode: Argon2id

- Treat a human passphrase as low-entropy input.
- Derive a KEK using Argon2id with a fresh per-artifact salt.
- Use the KEK to protect the DEK with an authenticated wrapping operation.
- Record KDF version and parameters in the envelope.
- Bound memory cost, time cost, parallelism, salt length, and input length before performing the KDF.
- Reject unsupported or excessive parameters before allocation or expensive computation.
- Benchmark unlock latency and peak memory on representative supported hardware.
- Ensure the WASM memory budget accounts for Argon2 work memory in addition to module, stack, VM, payload, and runtime allocations.

The RFC 9106 64 MiB memory-constrained recommended profile is a benchmark reference, not an unconditional hard-coded requirement. The final parameter profile must be selected through measurement and threat-model review. A 16 MiB profile must not be assumed adequate without explicit justification.

Node 22 and Node 24 must use a compatible implementation. Do not rely on Node 24's newer Argon2 API as the only implementation, because the project also targets Node 22. Evaluate a shared C implementation compiled for native and WASM. Confirm the selected Monocypher release's Argon2id API and compare it with the PHC reference implementation; do not assume that a library implements only Argon2i or that a primitive library provides the entire vault protocol.
### 5.4 Recipient mode: HPKE

- Use HPKE conforming to RFC 9180; do not implement a bespoke recipient protocol.
- The intended suite is X25519-based DHKEM with HKDF-SHA256 and ChaCha20-Poly1305, subject to provider support and RFC conformance.
- Generate one payload DEK per artifact.
- Create a separate HPKE envelope for each authorized recipient's public key.
- The recipient recovers the DEK with their corresponding private key.
- The builder must not require or receive customer private keys.
- Bind recipient and artifact context through the standard HPKE context/info and authenticated envelope design.
- Validate public-key encodings, recipient identifiers, duplicate recipients, and key lengths.
- Do not treat recipient envelopes as DRM or redistribution prevention.

The selected implementation must pass RFC 9180 test vectors. A hand-written wrapper over primitives is acceptable only if it is a standards-conforming, reviewed HPKE implementation with explicit conformance tests; it must not become a new JSCloak-specific protocol.

### 5.5 Crypto-provider selection gate

A single C crypto stack should power native and WASM implementations wherever practical. The provider must not rely on private Node/OpenSSL symbols or require linking against Node's internal OpenSSL build.

Candidates to evaluate include:

- **Monocypher:** assess its current X25519, ChaCha20-Poly1305, Argon2id, SHA-2/HKDF availability and licensing. Do not assume it implements complete RFC 9180 HPKE by itself.
- **HACL* / HACL packages:** assess its C portability, available HPKE API, conformance status, project maintenance posture, and licensing. Treat experimental APIs as a risk, not as an approved production dependency.
- **Other self-contained C providers:** evaluate only where their RFC 9180 suite coverage, native/WASM portability, licensing, release maintenance, and security record meet the requirements.

The Phase 2 prototype must establish, at minimum:
1. X25519.
2. HKDF-SHA256.
3. ChaCha20-Poly1305.
4. RFC 9180 HPKE base mode.
5. Argon2id.
6. Secure memory erasure.
7. Native compilation for the project's supported OS matrix.
8. WASM compilation with a controlled import/export surface.
9. Shared test vectors and cross-implementation interoperability.
10. MIT-project compatibility and acceptable transitive licensing.

Do not prematurely commit to a library because its API is small. If no suitable single provider satisfies the requirements, document the smallest maintainable composition of vetted components and the reason for the split. Never invent a bespoke protocol to force all functions into one dependency.

#### Phase 2 prototype outcome (provisional)

The provider spike supports the following working hypothesis. These are prototype outcomes, not production dependency approvals:

| Component | Prototype result | Open qualification |
|---|---|---|
| HACL Packages HPKE / ChaCha20-Poly1305 | Standalone RFC 8439 AEAD vector plus RFC 9180 Appendix A.2.1 setup, exact ciphertext, open, modified-AAD rejection, and modified-tag rejection pass in native C and freestanding WASM | The package is pinned at 05c3d8f (2024-09-30); its official HPKE docs mark the API experimental and subject to change; full upstream tests and Windows/macOS builds remain open |
| Monocypher Argon2id | Tested upstream commit `00264d3` passed RFC 9106 Section 5.3 natively and in WASM; output matched PHC reference; 64 MiB full-digest parity passed natively and in WASM | Pin exact commit; validate full runtime/OS matrix and secure-zero integration |
| Node AEAD API | Node v26.14.0 matched the RFC 9180 Appendix A.2.1 ChaCha20-Poly1305 ciphertext/tag, decrypted correctly, and rejected a modified tag | Node 22 and 24 must be checked in CI |

The measured Argon2id candidate was 64 MiB, three passes, and four lanes. Monocypher used a 67,108,864-byte caller-owned work area in native C and 68,222,976 bytes of WASM linear memory in the full-digest test harness. Observed timings across two local executions were 0.130–0.133 s native and 0.195–0.203 s WASM. These are single-host measurements, not final KDF defaults or memory limits. See the provider spike for exact outputs, versions, commands, licensing, and limitations.

**Provider decision:** use the pinned HACL Packages HPKE implementation plus pinned Monocypher Argon2id implementation behind the JSCloak adapter. HACL's official documentation calls its HPKE API experimental and subject to change; that status is accepted and recorded as a dependency risk, not a reason to defer the mechanism. Phase 4 has proceeded with this provider. Reassess the dependency during maintenance/release hardening, and rerun vectors if it changes. The tested vectors cover Base-mode sequence zero and selected negative cases, not every HPKE mode or all RFC vectors. Node 22/24, macOS, and Windows remain untested locally.

### 5.6 Versioned envelope format

Define a canonical binary format independent of the VM image serialization format.

The initial envelope should contain conceptual fields for:

- Magic identifier.
- Envelope format version.
- Payload AEAD suite identifier.
- VM image format/version identifier.
- Random public bundle identifier.
- Compression identifier and bounded uncompressed-size metadata, if compression is used.
- Payload nonce.
- Ciphertext length.
- Authentication tag, either adjacent to ciphertext or in a fixed, unambiguous field.
- Key-envelope type.
- Key-envelope/KDF/HPKE metadata required to recover the DEK.
- Encrypted payload bytes.

The exact field widths, byte order, maximum lengths, canonical encoding, and parser behavior must be specified before implementation. Unknown critical versions or algorithms must be rejected.

Authenticate security-relevant header and metadata fields as AAD. Avoid circular dependencies: define exactly which serialized bytes are authenticated and how the AAD is reconstructed by each runtime.

Protect the parser against integer overflow, truncation, duplicate fields, ambiguous lengths, unsupported algorithms, oversized allocations, and decompression bombs. KDF parameters are untrusted until validated against local bounds.

Keep three versions independent:

1. Envelope format version.
2. VM image format version.
3. Cryptographic suite identifier.

A VM format upgrade must not automatically change the cryptographic suite, and a crypto suite upgrade must not require redefining VM serialization.

## 6. Key-management modes and CLI migration

The three modes are mutually exclusive in v1. Multiple envelopes in one artifact can be considered later; an artifact with several envelopes is unlockable through any valid envelope unless a separate access policy says otherwise.

| Build option | Meaning | DEK recovery |
|---|---|---|
| --key | High-entropy symmetric-key mode; generate a recovery key by default or accept a validated 32-byte key through a safe build-time input path | Symmetric key protects/retrieves DEK |
| --password | Human passphrase mode | Argon2id-derived KEK unwraps DEK |
| --recipients PUBLIC_KEYS_FILE | Multi-recipient mode | HPKE recipient envelope unwraps DEK |

Do not accept literal secrets through ordinary command-line arguments. In particular, do not implement --unlock KEY: removing an entry from process.argv does not reliably remove it from the operating-system command line or shell history.

For generated-key mode, export the 32-byte recovery key separately from the protected artifact and communicate that it cannot be recovered from the bundle. For password mode, use a controlled prompt or an explicitly documented automation input. The exact build-time credential interface is a Phase 1/2 CLI decision; do not accidentally reuse the unsafe legacy argv interface.

### 6.1 Existing --key behavior

The current CLI's --key LEGACY_SECRET is not a payload-encryption key. It accepts arbitrary strings and feeds the legacy buildExternalProof() flow, including the SHA256("jsc_uk:" + keySecret) derivation. It is a local VM-initialization proof mechanism, not an AEAD encryption scheme or password KDF.

Changing --key to mean a 32-byte high-entropy key is an intentional CLI behavior change.

Phase 1 must inventory and classify all current uses in:
- jscloak.js argument parsing and help.
- src/packager.js and buildExternalProof().
- README.md and SECURITY.md.
- tests/test_jscloak.mjs.
- tests/vm-conformance/phase5.test.cjs.
- tests/vm-conformance/phase6.test.cjs.
- Any scripts, fixtures, docs, or CI workflows using --key or --key-env.

Migrate legacy tests that use short, human-readable strings to password-mode tests. Create new symmetric-key tests using exactly 32 bytes of high-entropy key material. Preserve --key-env as the runtime environment-variable selector where compatible, with JSCLOAK_KEY as the default for symmetric-key mode.

The legacy external-proof mechanism must either be retired from the new locked path or explicitly isolated as a legacy non-encryption feature with clear naming and documentation. It must not masquerade as vault encryption. Do not preserve ambiguous old semantics silently under the new --key name.

## 7. Minimal Cryptographic Loader and packaging behavior

### 7.1 Template selection

When any locked-mode option is active (--key, --password, or --recipients), packager.js must select a dedicated Minimal Cryptographic Loader template.

This is a separate packaging path, not a normal-template variant with an expanding collection of conditionals.

The standard launcher remains unchanged for non-locked builds.

### 7.2 Components excluded from locked artifacts

- Embedded outer metadata decryption key.
- Existing self-decrypting outer metadata layer.
- Existing outer SHA-256 counter-stream/S-box decryption machinery.
- Outer zlib decompression path.
- AST fallback source or execution path.
- Plaintext source or residual AST representation.
- Unencrypted alternative payload path.
- Legacy key-proof material that is not part of the new envelope contract.

Do not confuse removal of outer decompression with a ban on compression. The VM image may be compressed before encryption and decompressed only after successful authentication, subject to strict resource limits.

### 7.3 Loader responsibilities

The loader should do only the following:

1. Parse and validate the minimal public envelope metadata.
2. Resolve the credential source.
3. Recover the DEK according to the envelope type.
4. Authenticate and decrypt the complete payload.
5. Clear the input credential and temporary KEK/wrapping material as soon as their operations finish.
6. Decompress the authenticated payload if declared.
7. Initialize the permitted VM runtime.
8. Clear the DEK and release the plaintext image when the interpreter no longer needs it.
9. Return generic, bounded errors without disclosing secrets or unauthenticated plaintext.

The loader should not become a general-purpose secret manager, licensing framework, update manager, or policy engine.

## 8. Runtime tiers and build-profile contract

The vault/loader choice and build profile are independent axes.

| Build profile | Native .node | WASM VM | JavaScript VM |
|---|---|---|---|
| native (default) | Required | Not packaged | Not packaged |
| portable (explicit opt-in) | Included when built | Included when built unless disabled | Included |

This preserves the existing SECURITY.md policy. A native build must never silently downgrade into an inspectable JavaScript VM fallback. Portable profile warnings and runtime notices remain in force.

### 8.1 Tier 1: Native .node

- Implement the same envelope and crypto contract as the other tiers.
- Use a maintained C crypto provider selected in Phase 2.
- Do not link against private or undocumented Node/OpenSSL internals.
- Keep the payload in native-controlled buffers where the chosen architecture allows.
- Do not initialize the VM until the complete AEAD verification succeeds.
- Clear secret buffers through a shared platform-aware secure_zero() abstraction.

The secure-zero abstraction must use compile-time feature detection and platform implementations:
- Windows: SecureZeroMemory where available.
- Linux/BSD: explicit_bzero where available.
- macOS and other toolchains: verify the SDK/compiler-provided facility; otherwise use a reviewed volatile-write fallback.
- memset_s may be used only where the actual C library provides Annex K support; do not assume universal availability.

The abstraction should be tested in optimized release builds because the requirement is to prevent dead-store elimination. Wiping one known buffer does not guarantee that compiler, library, runtime, or allocator copies do not exist.

### 8.2 Tier 2: WASM VM

- Compile the selected shared C crypto sources for the WASM target where appropriate.
- Explicitly define and inspect imports and exports; zero external imports is a goal only if the toolchain and dependency graph can support it without undesirable glue.
- Apply strict memory and allocation limits.
- Clear accessible key, shared-secret, and temporary plaintext buffers on a best-effort basis.
- Treat WASM linear memory as readable by the host JavaScript context when it has access to the corresponding WebAssembly.Memory; WASM is not OS-isolated secret memory.
- Do not claim that WASM prevents memory inspection by the host.

The host JS side must clear its own mutable key buffer after the WASM call no longer requires it. The WASM side must clear its own buffers when their lifetimes end. Do not claim this removes all copies made by the JS engine or runtime.

### 8.3 Tier 3: JavaScript VM fallback (Node.js only in v1)

- Explicitly scope the JavaScript VM fallback to Node.js, not browsers.
- Use node:crypto for supported native cryptographic APIs, including ChaCha20-Poly1305, where appropriate.
- Do not introduce a homegrown pure-JS ChaCha20-Poly1305, X25519, or HPKE implementation.
- Do not assume the Node 24 Argon2 API exists on Node 22.
- Resolve the shared Argon2id and HPKE requirement through the Phase 2 provider design. If the selected C implementation requires a small crypto-only WASM helper for the JS VM tier, document it as a separate support component and test its availability independently of the WASM VM tier.
- Ensure --no-wasm behavior is defined: the JS VM fallback must not silently become unable to process password/recipient envelopes. Either the portable build retains the minimal crypto helper required for those modes, or the affected mode/runtime combination is rejected at build time with a clear explanation.

Browser execution is deferred. Revisit the AEAD choice only if browser Tier 3 support becomes an explicit requirement.

### 8.4 Runtime fallback rules

A fallback may occur only to another explicitly packaged and vault-compatible runtime when the selected runtime is absent or unavailable according to the existing profile policy.

The following are never fallback conditions:
- Incorrect credential.
- Failed key unwrap.
- Invalid AEAD tag.
- Modified authenticated metadata.
- Unsupported envelope version.
- Corrupted ciphertext.
- Decompression-limit violation.
- VM authentication-boundary violation.

None may cause AST execution, plaintext recovery, or standard-launcher execution.
## 9. Strict VM-only policy for locked builds

The existing compiler supports selective/partial VM compilation. When code is not eligible for the VM, it can retain module-level JavaScript and AST-transformed functions in the outer launcher. This conflicts with the Minimal Cryptographic Loader's promise that the protected program structure lives inside the encrypted VM payload.

**v1 decision: strict VM-only locked builds (Option A).**

- Every module and executable source construct required by the program must be represented in the VM payload.
- Any residual AST/module source, unsupported syntax, excluded function, or non-VM-eligible construct causes a build-time error.
- The error must identify the affected file and, where possible, function or construct.
- No plaintext fallback is emitted.
- --selective, --skip-vm, and other partial-VM combinations must be rejected for locked builds whenever they leave executable source outside the VM.
- Ordinary non-locked selective builds retain their existing behavior.
- JSON/module handling must be reviewed so that data or generated wrappers do not accidentally create an unencrypted execution path.

A future mixed-content format could place AST-transformed modules inside the authenticated encrypted payload and unpack them only after authentication. That would expose those modules to runtime inspection after unlock and would require an explicit portable execution contract. Defer this to a separate proposal; it is not part of v1.

## 10. Credential acquisition and minimal loader UX

The loader should support only the agreed minimal mechanisms. It is not a general credential-provider framework.

### 10.1 Resolution order

1. Read the mode-appropriate environment variable.
2. If absent, check the OS-backed remembered DEK when remember support is enabled.
3. If no remembered credential is available and a controlling TTY exists, prompt interactively.
4. If no source is available, exit with an actionable non-interactive error.

A credential explicitly supplied through the environment but rejected by authentication must not silently trigger a different source. This avoids confusing source selection and hidden fallback behavior.

Keep the existing JSCLOAK_KEY convention for symmetric-key mode and --key-env custom-variable selection where compatible. Password and recipient modes may define their own mode-appropriate environment input, but avoid multiplying configuration knobs without a real integration need.

### 10.2 Explicitly excluded credential transports

Do not include the following in v1:
- --unlock SECRET.
- --key-file.
- --key-stdin.
- --key-fd.

Literal argv secrets are unsafe because removing an argument from process.argv does not reliably remove it from the operating-system command line or shell history. File/descriptor transports can be considered later if concrete user workflows require them.

### 10.3 Interactive prompt

- Prompt through the controlling terminal rather than application stdin/stdout.
- Linux/macOS should use /dev/tty; Windows should use the corresponding console devices/APIs.
- Hide input; prefer no visible mask rather than printing one character per keystroke.
- Support passphrase and encoded-key input appropriate to the selected mode.
- Handle Enter, Backspace, Ctrl+C, EOF, and invalid encoding.
- Restore terminal echo/raw mode on all normal, error, cancellation, and termination paths.
- Never print the credential.
- Do not contaminate stdout, because the protected application may pipe output into another program.
- Display a short public bundle fingerprint and the expected credential type/format.
- Do not assume Base58 encodings of 32-byte values always have a fixed character count.

The prompt is Node.js-terminal UX in v1. Browser prompt behavior is out of scope.

### 10.4 Generic authentication errors and retries

Use one externally visible error for invalid credentials and payload-authentication failure, for example:

~~~text
Unable to unlock.
The credential is invalid or the protected payload is corrupted.
~~~

Do not expose whether the key was wrong or ciphertext/tag data was modified.

Allow the initial attempt plus at most two interactive retries for likely typing errors. Retries are a UX feature, not a meaningful cryptographic rate limiter; a local user can restart the process. Do not retry silently through a different credential source.

On cancellation, terminate without initializing the VM.

### 10.5 Remember and forget

Keep a small optional remember/forget feature using the operating system's credential storage. Do not create a custom plaintext .seal file or derive a secret from machine identifiers.

- --remember: after a successful unlock, ask for consent and store the recovered DEK in the user's OS credential store.
- --forget: remove the remembered credential for this build and exit without running the protected program.
- Associate entries with the artifact's public bundle ID and a format/version namespace.
- Store the DEK, not the original password or recipient private key.
- If no supported credential service is available or the user's session keyring is locked, report that remembering is unavailable and continue with the already successful unlock; do not write an unprotected substitute.
- Do not silently create a custom file-based fallback.

Platform candidates:
- Windows: user-bound DPAPI; avoid machine-wide protection for ordinary per-user remembering.
- macOS: Keychain Services.
- Linux: Secret Service when an appropriate session service is available.

Remembered DEK storage is a convenience/access-control tradeoff. A process running with the same user's privileges may be able to request or use the stored credential. --forget removes the local entry; it does not revoke copied DEKs or invalidate other artifacts.

## 11. Memory and secret lifecycle

Treat every credential and key as sensitive. Prefer mutable byte buffers to immutable JavaScript strings wherever practical.

| Material | Clear/release point |
|---|---|
| Input symmetric-key bytes | After DEK unwrap/recovery |
| Passphrase bytes | Immediately after Argon2id derivation |
| Argon2id KEK | Immediately after DEK recovery |
| HPKE ephemeral/shared/wrapping material | Immediately after DEK recovery |
| DEK | After payload decryption and authentication; retain only as long as a remembered-store operation requires it |
| Decrypted VM image | After the VM interpreter no longer references it |
| Terminal input buffers | Immediately after credential parsing/authentication attempt |

Requirements:
- Native C uses the approved secure_zero() abstraction.
- WASM clears accessible local buffers and the host clears its own mutable arrays.
- JavaScript clears mutable Buffer/Uint8Array instances after use.
- Avoid unnecessary conversion to immutable strings.
- Avoid logging keys, passphrases, private keys, KEKs, DEKs, plaintext VM images, or sensitive intermediate state.
- Ensure error paths, retries, cancellation, and runtime initialization failures perform the same cleanup.
- Document that runtimes may make internal copies; clearing a visible buffer is best-effort, not proof that all copies disappeared.

The decrypted VM image must remain available while execution requires it. Never clear it before interpreter consumption completes.

## 12. Implementation phases and deliverables

The workstream is split into gated phases. Do not implement every runtime and key mode simultaneously.

### Phase 0 — Experimental branch and baseline

**Execution status:** Complete.

**Tasks**
- Confirm clean testing worktree and synchronized refs.
- Confirm the base commit and record the CI status.
- Create experimental/crypto-loader from the current origin/testing.
- Push the branch and keep main and testing unchanged.
- Add this plan at the repository root.

**Exit criteria**
- Experimental branch exists locally and remotely.
- Branch base is recorded.
- Stable branches are unchanged.
- Plan document is committed.
- CI baseline limitations are documented accurately.

### Phase 1 — Repository and compatibility audit

**Execution status:** Complete as a repository audit. Node 22/24 could not be run locally and remain an explicitly recorded compatibility check. See [CRYPTOGRAPHIC_LOADER_AUDIT.md](CRYPTOGRAPHIC_LOADER_AUDIT.md).

**Tasks**
- Trace packager.js, standard templates, metadata decryption, outer zlib path, AST fallback, native loader, WASM loader, and JS VM fallback.
- Trace encryptEnvelopeBlob, custom S-box/CBC-like code, CRC32 checks, buildExternalProof(), ukh, pch, metaDigest, shareA, shareB, tblDigest, and all consumers.
- Map build profiles and ensure native default/portable opt-in contract is preserved.
- Inventory every --key and --key-env use in source, README, SECURITY, tests, fixtures, scripts, and CI.
- Identify all compiler paths that leave module or function source outside the VM, especially --selective, --vm-only, --skip-vm, JSON modules, and unsupported syntax.
- Verify Node 22/24 API availability for the Node-only Tier 3.
- Audit target native toolchains and current C/WASM build commands.
- Audit whether WASM VM compilation can be disabled while a small crypto helper remains available.
- Record supported platforms and current crypto dependency/license constraints.

**Deliverables**
- Existing architecture map.
- Legacy CLI migration matrix.
- VM eligibility matrix for locked mode.
- Runtime/crypto API compatibility table.
- No source behavior changes.

**Exit criteria**
- Every existing cryptographic and fallback path has an identified owner and disposition.
- Strict VM-only checks can be placed at a deterministic build boundary.
- All current --key tests and docs have a migration path.

### Phase 2 — Threat model and provider-selection prototype

**Execution status:** Prototype evidence complete; provider selected for the Phase 4 implementation with experimental API status accepted as a documented risk. The remaining items are portability/release-hardening work and do not block mechanism development. See [`CRYPTOGRAPHIC_LOADER_PROVIDER_SPIKE.md`](CRYPTOGRAPHIC_LOADER_PROVIDER_SPIKE.md).

**Tasks**
- [x] Finalize security objectives and explicit non-goals.
- [x] Prototype ChaCha20-Poly1305 in native C, WASM, and Node.js (Node v26 locally).
- [x] Evaluate candidate C providers for X25519, HKDF-SHA256, ChaCha20-Poly1305, HPKE, Argon2id, secure wiping, and WASM suitability.
- [ ] Confirm full RFC 9180 HPKE conformance across the required vector set; the current prototype covers Appendix A.2.1 Base-mode sequence zero.
- [x] Compare Monocypher's current Argon2id and primitive support with the PHC reference C implementation.
- [x] Evaluate HACL* API maturity, maintenance and license risks; the experimental API status is accepted for this implementation and package maintenance remains a tracked follow-up risk.
- [ ] Confirm Windows/macOS/Linux native builds and tests; static linking was confirmed on Linux only.
- [x] Benchmark Argon2id parameters, including a 64 MiB profile around RFC 9106's memory-constrained recommendation.
- [ ] Establish maximum accepted KDF parameters and final WASM memory budget.
- [x] Perform a preliminary license inventory; final vendoring/license review remains required.

**Deliverables**
- Crypto provider decision record.
- Dependency/license inventory.
- Native/WASM proof-of-concept.
- RFC 9180 and Argon2id vector results (current RFC 9180 evidence covers Appendix A.2.1 Base-mode sequence zero; broader suite coverage remains a release gate).
- Argon2id performance/memory measurements.
- Runtime/provider scope decision; Node 22/24 and macOS/Windows provider builds remain to be verified.

**Exit criteria**
- [x] The selected split strategy covers the required native and WASM operations; HACL API stability is accepted as a tracked dependency risk behind the adapter.
- [x] No unverified custom HPKE protocol is proposed; the prototype uses a standards-based HPKE API and includes an RFC vector.
- [x] Selected prototype primitives have reproducible KATs; exhaustive RFC suite coverage remains a later release gate.

**Phase 2 follow-up risks (not blockers for Phases 3–4)**
- [ ] Continue tracking HACL Packages maintenance/support posture; replace the provider only through the adapter if maintenance becomes unacceptable.
- [ ] Run the provider build/test matrix on Windows 2022 and macOS 26.
- [ ] Run Node 22 and Node 24 tests.
- [ ] Extend HPKE RFC 9180 coverage beyond Appendix A.2.1 Base-mode sequence zero, and add cross-provider interoperability tests.
- [ ] Verify secure-zero behavior under optimized native builds and finalize KDF/WASM resource limits.

### Phase 3 — Envelope specification and reference parser

**Execution status:** Complete. See [CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md](docs/CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md).

**Tasks**
- [x] Define canonical binary fields, lengths, byte order, suite IDs, versioning, and size limits.
- [x] Define AAD serialization exactly.
- [x] Define key-envelope encodings for symmetric key, password, and HPKE.
- [x] Define bundle ID generation and public fingerprint display.
- [x] Define compression metadata and decompression limits; v1 explicitly accepts only no compression and bounds both payload lengths.
- [x] Implement a parser/reference serializer independent of the VM execution path.
- [x] Add malformed, truncated, duplicate-recipient, overflow, unknown-version, inconsistent-length, and oversized-input tests.

**Deliverables**
- [x] Versioned envelope specification: `docs/CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md`.
- [x] Reference serializer/parser: `src/crypto/envelope.js`.
- [x] Golden binary header fixture in `tests/crypto/phase3-4.test.cjs`.
- [x] Malformed-input test suite.

**Exit criteria**
- [x] Every v1 field is unambiguous and bounded.
- [x] Unknown critical versions, suites, flags, modes, and compression identifiers reject safely.
- [x] Parser validates lengths and resource bounds before KDF or cryptographic processing.
- [x] Payload AAD is the exact serialized header; DEK wrapping uses a canonical domain-separated context.

**Disposition:** v1 has no extension/TLV fields, compression, or arbitrary metadata map. Adding any requires a new reviewed format revision rather than an unversioned append.

### Phase 4 — Payload encryption and DEK/key-envelope foundation

**Execution status:** Complete as a cryptographic foundation. The provider API status is accepted as a dependency risk and is not a blocker. Phase 5 adds a native locked-loader path; Phase 7 still owns portable runtime integration and broader provider qualification; Phase 8 owns interactive credential UX and OS storage.

**Tasks**
- [x] Generate fresh per-artifact random DEKs, payload nonces, bundle IDs, password salts, and per-recipient ephemeral keys using the OS CSPRNG.
- [x] Encrypt/decrypt the payload with ChaCha20-Poly1305 and authenticate the exact serialized header.
- [x] Implement 32-byte high-entropy symmetric key wrapping.
- [x] Implement Argon2id v1.3 password wrapping with bounded KDF parameters.
- [x] Implement HPKE Base-mode recipient wrapping using the pinned HACL Packages RFC 9180 suite.
- [x] Enforce key/nonce/salt/recipient lengths, KDF limits, recipient count, duplicate detection, and canonical recipient ordering.
- [x] Keep payload encryption and DEK wrapping as separate operations and modules.
- [x] Make the three credential modes mutually exclusive in the reference API.
- [x] Add common vectors, independent Argon2id comparison, negative-authentication tests, and all-mode round-trip tests.

**Deliverables**
- [x] Payload encryption and open module: `src/crypto/crypto.js`.
- [x] Three DEK-recovery modes: symmetric key, Argon2id password, and multi-recipient HPKE.
- [x] Key generation API returning a 32-byte recovery key separately: `generateRecoveryKey()` / `sealPayloadWithGeneratedKey()`. Phase 5 adds CLI key display and environment-based credential input; Phase 8 remains responsible for interactive TTY handling and OS credential storage.
- [x] Native Node-API provider adapter: `src/crypto/provider_napi.c`.
- [x] Pinned provider sources and license notices: `vendor/crypto/`.
- [x] Build script: `scripts/build-crypto-provider.js` and `npm run build:crypto-provider`.
- [x] Provider and round-trip tests: `tests/crypto/phase3-4.test.cjs`.

**Exit criteria**
- [x] All modes recover the same 32-byte DEK representation.
- [x] Wrong inputs and altered authenticated data fail with a generic unlock error.
- [x] Recovery keys and credential-derived values are not serialized in the artifact or logged by the crypto library; recovery-key output is a separate caller-owned return value.
- [x] The locked cryptographic foundation does not use the legacy cipher, CRC32, or an unsalted fast password hash.

**Known boundary:** the current provider adapter is native Node-API and has been built/tested on Linux x86_64 with Node 26.14.0. Windows/macOS and Node 22/24 builds remain cross-platform follow-up; a portable WASM provider adapter is still part of Phase 7. The experimental status of HACL's API remains documented in the provider spike, but it did not block Phases 3–4.

### Phase 5 — Minimal Cryptographic Loader and packager separation

**Historical checkpoint:** The native minimal loader and packager separation were implemented at this stage. Subsequent Phase 7 and Phase 8 work added portable runtime tiers and credential UX; the integrated branch revision is now hosted-qualified by run 52927751150.

**Tasks**
- [x] Add a dedicated loader template/module (`src/runtime/minimal_crypto_loader.js`).
- [x] Make packager.js choose standard or minimal loader at one explicit decision point.
- [x] Route all locked flags (`--key`, `--password`, `--recipients`) to the minimal template.
- [x] Separate the old proof-only option as `--legacy-key-proof`; it is standard-build-only and is not encryption.
- [x] Add an authenticated locked-payload framing layer containing the native VM addon and encrypted module-entry manifest (`src/crypto/locked_payload.js`).
- [x] Remove outer metadata decryption, embedded outer keys, outer S-box/stream logic, zlib, AST fallback, and plaintext alternatives from locked artifacts.
- [x] Include only the native VM addon and the native crypto provider required to open the envelope. Portable locked tiers are rejected until Phase 7.
- [x] Authenticate the entire v1 payload before writing/loading the protected VM addon or initializing the VM. The provider addon itself is loaded first because it performs envelope opening; it is not the target VM runtime.
- [x] Add static-artifact and runtime tests for all three CLI credential modes, wrong credentials, tampered tags, no AST/legacy components, and authentication ordering.
- [x] Preserve standard non-locked packaging and migrate its legacy proof regression tests to the explicitly named option.

**Deliverables**
- [x] Minimal loader template and explicit packaging-path selector.
- [x] CLI paths for generated 32-byte symmetric recovery keys, Argon2id passwords, and 1–16 HPKE X25519 recipients.
- [x] Encrypted native VM payload plus authenticated module-entry manifest.
- [x] Locked artifact static-inspection and end-to-end tests (`tests/crypto/phase5-loader.test.cjs`).
- [x] Standard-build legacy regression tests (`tests/vm-conformance/phase5.test.cjs`, `phase6.test.cjs`, and `tests/test_jscloak.mjs`).
- [x] User/security documentation for credential inputs, platform scope, and cleanup limitations.

**Exit criteria**
- [x] Every locked mode emits the minimal loader.
- [x] Non-locked artifacts retain standard behavior; the legacy proof-only mode has an explicit name.
- [x] No locked artifact contains AST fallback or an unencrypted executable application-source path.
- [x] Wrong credentials and altered ciphertext fail closed without running the protected VM.
- [x] VM loading and initialization occur only after complete AEAD authentication.

**Current scope and limitations (updated after later phases):** Native locked artifacts use a v1 payload and package only the platform-bound native VM tier; portable locked artifacts use v2 and package the JavaScript VM image plus available native and application-WASM tiers. Both use a dedicated minimal loader and authenticate before application VM initialization. The native crypto provider must be present before envelope opening; it is distinct from the protected application VM addon. The decrypted application .node is staged in a temporary file for `process.dlopen`; POSIX unlinks it after load, while Windows retries cleanup at process exit on a best-effort basis. Plaintext is available in process memory after authentication. Phase 8 adds controlling-terminal prompts and optional OS credential-store remember/forget; v1/v2 are uncompressed. Cross-platform qualification is recorded in run 52927751150.
### Phase 6 — Strict locked-build compiler integration

**Execution status: Implemented; focused/full local tests and hosted Ubuntu/Windows CI passed.**

**Completed tasks**
- [x] Added a compiler-level strict whole-module mode used exclusively by locked builds.
- [x] Recorded unsupported construct, original function name, module path, and best-effort source line/column at the point VM compilation becomes ineligible.
- [x] Rejected any module that fails to produce a valid VM entry and any VM image/module manifest mismatch before native compilation or artifact emission.
- [x] Rejected locked --selective, --vm-only, and --skip-vm options before compilation.
- [x] Rejected @cloak-ast, async generators, inline/external prechecks, and unsupported compiler constructs.
- [x] Validated imported JavaScript modules and JSON module wrappers through the same whole-module gate.
- [x] Preserved ordinary non-locked selective compilation and its partial AST behavior.
- [x] Added positive multi-module/JSON packaging coverage and negative unsupported-entry/imported-module/partial-mode tests.

**Deliverables**
- Strict VM-only locked mode.
- Deterministic and actionable build errors.
- Selective-mode regression coverage.

**Focused verification**
- node --test tests/crypto/phase5-loader.test.cjs tests/crypto/phase6-eligibility.test.cjs — 7 passed, 0 failed, 0 skipped.
- npm test — 90 passed, 0 failed, 0 skipped on Arch Linux x86_64 / Node 26.14.0.
- Hosted run `52770916268` on commit `2d0114c`: Ubuntu 24.04 and Windows 2022, Node 22.x and 24.x — 4/4 jobs passed.

**Exit criteria**
- [x] A successful locked build has no executable AST/source payload outside the encrypted VM image.
- [x] Unsupported content fails before artifact emission.
- [x] Existing non-locked selective tests remain on the original compilation path; confirmed by the 90-test full suite.

### Phase 7 — Runtime integration

**Execution status: Complete.** Local Phase 7 integration and the full suite pass. Hosted run `52778433186` passed Ubuntu 24.04 and Windows 2022 on Node 22.x/24.x (4/4 required jobs; optional macOS skipped). Phase 7.2 adds the separate H1–H3 hardening pass; its hosted qualification is tracked below.

**Completed tasks**
- [x] Added platform-aware `jsc_secure_zero()` for native provider temporary buffers: `SecureZeroMemory` on Windows, `explicit_bzero` on supported libc/SDK families, `memset_s` where available, and a volatile-store fallback.
- [x] Added an optimized `-O3` native regression proving the zeroing operation remains observable after optimization.
- [x] Compiled the same pinned HACL and Monocypher cryptographic C source subset into a freestanding WASM crypto helper; no host/WASI imports are required.
- [x] Defined a narrow WASM export surface for allocation/reset, ChaCha20-Poly1305, Argon2id, HPKE, and X25519 public-key derivation.
- [x] Capped helper linear memory at 512 MiB, began at 2 MiB, bounded individual input/KDF policy, and zeroed the arena after each provider call.
- [x] Added native-versus-WASM parity coverage for RFC 8439 AEAD, RFC 9180 HPKE, Argon2id reference behavior, and X25519; invalid AEAD tags are rejected.
- [x] Added portable locked v2 payload framing for optional native and WASM VM runtimes plus a required JavaScript VM image; preserved v1 native parsing/serialization.
- [x] Added a Node-only portable minimal loader that authenticates/decrypts once before parsing or initializing any application VM tier.
- [x] Implemented tier selection: native → WASM → JavaScript; `JSCLOAK_FORCE_WASM=1` bypasses native and `JSCLOAK_FALLBACK=1` selects JS directly.
- [x] Kept application execution errors outside tier-selection catches; wrong credentials/tampered ciphertext fail before runtime fallback.
- [x] Implemented portable `--no-wasm`: it removes only the application WASM VM tier; the crypto-only WASM helper remains for Argon2id/HPKE and envelope opening.
- [x] Kept native profile locked artifacts on the v1 native-only path; it does not package WASM VM or JavaScript VM fallbacks.
- [x] Added end-to-end tests for all three portable VM tiers, no-WASM mode, password unlock, recipient HPKE unlock, and authentication failure.
- [x] Added Linux and Windows hosted CI steps to build the freestanding helper before running the complete suite.

**Deliverables**
- Platform-aware secure-zero helper and optimized-build test.
- Freestanding WASM cryptographic provider with audited import/export and memory policy.
- Portable locked v2 loader and runtime selection.
- Cross-provider crypto vectors and all-tier execution fixtures.

**Focused verification**
- `npm test` — 100 passed, 0 failed, 0 skipped, 0 TODO on Arch Linux x86_64 / Node 26.14.0 after Phase 7.2 hardening.
- `node --test tests/crypto/phase7-runtime-integration.test.cjs` — 7 passed, 0 failed, 0 skipped on Arch Linux x86_64 / Node 26.14.0, including the final WASM-only selection and single-execution exception assertions.
- End-to-end local runs completed through native, WASM, and JavaScript VM tiers; password and HPKE recipient unlock passed; `--no-wasm` still unlocked and executed through JS; wrong-key failure did not enter fallback.
- Hosted Ubuntu/Windows Node 22.x/24.x Phase 7 qualification passed in run `52778433186` (4/4 required jobs).

**Important boundaries**
- The crypto-only WASM helper is visible in the portable launcher because it must run before decryption. It contains no embedded user key; it is not an isolation boundary.
- The JavaScript VM tier is always part of portable locked payloads, encrypted at rest but visible in process memory after unlock. Portable mode is a compatibility/security trade-off, not equivalent to native.
- Node.js is the only supported runtime for locked artifacts. No browser runtime is claimed.

**Exit criteria**
- [x] Native, WASM, and JS tiers decrypt and execute the same portable artifact on the current local host.
- [x] Node 22.x and Node 24.x hosted Ubuntu/Windows matrix passes for Phase 7 (run `52778433186`, 4/4 required jobs).
- [x] Authentication failures never enter runtime tier selection.
- [x] The native profile has no packaged WASM VM or JavaScript VM fallback.
- [x] WASM crypto helper has zero imports and a 512 MiB allocator ceiling; no browser support is implied.

### Phase 7.2 — Memory-safety and allocation hardening

**Execution status: Complete; the integrated implementation is covered by the final six-job hosted matrix in run 52927751150.**

**Resolved findings**
- [x] **H1 — WASM input-length and pointer-span validation.** Normalize Buffer/Uint8Array inputs using intrinsic TypedArray accessors; calculate all output and C-operation lengths from the normalized copies; reject C pointers or lengths that do not fit their specific active arena allocation; parse envelope lengths from a canonical Buffer view.
- [x] **H2 — secure-zero portability.** Request Annex K declarations before `<string.h>`, gate `explicit_bzero` on supported platform/libc features (including glibc 2.25+), and use a compiler-resistant volatile fallback on Apple and older glibc.
- [x] **H3 — Native and WASM VM allocation safety.** Check capacity arithmetic and allocation results, preserve original pointers on failed `realloc`, bound external argument counts, and propagate OOM/memory-growth failures through VM error returns.
- [x] Added a focused regression suite that records the expected safe behavior for all three findings and exercises spoofed typed-array lengths, per-allocation C range rejection, optimized secure-zero compilation under Apple/old-glibc feature sets, forced native `realloc` failure, bounded WASM memory-growth failure, and normal native/WASM VM execution.
- [x] Fixed the generated application-WASM C include list to provide `<stddef.h>` for the allocator's `size_t` use; updated the existing AUDIT-02 test injection anchor for the checked native module initializer.

**Focused verification**
- `node --test tests/crypto/phase7-hardening.test.cjs` — 3 passed, 0 failed.
- `node --test tests/crypto/phase7-runtime-integration.test.cjs` — 7 passed, 0 failed.
- `npm test` — 100 passed, 0 failed, 0 skipped, 0 TODO on Arch Linux x86_64 / Node 26.14.0.
- Native/WASM backend parity, Phase 5/6 locked-loader checks, and the existing security audit tests pass in the full suite.

**Qualification boundary**
- [ ] Run the updated source through the required Ubuntu 24.04 and Windows 2022 Node 22.x/24.x hosted matrix. The earlier Phase 7 run `52778433186` qualifies commit `8d31763`, not these Phase 7.2 changes.
- macOS compile/runtime qualification remains separate; the new H2 regression simulates the Apple preprocessor feature path on the current Linux toolchain but is not a native macOS SDK build.

---

### Phase 7.3 — Prioritized intermediate crypto follow-ups

**Execution status: Implemented; final integrated Ubuntu/Windows/macOS Node 22/24 hosted qualification is recorded in run 52927751150.**

**Resolved locally**
- [x] **Ephemeral HPKE sender-key lifecycle:** use the Node operating-system CSPRNG through `crypto.randomBytes()` with exact-length validation; wipe each sender private-key buffer after both successful and failed sealing.
- [x] **Argon2 adapter parity:** the WASM JavaScript adapter now enforces integer uint32 parameters and the native provider's memory/pass/lane policy before entering C; invalid values are rejected before WASM memory growth.
- [x] **Total WASM operation memory budget:** preflight aligned input/output ranges plus Argon2 workspace against a 508 MiB arena operation budget under the 512 MiB linear-memory ceiling; over-budget requests fail before any WASM allocation. The 4 MiB margin is reserved for static/runtime overhead.
- [x] **HPKE negative coverage:** RFC 9180 base-mode coverage now also rejects modified AAD and encapsulated keys; native and WASM paths share the rejection checks. Ephemeral-key cleanup is tested on both success and failure.
- [x] **Secure-zero boundary:** optimized platform path tests are in place. `SECURITY.md` now states explicitly that JSCloak-owned buffers are wiped on implemented paths, but HACL internal stack temporaries, compiler spills, engine/JIT copies, swap, and crash dumps are outside the guarantee.
- [x] **Cross-platform test harness:** old-glibc feature simulation is Linux-only because `features.h` is not present in macOS/MinGW SDKs; Windows exercises its native `SecureZeroMemory` branch. Template snippet tests normalize CRLF before source extraction.

**Focused verification**
- `node --test tests/crypto/phase3-4.test.cjs tests/crypto/phase7-runtime-integration.test.cjs tests/crypto/phase7-hardening.test.cjs` — 28 passed, 0 failed, 0 skipped.
- `npm test` — 101 passed, 0 failed, 0 skipped, 0 TODO on Arch Linux x86_64 / Node 26.14.0.
- The first six-job run `52792943555` passed both Ubuntu jobs but exposed the two cross-platform test-harness defects fixed above. Its Windows/macOS failures are not qualifying results for this revised source.

**Still open**
- [x] The later integrated six-job Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 CI passed on revision `ebd2e113` (run 52927751150), superseding this historical Phase 7.3 checkpoint.
- [x] M1 source-level cleanup in the pinned HACL/Monocypher paths and bounded post-return WASM stack cleanup are hosted-qualified in the integrated six-job matrix (run 52927751150). Native scalar/register/compiler-spill erasure remains outside the guarantee.
- [ ] Full upstream HACL/Monocypher suites and every HPKE mode/sequence are not covered by the JSCloak-specific vectors.

---

### Phase 7.4 — Remaining intermediate audit findings

**Execution status: Implemented and locally full-suite-qualified; prior six-job hosted matrix passed in run 52811675302.**

**Resolved in this pass**
- [x] **M2 — Multi-recipient iteration:** validate and own every candidate private key before attempting HPKE; invalid types/lengths now raise a `TypeError`; a fingerprint match whose HPKE authentication fails no longer prevents later candidate keys from being tried. A deliberately colliding fingerprint test proves the later valid key succeeds.
- [x] **M3 — Portable crypto-helper build lifecycle:** portable locked builds reuse a non-empty cached helper. A cold build is produced in a unique same-directory temporary directory and atomically published, avoiding repeated toolchain requirements and partial shared-output writes during concurrent first builds.
- [x] **M4 — Credential error classification:** native and portable loaders use `ERR_JSCLOAK_CREDENTIAL_INPUT` rather than matching error-message prefixes. Malformed custom `--key-env` data and `JSCLOAK_PRIVATE_KEYS` JSON/base64url inputs retain actionable diagnostics instead of being reported as a damaged artifact.
- [x] **M6 — JSON module semantics:** source is validated as JSON at build time and embedded as `JSON.parse(<literal>)`; this preserves an own `__proto__` data property rather than invoking object-literal prototype semantics. A leading BOM is stripped to match Node's CommonJS JSON loader.
- [x] **M7 — ESM extension normalization:** `.mjs` and `.mts` transpilation uses `.js` and `.ts` synthetic filenames, respectively, so TypeScript honors the requested CommonJS output. End-to-end locked `.mjs` imports are tested.
- [x] **L1/L2 — Portable loader generation:** portable locked artifacts use the canonical `/* Protected by JSCloak */` marker, and all embedded-source/base64 substitutions use callback replacers to prevent `$` replacement-pattern expansion.
- [x] **Portable locked fallback notice:** when the JavaScript VM tier is actually selected, the loader emits the documented stderr warning unless `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` is set.
- [x] **L3 — VM exception edges:** native BigInt-constant deserialization now aborts bootstrap, clears the pending Node-API exception, and uses the established generic initialization failure. The WASM wrapper's existing `_err` bounds guard is regression-tested and never throws `_vals[-1]`.
- [x] **L4 — Native/WASM input parity:** native Node-API accepts `Buffer` and genuine `Uint8Array` inputs, matching WASM, while rejecting other typed-array element types.
- [x] **L5 — Crypto linker selection:** Linux crypto addons use section GC and symbol stripping; Windows uses section GC and excludes incidental exports; the selected `WASM_LD` executable is made discoverable to Clang through the compiler environment.
- [x] **L6 — Credential bounds/diagnostic wording:** `JSCLOAK_PRIVATE_KEYS` is capped at 4,096 UTF-8 bytes (allowing bounded pretty-printed lists of 16 keys), and async-generator diagnostics refer to the selected VM profile rather than incorrectly naming native-only mode.

**Focused verification**
- `node --test tests/crypto/phase8-intermediate.test.cjs` — 11 passed, 0 failed, 0 skipped; includes cold-cache WASM build/publication, recipient iteration, native/portable credential errors, oversized-but-bounded 16-key JSON, fallback warning/suppression, JSON `__proto__`, BOM, `.mjs`/`.mts`, native `Uint8Array`, and linker-flag checks.
- `node --test --test-name-pattern='guards re-entrant _addon.exports init' tests/test_jscloak.mjs` — 1 passed, including synthetic BigInt constant-deserialization failure.
- Full `npm test` — **112 passed, 0 failed, 0 skipped, 0 TODO** on Arch Linux x86_64 / Node 26.14.0. The updated Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 matrix remains the hosted qualification gate.

**Additional upstream assurance (not part of this workstream's closeout)**
- M1's reviewed cleanup paths and fixed post-return WASM stack region are qualified by the integrated six-job matrix in run 52927751150. Native compiler spills, scalar/register copies, Node/V8/JIT copies, and decrypted plaintext are not claimed erased; no live native process-stack sweep is attempted.
- Complete upstream HACL/Monocypher test suites and broader HPKE modes/sequence progression remain outside the current project-specific vector and CI coverage. They are future assurance work, not a claim of complete upstream conformance.

---

### Phase 8 — Credential UX, remember/forget, and cleanup

**Execution status: Implemented; the final six-job hosted matrix in run 52927751150 covers the integrated credential UX and provider build on the supported CI matrix.**

**Tasks**
- [x] Read mode-appropriate environment credential early.
- [x] Preserve JSCLOAK_KEY and compatible --key-env behavior for symmetric-key mode.
- [x] Add interactive hidden TTY input using the controlling terminal, separate from application stdin/stdout.
- [x] Support Windows and POSIX terminal behavior; restore terminal state on success, failure, cancellation, and signals.
- [x] Add public bundle fingerprint and credential-format hint.
- [x] Add generic authentication error and at most two interactive retries.
- [x] Add optional --remember prompt after successful authentication and store the DEK through OS credential storage.
- [x] Add --forget to remove the build-specific remembered DEK and exit without executing the program.
- [x] If an OS credential service is unavailable, continue only with the already acquired credential and report that remembering is unavailable.
- [x] Clear mutable credential and key buffers on all code paths.
- [x] Do not add literal --unlock, keyfile, stdin, or arbitrary fd transports in v1.

**Deliverables**
- [x] Credential-resolution helper.
- [x] TTY prompt and restoration tests.
- [x] Remember/forget adapters.
- [x] Error and cleanup regression tests.

**Exit criteria**
- [x] Piped application stdin/stdout remain usable.
- [x] No prompt text is written to application stdout.
- [x] Wrong credentials produce one generic error.
- [x] Retries are bounded.
- [x] Remembering never writes a plaintext credential file.
- [x] Missing OS keyring never causes an insecure file fallback.
- [x] All accessible temporary buffers are cleared on every exit path.

### Phase 9 — Security testing, fuzzing, and regression

**Execution status:** Implemented, locally full-suite-qualified, and hosted-qualified on the final Phase 9 revision. Corrected commit `475015d` passed all six jobs in run `52888822268`.

**Tasks**
- [x] Test wrong key, wrong password, wrong recipient private key, tampered ciphertext, tag, nonce, and authenticated metadata.
- [x] Test malformed and oversized envelope inputs.
- [x] Test KDF resource limits and adversarial KDF parameters.
- [x] Test decompression bounds and malformed compressed payloads.
- [x] Instrument the loader to prove no VM execution occurs before authentication.
- [x] Verify no partial plaintext reaches the interpreter.
- [x] Inspect generated native and portable artifacts for excluded outer metadata/AST components.
- [x] Run deterministic parser mutation corpora for envelope, locked payload, VM image, and relevant length/metadata handling.
- [x] Test secure-zero behavior in optimized native builds and available platform feature configurations.
- [x] Test WASM memory/import/export constraints.
- [x] Test credential retries, cancellation, terminal restoration, environment-variable cleanup, remember/forget, and piped stdout/stderr/stdin behavior.
- [x] Run the complete existing JSCloak test suite locally.
- [x] Maintain distinction between full-suite platform CI and tests that are inherently OS-specific.
- [x] Run the final Phase 9 diff through the hosted Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 matrix; corrected commit `475015d` passed 6/6 in run `52888822268`.

**Deliverables**
- [x] Security regression suite (tests/crypto/phase9-security.test.cjs).
- [x] Deterministic parser mutation harness.
- [x] Artifact inspection and authentication-boundary regression tests.
- [x] Final-diff hosted cross-platform evidence: 6/6 jobs on commit `475015d` in run `52888822268`; earlier runner cancellations and portability fixes remain in the historical record.
- [x] Known limitations and residual-risk record, including the continued M1 exception.

**Exit criteria**
- [x] No newly identified unresolved critical/high issue remains in the tested envelope parser, authentication-ordering, credential API-boundary, VM operand-stack, or reviewed M1 cleanup paths. M1's explicitly documented residual erasure limits remain.
- [x] Existing regression suite passed at Phase 9 closure (143/143); the subsequent M1 integration suite passes 146/146 locally.
- [x] The final Phase 9 diff passes the required hosted matrix: 6/6 jobs on commit `475015d` in run `52888822268`.
- [x] Artifact inspection and authentication-before-execution tests confirm the packaging boundary.
- [x] M1 was tracked separately from Phase 9 and subsequently reviewed and hosted-qualified during Phase 10; its residual erasure limits remain documented.

### Phase 10 — Documentation and experimental closure

**Tasks**
- [x] Update README CLI documentation and explain the distinction between ordinary obfuscation and encrypted packaging.
- [x] Update SECURITY.md with threat model, cryptographic construction, runtime/profile behavior, memory limitations, remember/forget behavior, and residual risks.
- [x] Update DEVELOPMENT_ROADMAP.md with milestone state and next actions, distinguishing this plan's Phase 10 from the VM-image-fuzzing roadmap phase.
- [x] Add the envelope and key-management specification at `docs/LOCKED_ARTIFACT_FORMAT.md`.
- [x] Document CLI breaking changes from legacy `--key` to high-entropy key mode and the new `--password` mode.
- [x] Record provider versions, licenses, supported runtimes, known caveats, and reproducible tests in vendor notes, SECURITY, README, and the format specification.
- [x] Review the complete experimental source/test diff and the final integrated six-job hosted matrix; M1 is qualified on the exact source revision `ebd2e113` in run 52927751150.
- Do not merge automatically.

**Deliverables**
- [x] User documentation (README and SECURITY updated).
- [x] Maintainer format/provider notes (`docs/LOCKED_ARTIFACT_FORMAT.md` and vendor pin/licence notes).
- [x] Review-ready experimental branch; source review and M1 six-job CI gate passed.

**Exit criteria**
- [x] Documentation was cross-checked against the current implementation and records exact M1 hosted evidence and residual limitations.
- [x] All Phase 10 closeout criteria pass, including M1's six-job qualification gate.
- [x] Branch is ready for merge to `main` under the user's explicit authorization; merge is performed only after final PR checks pass.

## 13. Testing strategy and compatibility matrix

### 13.1 Existing project CI baseline

Use the established matrix:

| Platform | Node 22 | Node 24 |
|---|---:|---:|
| Ubuntu 24.04 | Required | Required |
| macOS 26 | Required | Required |
| Windows 2022 | Required | Required |

Latest qualification status (2026-12-31):
- The Phase 9 baseline passed all six jobs in `52888822268` on commit `475015d`.
- The integrated revision `ebd2e113` passed all six jobs in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150): Ubuntu 24.04, Windows 2022, and macOS 26 on Node 22.x and 24.x. This is the M1/provider and native-loader-fix qualification run.
- The final local `npm test` passed 146/146, zero failed/skipped/TODO on Arch Linux x86_64 / Node 26.14.0; the focused Phase 5 loader suite passed 3/3.

CI links:
- [Phase 9 final-diff six-job pass](https://github.com/anggiAnand/jscloak/actions/runs/52888822268)
- [Earlier full six-job baseline](https://github.com/anggiAnand/jscloak/actions/runs/52554388620)
- M1 integrated six-job qualification: [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150)

### 13.2 Cryptographic tests

- Official ChaCha20-Poly1305 test vectors.
- Argon2id test vectors.
- RFC 9180 HPKE test vectors for the selected suite.
- DEK wrapping/unwrapping round trips.
- Correct and incorrect credential tests.
- Nonce/key handling tests.
- AAD/header binding tests.
- Cross-runtime golden vectors.
- Independent implementation interoperability where practical.

### 13.3 Authentication-boundary tests

The suite must prove:
- A wrong credential never initializes the VM.
- A modified ciphertext never initializes the VM.
- A modified authenticated header never initializes the VM.
- Partial AEAD output never reaches the VM.
- Decompression is not run before authentication.
- A missing runtime may select only an explicitly packaged, vault-compatible runtime.
- Cryptographic failure never triggers fallback.
- AST or standard-launcher execution is impossible in locked mode.

### 13.4 Profile and artifact tests

For native locked artifacts:
- Native addon is present and required.
- WASM VM and JS VM fallback are absent.
- Minimal loader is selected.
- Outer metadata key/decryption layer is absent.
- AST payload/fallback is absent.

For portable locked artifacts:
- Only configured tiers are present.
- Every included tier reads the same envelope format.
- JavaScript fallback is Node-only in v1.
- The existing fallback warning and runtime notice remain applicable.
- --no-wasm behavior does not strand an included JS tier without the required crypto functionality.

For non-locked artifacts:
- Existing standard launcher and current behavior remain.
- No mandatory credential prompt or encrypted-envelope behavior is introduced.

### 13.5 Credential and terminal tests

- Environment variable present and valid.
- Environment variable absent with TTY prompt.
- Environment variable absent in non-interactive context.
- Explicit invalid environment credential fails without silent source switching.
- TTY success, retry, cancellation, Ctrl+C, EOF, and restoration.
- Piped application stdout remains byte-for-byte clean.
- Piped application stdin remains available because credential prompting uses the controlling terminal.
- --remember and --forget behavior per supported OS keyring.
- Missing/locked credential-store service.
- Repeated runs with a remembered DEK.
- Clearing of mutable key buffers after each branch.

## 14. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Bespoke or incomplete HPKE construction | Select a maintained provider and require RFC 9180 vectors |
| Different crypto behavior between native and WASM | Shared C source, common envelope, golden vectors |
| Argon2id exhausts memory through forged metadata | Validate KDF parameters before allocation; hard caps |
| WASM memory exposed to host JS | Treat as host-readable; do not claim isolation |
| Native secure-zero optimized away | Use platform secure-zero APIs/verified fallback and optimized-build tests |
| Node 22 lacks built-in Argon2 | Shared C implementation; do not rely on Node 24-only API |
| --key breaking compatibility | Explicit migration inventory and tests |
| Selective compiler leaves AST outside payload | Strict VM-only validation before packaging |
| Portable fallback exposes VM representation | Explicit warning; keep native profile default |
| Remembered DEK accessible to same-user processes | Document as convenience/access-control tradeoff; use OS credential store |
| Credential leaked through argv/logs | No literal --unlock; redact diagnostics and avoid argv secrets |
| Key cleanup incomplete due runtime copies | Mutable buffers and best-effort cleanup; document limits |
| CI runner unavailable | Distinguish infrastructure cancellation from test failure and rerun |
| Scope expands into a vault product | Keep loader responsibilities narrow; defer unrelated features |

## 15. Definition of done

- [x] Experimental branch is isolated from main and testing.
- [x] Existing cryptographic and packaging paths are fully audited.
- [x] Threat model and non-goals are documented.
- [x] Crypto provider and licensing are reviewed; HACL HPKE experimental status remains an accepted, documented dependency risk.
- [x] ChaCha20-Poly1305 implementation passes RFC 8439 test vectors.
- [x] Argon2id works through native and WASM providers and is included in the Node 22/24 hosted Phase 9 matrix.
- [x] HPKE implementation passes the selected RFC 9180 base-mode sequence-zero vectors and native/WASM differential checks.
- [x] Versioned envelope and AAD contract are specified in `docs/LOCKED_ARTIFACT_FORMAT.md`.
- [x] Fresh per-build DEK and key-envelope modes work in the local and cross-platform suites.
- [x] `--key`, `--password`, and `--recipients` are unambiguous and tested.
- [x] Legacy `buildExternalProof()` is isolated from locked packaging behind `--legacy-key-proof`.
- [x] `packager.js` selects the Minimal Cryptographic Loader for every locked build.
- [x] Locked builds exclude outer self-decryption and AST fallback.
- [x] Strict VM-only eligibility rejects residual source content.
- [x] Native and WASM use the approved shared C crypto implementation.
- [x] Tier 3 is explicitly Node-only for v1.
- [x] Native profile includes no JS/WASM VM fallback.
- [x] Portable profile includes only permitted, tested tiers.
- [x] AEAD authentication completes before locked-payload parsing and VM initialization (v1 is uncompressed).
- [x] Environment variable and interactive prompt work without stdout pollution.
- [x] Remember/forget uses OS credential storage and has no plaintext file fallback.
- [x] Generic authentication errors and bounded retries work.
- [x] Mutable secrets are cleared on all reachable exit paths, best-effort.
- [x] Phase 9 deterministic parser mutation/negative tests and the integrated M1/provider source revision pass the six-job cross-platform CI matrix (run 52927751150).
- [x] README, SECURITY, roadmap, technical specifications, and vendor provenance notes are cross-checked against the implementation and exact hosted evidence.
- [x] Experimental branch source, tests, documentation, CI evidence, and base-branch ancestry were reviewed before merge.

## 16. Branch, file, and merge policy

**Branch:** experimental/crypto-loader  
**Base:** latest verified origin/testing at plan creation (b1b92a1).  
**Plan file:** CRYPTOGRAPHIC_LOADER_PLAN.md at the repository root.

All implementation work for this feature stayed on `experimental/crypto-loader` until closeout. The final target is a direct merge into `main`, as explicitly authorized by the user after source review and passing CI. Do not merge through or alter `testing`. Preserve the feature branch's commit history with a merge commit; do not force-update either branch.

The repository's reports/ directory was intentionally removed from project history and is not recreated by this work. This plan is maintained at the repository root instead.

The initial commit on the experimental branch should contain the plan only. Subsequent implementation work should be split into reviewable commits aligned with the phases above.

## 17. Reference specifications and documentation

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [RFC 9106: Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106)
- [Node.js Crypto API](https://nodejs.org/api/crypto.html)
- [Node.js TTY API](https://nodejs.org/api/tty.html)
- [Monocypher documentation](https://monocypher.org/manual/)
- [HACL* project](https://github.com/hacl-star/hacl-star)

These references are starting points for implementation review. They do not constitute approval of any particular dependency version or prove that a candidate library satisfies the complete requirements. The provider-selection phase must record exact versions, licenses, supported APIs, and test evidence.

---

**Planning and execution boundary:** this document originated as the architecture and acceptance plan. Its dated execution records and phase checklists now track implemented encrypted packaging, key management, runtime integration, local verification, hosted qualification, and remaining gaps. A checked implementation item is evidence only for the code revision and test/platform scope explicitly recorded; it is not a general security certification.