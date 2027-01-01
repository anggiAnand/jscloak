# Cryptographic Loader: Phase 2 Provider Spike

**Status:** Phase 2 prototype evidence recorded; the pinned provider composition is adopted for the Phase 4 implementation behind a narrow adapter. Broader platform/release qualification remains follow-up work.
**Date:** 2026-12-30
**Branch:** `experimental/crypto-loader`

During the original Phase 2 provider spike, no JSCloak source behavior was changed. Phase 4 has since adopted the pinned provider source subsets and added a Node-API adapter. Temporary test harnesses, generated object files, native binaries, and WASM modules remain outside the repository under `/tmp/jscloak-crypto-audit/`.

## 1. Decision summary

The smallest tested composition is currently:

| Responsibility | Candidate | Verified result | Disposition |
|---|---|---|---|
| Payload AEAD: ChaCha20-Poly1305 | HACL Packages | RFC 8439 vector passes in native C and freestanding WASM; modified-AAD authentication fails without writing output | Adopted for current implementation |
| Recipient wrapping: RFC 9180 HPKE Base mode | HACL Packages | RFC 9180 Appendix A.2.1 setup, exact ciphertext, open, and modified-AAD/tag rejection pass in native C and WASM | Adopted for current implementation; experimental API risk accepted behind adapter |
| Password KEK derivation: Argon2id | Monocypher | RFC 9106 Section 5.3 vector passes; current upstream commit also passes a 64 MiB full-digest native/WASM parity test | Adopted for current implementation |
| Independent Argon2id oracle | PHC reference implementation | Same RFC 9106 vector output as Monocypher | Test oracle only |
| Node-only VM tier | Node `node:crypto` plus the shared C/WASM path | Node 26 RFC 9180 Appendix A.2.1 AEAD vector and modified-tag rejection pass | Node 22/24 remain unverified |

This split avoids implementing a JSCloak-specific HPKE construction. Monocypher provides the tested Argon2id implementation; HACL Packages exposes the required RFC 9180 suite. Neither should be treated as a single provider that covers the complete design.

**The provider decision for the current implementation is made.** The official HACL Packages documentation explicitly states that the HPKE API is experimental and subject to change. That risk is accepted for this experimental feature and isolated behind the JSCloak Node-API contract. HACL is pinned and vendored; API stability is not used as a reason to defer the Phase 4 mechanism. A later provider replacement can be made behind the same adapter if maintenance or compatibility becomes unacceptable.

## 2. Exact revisions and licenses

### 2.1 HACL Packages

- Repository: [cryspen/hacl-packages](https://github.com/cryspen/hacl-packages)
- Tested revision: `05c3d8fb321ed65e3db3a6a8b853019e86fb40a2` (2024-09-30).
- HPKE API header: `include/Hacl_HPKE_Curve51_CP32_SHA256.h`.
- Used API: `setupBaseS`, `setupBaseR`, `sealBase`, and `openBase`.
- Selected suite: X25519 / HKDF-SHA256 / ChaCha20-Poly1305.
- Top-level license: MIT. Karamel support headers include Apache-2.0 notices. Preserve every applicable notice for the exact source/dependency subset compiled into JSCloak.

The official [HACL Packages HPKE documentation](https://cryspen.com/hacl-packages/c/main/hacl/hpke/index.html) marks the API as experimental and subject to change. Treat this as a real API-stability and maintenance qualification, not a cosmetic warning.

The local native Release build produced `build/Release/libhacl_static.a` (1,840,508 bytes) and `libhacl.so` (1,549,568 bytes). The full upstream `./mach build --test` did not complete: its bundled GoogleTest CMake project declares a minimum CMake version rejected by CMake 4.5.1. Setting `CMAKE_POLICY_VERSION_MINIMUM=3.5` allowed the release library build, but did not make the upstream test suite pass. The RFC tests below are separately authored local harnesses.

### 2.2 Monocypher

- Repository: [LoupVaillant/Monocypher](https://github.com/LoupVaillant/Monocypher)
- Tested upstream revision: `00264d3760640524f3a542d5f14d514169ac4471`, dated 2026-12-21.
- Commit subject: “Fix low vuln: password derived data leak in Argon2”.
- Tested release baseline: 4.0.3, commit `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f`, dated 2026-06-15.
- Relevant API: `crypto_argon2()`, `CRYPTO_ARGON2_ID`, and `crypto_wipe()`.
- License: dual-licensed BSD-2-Clause or CC0-1.0. BSD-2-Clause is a practical choice for predictable redistribution; retain the required copyright and license notice.

The December 21 upstream fix addresses an Argon2 work-area wiping issue for work areas larger than 32 GiB. That limit is far above the 64 MiB prototype profile, but the fix is still relevant to the library's password-derived-data handling. The tested upstream revision is a commit rather than a newer published release tag. A fresh remote check on 2026-12-30 confirmed that upstream master still resolves to this exact SHA. Pin the exact reviewed revision; do not track a moving branch in production. Revisit this choice when a reviewed release containing the fix is available.

Monocypher's Argon2 API takes the work area from the caller and accepts algorithm, block count, pass count, and lane count. Its implementation is single-threaded even when multiple lanes are specified. The caller must validate block-to-byte arithmetic before allocation, enforce strict upper KDF bounds before processing untrusted envelope metadata, and wipe caller-owned buffers on all exit paths.

### 2.3 PHC reference implementation

- Repository: [P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2)
- Tested revision: `f57e61e19229e23c4445b85494dbf7c07de721cb` (2021-06-25).
- License: Apache-2.0 or CC0-1.0.
- Disposition: test oracle only.

In [issue #378](https://github.com/P-H-C/phc-winner-argon2/issues/378), the maintainer described the repository as not maintained and its design/API as frozen. It is useful as an independent reference implementation, but it is not recommended as a new JSCloak runtime dependency.

## 3. Conformance and prototype evidence

All tests were run on one Arch Linux x86_64 host. Native results are local C builds; portable results are Clang `wasm32` modules instantiated through Node 26.14.0. These results demonstrate vector conformance and local portability, not cross-platform certification.

### 3.1 HACL standalone ChaCha20-Poly1305: RFC 8439

The direct `Hacl_AEAD_Chacha20Poly1305_encrypt()` and `decrypt()` API was tested independently of HPKE.

- Native C encryption: ciphertext and 16-byte tag match the RFC 8439 vector.
- Native C decryption: recovered the original plaintext.
- Native C modified-AAD test: returned authentication failure and left the caller's sentinel-filled output buffer unchanged.
- Freestanding WASM: the same encryption/decryption vector passed; modified AAD returned failure and the output buffer remained unchanged.
- WASM module size: **10,147 bytes**.
- WASM imports: **none**.

### 3.2 HACL HPKE: RFC 9180 Appendix A.2.1

The tested HPKE Base-mode suite is DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and ChaCha20Poly1305. Tests exercised the RFC's first message (sequence number zero).

**Native C: PASS**

- Sender setup encapsulated key matches the RFC vector:
  `1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a`.
- Derived AEAD key matches:
  `ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91`.
- Base nonce matches:
  `5c4d98150661b848853b547f`.
- Exporter secret matches:
  `a3b010d4994892feb11e7a74b2921922`.
- Sender and receiver setup contexts agree.
- `sealBase()` produces the RFC ciphertext byte-for-byte:
  `1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28`.
- `openBase()` recovers the original plaintext.
- Changing AAD returns authentication failure.
- A separate negative test changing the final authentication-tag byte also returns failure.

**Freestanding WASM: PASS**

- The WASM test reproduces setup, seal, and open using the same RFC vector.
- Modified AAD is rejected.
- A separate full seal/open test rejects a modified authentication tag.
- The AAD-test module is **44,527 bytes**; the tag-test module is **56,937 bytes**.
- Both modules have **no imports**.

The WASM source subset was built using Clang `--target=wasm32` and `-nostdlib` with a local test-only runtime shim. The shim provided memory routines, a bounded test allocator, trap-on-exit behavior, and a compiler-runtime multiplication helper required by the installed freestanding target. It is not a production allocator or finalized runtime dependency. No Emscripten or WASI runtime was used.

**Authentication ordering:** in the audited HACL revision, `Hacl_AEAD_Chacha20Poly1305_decrypt()` computes and compares the Poly1305 tag before invoking ChaCha20 to write plaintext into the output buffer. `openBase()` propagates failure as a nonzero status. The caller must still check that status before using the output buffer. Re-audit this source ordering if the provider or revision changes.

### 3.3 Monocypher Argon2id: RFC 9106 Section 5.3

The published Argon2id v1.3 vector uses:

- Memory: 32 blocks (32 KiB).
- Passes: 3.
- Lanes: 4.
- Password: 32 bytes of `0x01`.
- Salt: 16 bytes of `0x02`.
- Secret: 8 bytes of `0x03`.
- Associated data: 12 bytes of `0x04`.
- Output: 32 bytes.

Expected output:
`0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659`.

Results:

- Monocypher 4.0.3 native C: **PASS**.
- Monocypher 4.0.3 freestanding WASM: **PASS**.
- Monocypher upstream commit `00264d3` native C: **PASS**.
- Monocypher upstream commit `00264d3` freestanding WASM: **PASS**; module size **18,534 bytes**, no imports.
- PHC reference native C: **PASS**.
- PHC reference freestanding WASM: **PASS**; module size **12,698 bytes**, no imports.
- Monocypher and PHC produce byte-for-byte identical output for the vector, including the secret and associated-data inputs.

This is a cross-implementation check of the RFC vector, not a substitute for the complete upstream test suites.

### 3.4 Argon2id 64 MiB profile

The prototype also exercised the RFC 9106 memory-constrained profile: Argon2id v1.3, 65,536 KiB, three passes, four lanes, a 128-bit salt, and a 256-bit output tag. RFC 9106 describes this as its **second recommended option** for memory-constrained environments, not its first general-purpose recommendation.

For reproducibility, the profile measurement used password `jscloak-argon2id-profile-benchmark` and salt bytes `A0` through `AF`. Native Monocypher upstream commit `00264d3` produced:

`9772fb83ce6980ad6598689d0dbf9dd68b97b7bcf43611b10a07dea2b028a562`.

| Target | Result | Elapsed | Memory evidence |
|---|---|---:|---:|
| Native C, Monocypher `00264d3` | PASS; 32-byte digest above | 0.130–0.133 s | 67,108,864-byte caller-owned work area |
| Freestanding WASM, Monocypher `00264d3` | PASS; full 32-byte digest comparison | 0.195–0.203 s | 68,222,976-byte linear memory |

The full-digest WASM module was **18,520 bytes** and had no imports. These are single-run measurements on one machine, not expected runtimes or final memory caps. Total WASM/process memory must include the loader, VM, payload, stack, allocator, and other data—not only Argon2's work area.

### 3.5 Node.js AEAD API

Node `v26.14.0` with OpenSSL `4.1.1` passed the ChaCha20-Poly1305 encryption/decryption vector from RFC 8439 through `node:crypto`:

- Ciphertext and 16-byte tag matched the vector.
- Decryption recovered the original plaintext.
- Modified AAD was rejected.

This is an AEAD API result only; it does not establish a complete JavaScript HPKE implementation. Node 22 and Node 24 were not installed on the local machine and must be tested in the repository's CI matrix before the Node-only tier is considered supported.

## 4. Build and environment limitations

- HACL native Release library build succeeded after setting `CMAKE_POLICY_VERSION_MINIMUM=3.5`.
- HACL's full upstream `./mach build --test` did not complete because its bundled GoogleTest CMake minimum-version declaration is rejected by CMake 4.5.1. The manual provider KATs are not a substitute for that suite.
- The WASM tests used Clang/LLD and test-only freestanding support code. They did not use Emscripten or WASI.
- The generated test modules had no imports. This does not yet prove the final runtime can provide entropy, memory, wiping, or other facilities safely; those boundaries must be deliberately designed.
- Local Node version: 26.14.0. Local Node 22/24, Windows 2022, and macOS 26 provider builds remain untested.

## 5. Security and maintainability review

### 5.1 Selected implementation composition (with tracked provider risk)

The working prototype boundary is:

- HACL Packages: X25519, HKDF-SHA256, ChaCha20-Poly1305, and RFC 9180 HPKE Base-mode.
- Monocypher: Argon2id and its caller-buffer wiping helper.
- PHC reference: test oracle only.
- Node: use standard APIs only when their output contract matches the same vectors; do not introduce a separate homegrown HPKE implementation.

### 5.2 Follow-up hardening and portability work

1. **HACL API maturity:** the official documentation says its HPKE API is experimental and subject to change. The current source is pinned and vendored behind the JSCloak adapter; track API compatibility and replace the implementation behind that adapter if maintenance becomes unacceptable.
2. **HACL package maintenance:** the audited package revision is dated 2024-09-30. Activity in the broader HACL* project must not be treated as proof that this C package/API is maintained.
3. **Target-platform builds — qualification pending:** the expanded workflow now includes Windows 2022 and macOS 26 as well as Ubuntu 24.04, each on Node 22 and 24. The first run exposed H2/H3 test-harness portability defects; those have been corrected locally and must pass in the rerun before this item is closed.
4. **Node compatibility — qualification pending:** the updated six-job matrix exercises Node 22 and 24 on Ubuntu, Windows, and macOS. Node 26 remains the local development runtime; the hosted matrix is the release qualification for the older supported versions.
5. **Ephemeral HPKE key generation — resolved locally:** JSCloak uses Node `crypto.randomBytes()` through `randomBytesChecked(32)`, validates the returned byte count, and wipes each mutable ephemeral private-key buffer in the `finally` path. New tests verify wiping after both successful and failed HPKE sealing.
6. **Provider internal temporaries — open residual:** the adapter wipes JSCloak-owned key copies and work areas, but this does not prove that every HACL internal stack temporary or compiler spill is zeroized. This cannot be closed by wrapper changes alone; do not claim complete provider-internal cleanup without a dedicated upstream source audit or reviewed patch.
7. **Authentication boundary — regression coverage expanded:** authenticated payload opening remains before VM parsing/initialization. Native and WASM HPKE tests now reject modified AAD, encapsulated key, and ciphertext tag; existing locked-loader tests continue to prove that authentication failure does not initialize or downgrade into a VM tier.
8. **Argon2 bounds — resolved locally:** envelope metadata is validated before KDF allocation; native and WASM C paths cap memory at 256 MiB, passes at 10, and lanes at 16. The WASM JS adapter now independently requires uint32 integer parameters and applies the same policy before calling C. Workspace multiplication is bounded and OOM remains a fail-closed provider error.
9. **WASM memory budget — resolved locally:** the crypto helper retains its 512 MiB linear-memory ceiling. The JS adapter now preflights aligned input/output allocations plus the Argon2 workspace against a 508 MiB per-operation arena budget, reserving 4 MiB for static/runtime overhead. Requests over budget fail before invoking the WASM allocator.
10. **Secure-zero behavior — implemented locally:** the platform-aware zeroing helper and optimized tests cover Apple fallback, Linux old-glibc fallback, and Windows `SecureZeroMemory`; H2 regression tests exercise the available platform path. The `SECURITY.md` boundary explicitly excludes guarantees for provider-internal stack temporaries, V8/JIT copies, swap, and crash dumps.
11. **Dependency and license closure:** compile only the source subset required, track HACL MIT and Karamel Apache-2.0 notices, and choose a Monocypher license explicitly.
12. **JSCloak API test coverage — expanded, upstream suite still open:** additional tests now cover HPKE modified AAD and encapsulated keys on native/WASM plus ephemeral-key wiping on success/failure. Existing RFC 9180 base-mode vector, ciphertext-tag rejection, Argon2id, X25519, and native/WASM parity tests remain. All HPKE modes, every sequence progression, and complete upstream HACL/Monocypher suites are not claimed.
13. **Intermediate loader findings — locally fixed with regression coverage:** recipient-key iteration continues after an individual HPKE open failure and rejects invalid credential types; portable WASM helper generation reuses a non-empty output and atomically publishes cold builds; loader credential errors use an explicit error code; `.json` lowering validates and uses `JSON.parse`; `.mjs`/`.mts` filenames are normalized for CommonJS transpilation; portable marker, replacement callbacks, and runtime fallback warning are corrected. Native BigInt-constant deserialization now fails closed on a pending exception; native crypto input accepts genuine `Uint8Array` alongside Buffer; native crypto linker flags match the VM add-on section/visibility policy; custom `WASM_LD` is made discoverable to Clang through PATH; recipient credential JSON is bounded at 4,096 UTF-8 bytes; and the async-generator diagnostic is profile-neutral. The Phase 7.4 focused suite passes 11/11 locally, with a targeted native BigInt regression passing 1/1. Full-suite and cross-platform qualification remain pending.
14. **HACL intermediate-secret and WASM shadow-stack wiping — open:** no claim is made that provider-local HPKE/HMAC/HKDF stack temporaries or the shadow stack are zeroized. A blind stack-region wipe could destroy live frames or return state. The JSCloak guarantee remains limited to its own buffers and implemented arena/work-area cleanup paths until a bounded provider-level audit and reviewed vendor changes are complete.

### 5.3 Residual risk and disposition

The prototype demonstrates that the selected HPKE construction and Argon2id implementation can be built and tested in native C and freestanding WASM, with independent published-vector checks. The pinned HACL and Monocypher source subsets have now been vendored, and the JSCloak Node-API adapter plus all three DEK-recovery modes are implemented. Phase 7.3 adds strict WASM Argon2 parameter parity, a complete per-operation WASM arena preflight, ephemeral-key cleanup regression tests, and broader HPKE negative cases. Phase 7.4 fixes recipient candidate iteration, WASM helper build reuse/publication, typed credential diagnostics, JSON/ESM lowering, portable cloak-marker and interpolation defects, and the portable locked fallback notice. The Phase 7.4 focused suite passes 11/11 locally, and the targeted native BigInt initialization-failure test passes 1/1; the full local suite has passed 112/112 and the expanded hosted matrix is pending. HACL's experimental API status is accepted as a tracked dependency risk, not a mechanism blocker. Provider-internal zeroization and complete upstream test suites remain open.

## 6. Phase 4 adoption status

The Phase 4 implementation vendors the pinned HACL and Monocypher source subsets under `vendor/crypto/`, with a 33-header HACL transitive include closure and preserved MIT/Apache-2.0/BSD-2-Clause notices. The JSCloak Node-API adapter is implemented in `src/crypto/provider_napi.c`; `scripts/build-crypto-provider.js` builds `build/crypto_provider.node` on the tested Linux toolchain.

`nm -D --defined-only` on the native addon reported only `napi_register_module_v1` and `node_api_module_get_api_version_v1` as exported symbols. The full repository suite passed 83 tests with no failures or skips; the isolated Phase 3/4 suite passed 17 tests. The final build/test evidence is local to Linux x86_64 and Node 26.14.0. Windows/macOS and Node 22/24 remain portability qualification work.

The Phase 4 implementation does not alter `packager.js`, the CLI, VM compiler, or runtime templates. Phases 5–8 still own loader selection, strict VM-only eligibility, runtime-tier integration, and user-facing credential acquisition/export.

## 7. Reproduction inventory

Temporary prototype harnesses and generated binaries remain under `/tmp/jscloak-crypto-audit/`. The selected C source subsets, license notices, Node-API adapter, envelope implementation, and reusable integration tests are committed in JSCloak.

Key harnesses include:

- `hacl_aead_rfc8439.c` and `hacl_aead_wasm_kat.c` — standalone HACL RFC 8439 AEAD vector and modified-AAD negative test.
- `hacl_hpke_seal_open_kat.c` and `hacl_hpke_wasm_full_kat.c` — HACL RFC 9180 setup/seal/open and modified-AAD tests.
- `hacl_hpke_full_rfc9180.c` — separate full seal/open/modified-tag test.
- `mono_argon2id_kat.c` and `mono_argon2id_wasm_kat.c` — Argon2id RFC 9106 vector.
- `mono_argon2id_64m_bench.c` and `mono_argon2id_64m_wasm_full.c` — current-upstream 64 MiB native/WASM digest parity tests.
- `phc_argon2id_kat.c` and `phc_argon2id_wasm_kat.c` — independent PHC reference vector.
- Node inline test — RFC 9180 Appendix A.2.1 AEAD vector with modified-tag rejection.

Only the pinned source subsets required by the native Phase 4 provider were copied into JSCloak; prototype-only harnesses and generated binaries remain outside the repository.

## 8. Standards and API references

- [RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 9180 — Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180)
- [RFC 9106 — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications](https://www.rfc-editor.org/rfc/rfc9106)
- [Node.js Crypto API](https://nodejs.org/api/crypto.html)
