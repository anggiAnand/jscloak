# JSCloak Repository and Compatibility Audit

**Status:** Phase 1 audit complete; documentation only
**Date:** 2026-12-30
**Branch:** `experimental/crypto-loader`
**Audited baseline:** `b1b92a1` (stable `main` and `testing`)
**Audit commit before this record:** `4a14b46`

## 1. Executive findings

The current `--key` option is a local VM proof input, not encrypted-payload protection. The existing runtime has custom S-box/feedback transforms and CRC32 checks, but those mechanisms do not provide AEAD confidentiality or cryptographic authentication. The normal portable packager can also retain JavaScript source for modules not fully represented in the VM.

A locked artifact therefore needs a separate packager path, a separately validated whole-program VM eligibility check, and an authenticated envelope. Those checks must not be inferred from the existing obfuscation, proof, native/portable profile, or anti-tamper mechanisms.

**No project source behavior was changed during this audit.** The findings below are inputs to the planned implementation, not claims that encrypted packaging exists.

## 2. Current CLI and proof semantics

| Surface | Current behavior | Migration disposition |
|---|---|---|
| `--key <secret>` | Build-time arbitrary string used to derive a local proof value | Reassign deliberately to high-entropy symmetric key mode; do not preserve ambiguous string semantics |
| `--key-env <name>` | Runtime environment variable name; default `JSCLOAK_KEY` | Preserve as the v1 symmetric-key credential environment selector |
| `JSCLOAK_KEY` | Value hashed into the external proof during local VM initialization | Keep compatibility for the new key mode, but change the meaning and validation of the value |
| `--precheck` / `--precheck-expected` | Local JavaScript pre-initialization result check | Keep separate from cryptographic key recovery; never treat it as authentication |
| `buildExternalProof()` | SHA-256 composition over metadata digest, key hash, precheck hash, and domain string | Retire from locked-payload security decisions; ordinary-build behavior remains unchanged unless separately approved |

Evidence: `src/packager.js:142-159` implements `SHA256("jsc_uk:" + String(keySecret))`, `SHA256("jsc_pc:" + ...)`, and a final SHA-256 digest. The runtime counterpart reads the selected environment value at `src/packager.js:355-375`. This has no salt, work factor, AEAD tag, HPKE envelope, or signature. It is not a password KDF and does not encrypt the serialized VM image.

Existing tests use short human-readable values (including `MY_SECRET_PASS_42` and `SEL_PASS_7`) in `tests/test_jscloak.mjs:937-1015` and `1183-1220`, and the VM conformance helper in `tests/vm-conformance/phase5.test.cjs:91-110`. Those tests currently verify legacy proof behavior; they must not silently become tests for the new high-entropy encryption-key format.

## 3. Existing obfuscation and integrity mechanisms

- `src/runtime/vm_hardening.js:210-247`: `encryptEnvelopeBlob()` builds a custom S-box substitution and feedback-XOR transformation. It stores a CRC32 value and lengths in the wrapper.
- `src/runtime/vm_hardening.js:249-283`: `buildMasterKeyMaterial()` combines random shares, an external proof, and a table digest, then hashes the assembled material. The shares are key-reconstruction obfuscation, not a standard key-wrapping construction.
- `src/runtime/vm_core_tpl.js:1380-1428`: the template derives `tblDigest`, constructs the master material, and wraps the VM image and helper source in the custom transform.
- `src/runtime/vm_core_tpl.js:1562-1577`: runtime validation checks magic, length, and CRC32 before returning decoded bytes.
- `src/runtime/vm_core_tpl.js:1580-1602` and `1749-1755`: runtime reconstructs the obfuscation key from emitted share material and embedded `JSC_KSB`.

CRC32 detects accidental changes but is not a keyed authenticator. The custom substitution/feedback transform is not ChaCha20-Poly1305. These mechanisms may continue to serve ordinary obfuscation or corruption detection, but they must not be counted as cryptographic confidentiality or authenticated encryption in the locked path.

## 4. Packaging, fallback, and execution boundary

The standard packager in `src/packager.js` has distinct native and portable branches. Its `encryptPayload()` wrapper (`src/packager.js:42-53`) deflates input, applies a generated S-box substitution, and XORs a SHA-256-derived counter stream; `decryptPayload()` reverses the transform and inflates with a bounded output length (`src/packager.js:59-84`). The generated launcher repeats the decrypt/inflate path at `src/packager.js:624-637`. This outer mechanism is reversible obfuscation/compression, not AEAD authentication.

The portable branch can create an `astSources` map for modules whose `vmEntryFnId` is `null` (`src/packager.js:262-285`). During runtime module loading, those sources are evaluated through `new Function` (`src/packager.js:526-547`). This is an intentional part of ordinary portable behavior, not suitable for a locked artifact.

The native branch requires a compiled native addon and rejects modules with a null `vmEntryFnId` (`src/packager.js:208-216`). The build driver also checks this condition at `jscloak.js:199-208`. This native-only guard is useful precedent, but locked eligibility must be enforced for every profile, not inherited implicitly from the native profile.

## 5. VM eligibility and strict-build boundary

`compileBundleToVM()` in `src/vm_compiler.js:1403-1669` makes whole-module compilation conditional. The whole-module path is bypassed by selective mode, `vmOnly`, `skipVm`, async-generator constraints, or AST-tagged functions. The partial path compiles selected function bodies to VM stubs but returns the module with `vmEntryFnId: null` and a `patchedSource` containing the remaining module JavaScript (`src/vm_compiler.js:1455-1622`).

JSON modules are returned with `vmEntryFnId: null` (`src/vm_compiler.js:1451-1452`). Unsupported or non-isolatable selected functions can also remain in JavaScript, with warnings (`src/vm_compiler.js:1499-1534`). The regular build reports skipped modules and selective warnings in `jscloak.js:156-193`.

**Recommended locked-build gate:** immediately after `compileBundleToVM()` completes and before AST transformations, native/WASM compilation, or packaging, reject:
- any module with `vmEntryFnId === null`;
- any build using `--no-vm`, selective/partial VM mode, `--vm-only`, or `--skip-vm` when it produces residual source;
- JSON modules unless a deliberate, fully encrypted non-AST representation is designed;
- zero-function or otherwise empty VM results;
- any compiler output whose executable representation is not entirely in the serialized VM image.

The gate should use compiler output as its authority, not only CLI flags: it must fail closed if the compiler later adds another partial path. Report affected module/function names. It should run before the packager has an opportunity to create an `astSources` fallback.

## 6. Build-profile contract to preserve

| Profile | Current contract | Locked-mode requirement |
|---|---|---|
| `native` (default) | Requires native Node-API build; does not package WASM or JS VM fallback | Retain the same profile behavior; use the minimal loader and never downgrade after authentication failure |
| `portable` (explicit opt-in) | Can include configured WASM and JavaScript VM fallback tiers; emits build/runtime warning about inspectable JS fallback | Preserve profile selection, but every included tier must unlock the same encrypted VM payload; no AST source fallback |
| `--no-wasm` / `--no-compile` | Controls ordinary profile tier inclusion subject to profile constraints | Must not silently remove the only crypto-capable runtime required by the artifact |
| `JSCLOAK_FALLBACK=1` | Selects the ordinary JavaScript fallback path in portable builds | Must not bypass credential recovery or AEAD authentication |

The current CLI and security documentation already describe native as default and portable as opt-in (`README.md:104-113`, `SECURITY.md:17-30`). Locked packaging must add an orthogonal locked/unlocked decision rather than redefining these profiles.
## 7. Existing docs and test migration map

| Area | Existing coverage | Required future disposition |
|---|---|---|
| CLI help/parser | `jscloak.js:350-367`, parser `439-452` | Document new mutually exclusive key modes and preserve `--key-env` compatibility |
| README | `README.md:127-128` | Replace generic `--key <secret>` description with explicit high-entropy key semantics and document `--password` / `--recipients` |
| SECURITY | `SECURITY.md:41-50` | Keep legacy-proof caveat for ordinary mode; separately document the locked cryptographic envelope and residual risks |
| Main CLI tests | `tests/test_jscloak.mjs:937-1015`, `1183-1220` | Preserve legacy proof regression tests or move them to an explicitly named legacy path; new crypto tests must use proper key types |
| VM conformance helpers | `tests/vm-conformance/phase5.test.cjs:91-110`, `phase6.test.cjs:133` | Keep old keyed profile fixtures non-locked; add separate locked fixtures |
| Selective VM tests | `tests/test_jscloak.mjs` selective suites | Confirm selective mode remains allowed for ordinary builds and fails closed for locked builds |
| Artifact tests | Existing payload/fallback inspection tests | Add negative inspection proving locked output contains no AST source, old outer decryptor, or unencrypted executable data |

The migration must not reinterpret existing short test strings as AES/ChaCha keys. A new `--key` contract should require exactly the defined high-entropy key representation (or introduce a new flag if compatibility is preferred); passphrases belong to `--password`, and recipient public keys belong to `--recipients`.

## 8. Runtime and toolchain audit

The intended Tier 3 runtime is Node.js only. The local remote machine had Node v26.14.0; Node 22 and 24 were not installed locally. Node 26's `node:crypto` ChaCha20-Poly1305 API matched the RFC 8439 ciphertext/tag, decrypted the plaintext, and rejected modified AAD. This is a local prototype result, not evidence that Node 22/24 CI has passed.

The local native toolchain was Arch Linux x86_64 with GCC 16.2.1, Clang 23.1.5, CMake 4.5.1, and Node v26.14.0. Clang/LLD can target `wasm32`; no Emscripten SDK or WASI sysroot was present. JSCloak's existing WASM VM compiler invokes Clang with `--target=wasm32 -O2 -nostdlib` (`src/native_compiler.js:285-330`). This constrains the crypto helper to a deliberately small freestanding build or a separately packaged WASM helper; it cannot assume a general WASI runtime.

The existing CI matrix remains the source of truth for supported project platforms: Ubuntu 24.04, macOS 26, and Windows 2022 with Node 22 and 24. Local provider prototypes were run only on Linux x86_64, with Node 26 for the JavaScript API check.

## 9. Phase 1 conclusion

The repository has a clear integration boundary: perform strict whole-program VM eligibility validation immediately after VM compilation, then package only the selected runtime(s) and a dedicated loader. Existing proof and custom hardening mechanisms must remain outside the cryptographic key hierarchy. The normal non-locked packager and its selective/AST behavior should remain unchanged.

**Phase 1 disposition:** audit complete; no source behavior changes; all current `--key` surfaces and residual-source paths have a recorded migration path.
