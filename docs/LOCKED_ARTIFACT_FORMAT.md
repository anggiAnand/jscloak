# JSCloak Locked Artifact Format and Key Management

**Status:** Describes the implemented v1 envelope and v1/v2 locked-payload formats. This is an implementation specification, not a promise of forward compatibility for undocumented versions.
**Implementation:** `src/crypto/envelope.js`, `src/crypto/crypto.js`, `src/crypto/locked_payload.js`, `src/packager.js`, and the minimal loader templates.
**Current suite:** ChaCha20-Poly1305 for payload and DEK wrapping; Argon2id for password-derived wrapping keys; HPKE Base mode for recipient wrapping.

## 1. Scope and security boundary

A locked artifact encrypts the serialized VM payload and packages a minimal loader that authenticates and decrypts it before parsing the locked-payload manifest or initializing an application VM tier. It does not create a trusted execution environment. A person controlling the host process can inspect or modify the loader, provider code, WebAssembly memory, native process memory, or the plaintext after successful authentication.

Publisher authenticity is provided separately by an optional detached signature sidecar. `jscloak sign` hashes the exact final artifact bytes with SHA-256 and signs a domain-separated message containing that digest and the signing-key identifier with Ed25519. `jscloak verify` recomputes the digest and validates the signature using public keys supplied out of band. The signature sidecar is versioned JSON and is not part of the encrypted payload format. Users must verify before execution; direct Node execution does not perform this check. This standalone workflow has no persistent trusted version state and therefore provides no rollback protection.

The format has three credential modes. All three wrap the same randomly generated 32-byte data-encryption key (DEK); the selected credential is not used directly as the payload key. The payload is encrypted once per artifact. Recipient mode creates one independently encapsulated DEK wrapper per recipient.

Version 1 is uncompressed. The parser rejects unsupported versions, suites, compression identifiers, flags, invalid lengths, non-canonical recipient lists, and trailing bytes.

## 2. Envelope v1

All integer fields in the envelope are unsigned little-endian values unless stated otherwise. The fixed header is 68 bytes. The variable key envelope follows it, and the ciphertext plus its 16-byte authentication tag follows the complete header.

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| 0 | 8 | Magic | ASCII `JSCLOAK` followed by `0x00` |
| 8 | 2 | Envelope version | `1` |
| 10 | 2 | Header length | Fixed header plus key-envelope bytes |
| 12 | 2 | Payload AEAD suite | `1` = ChaCha20-Poly1305 |
| 14 | 2 | VM format version | `1` |
| 16 | 1 | Key mode | `1` key, `2` password, `3` recipients |
| 17 | 1 | Compression | `0` = none |
| 18 | 2 | Flags | Reserved; must be zero |
| 20 | 16 | Bundle identifier | Random per-artifact identifier |
| 36 | 12 | Payload nonce | Random ChaCha20-Poly1305 nonce |
| 48 | 8 | Plaintext length | VM payload length |
| 56 | 8 | Ciphertext length | Equal to plaintext length; excludes tag |
| 64 | 4 | Key-envelope length | Number of bytes following the fixed header |
| 68 | variable | Key envelope | Mode-specific DEK wrapper metadata |
| `headerLength` | variable | Ciphertext and tag | Ciphertext followed by the 16-byte AEAD tag |

The entire header, including the variable key envelope, is the payload AEAD associated data (AAD). The final serialized size is `headerLength + ciphertextLength + 16`. The plaintext and ciphertext lengths must be equal because v1 does not compress. The current maximum plaintext is 256 MiB; the 16-bit header-length field bounds the complete header to 65,535 bytes.

Each artifact receives a new 16-byte bundle identifier, a fresh payload nonce, and a fresh 32-byte DEK. A caller-supplied symmetric recovery key is a wrapping key, not the DEK. `--key` without a caller-supplied build key creates a fresh random 32-byte recovery key and reports its unpadded base64url representation to standard error after the artifact is written. The returned recovery-key buffer is caller-owned and must be stored separately from the artifact.

## 3. Key-envelope modes

The wrapped DEK is always 32 bytes of plaintext plus a 16-byte ChaCha20-Poly1305 tag (48 bytes total). Key-wrap AEAD uses a fresh 12-byte nonce and the domain-separated wrap AAD defined in §4.

### 3.1 Symmetric recovery key (mode 1)

The recovery key is exactly 32 bytes. The key envelope is:

| Relative offset | Size | Field |
|---:|---:|---|
| 0 | 12 | DEK-wrap nonce |
| 12 | 48 | Encrypted DEK and tag |

At runtime, `JSCLOAK_KEY` supplies the 32-byte unpadded base64url key by default. `--key-env <name>` selects a different environment-variable name for this mode. A malformed encoded key is a credential-input error; an authentication failure is reported with the generic unlock error.

### 3.2 Password (mode 2)

The password is UTF-8 and must encode to 1–1,024 bytes. Argon2id derives a 32-byte key-encryption key (KEK) from the password and a random 16-byte salt. The key envelope is:

| Relative offset | Size | Field |
|---:|---:|---|
| 0 | 16 | Argon2id salt |
| 16 | 4 | Memory cost in KiB |
| 20 | 4 | Passes |
| 24 | 4 | Lanes |
| 28 | 12 | DEK-wrap nonce |
| 40 | 48 | Encrypted DEK and tag |

Argon2 parameters are encoded as unsigned little-endian 32-bit integers. The current default profile is 65,536 KiB memory, 3 passes, and 4 lanes. The parser and providers accept at most 65,536 KiB, 1–10 passes, and 1–16 lanes, subject to `memoryKiB >= 8 * lanes` and `memoryKiB * passes <= 262,144 KiB-passes`. The latter bounds total KDF work to 256 MiB-passes. Artifacts encoded with higher memory or total work are rejected before Argon2 runs, including artifacts created under the former 256 MiB / 10-pass maximum. This is a fixed local resource policy, not automatic calibration to available machine memory.

At build time, `--password` reads `JSCLOAK_BUILD_PASSWORD`; literal command-line passwords are not accepted. At runtime, `JSCLOAK_PASSWORD` is the environment variable. If it is absent and a controlling terminal is available, the minimal loader can request the password without consuming application stdin or writing the secret to stdout.

### 3.3 X25519 recipients (mode 3)

A build accepts 1–16 raw 32-byte X25519 public keys. The `--recipients` file is a JSON array of unpadded base64url strings. For each recipient, the sealer generates an ephemeral X25519 private key and performs HPKE Base mode using the selected suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and ChaCha20-Poly1305. HPKE wraps the 32-byte DEK, producing a 32-byte encapsulated public key (`enc`) and a 48-byte encrypted DEK plus tag.

The key envelope begins with a four-byte prefix: one recipient-count byte followed by three reserved zero bytes. It is followed by exactly `count` fixed-size entries:

| Entry-relative offset | Size | Field |
|---:|---:|---|
| 0 | 16 | First 16 bytes of SHA-256(recipient public key), used as a lookup fingerprint |
| 16 | 32 | HPKE encapsulated public key (`enc`) |
| 48 | 48 | HPKE ciphertext and tag containing the DEK |

Entries are sorted in ascending fingerprint order; duplicate fingerprints are rejected. Runtime private keys are supplied through `JSCLOAK_PRIVATE_KEYS`, a JSON array of unpadded base64url 32-byte private keys. The environment representation is capped at 4,096 UTF-8 bytes and at 16 keys. A fingerprint is a candidate lookup only: a failed HPKE authentication for one candidate does not stop later supplied private keys from being tried.

## 4. Domain separation and authentication binding

The wrap context is a canonical 34-byte sequence:

1. The 8-byte envelope magic.
2. Envelope version (u16 LE), AEAD suite (u16 LE), and VM format version (u16 LE).
3. Key mode (u8), compression identifier (u8), and zero flags (u16 LE).
4. The 16-byte bundle identifier.

The DEK-wrap AAD is the ASCII domain `JSCLOAK/KEYWRAP/V1\0` concatenated with this context. The HPKE `info` value uses the separate ASCII domain `JSCLOAK/HPKE/DEK/V1\0` concatenated with the same context; HPKE also receives the DEK-wrap AAD as its AAD. The payload AEAD uses the complete serialized header as AAD, binding the visible envelope metadata and the mode-specific key envelope to the ciphertext.

The loader structurally parses the envelope and validates KDF limits before invoking the provider. It then recovers the DEK, authenticates and decrypts the complete payload, and only after successful authentication parses the locked-payload manifest and selects an application VM tier. A structural format error is distinguishable from a credential/authentication failure. Wrong credentials and authenticated-payload damage share the generic `ERR_JSCLOAK_UNLOCK_FAILED` message. Cryptographic failure does not trigger fallback.

## 5. Locked payloads inside the envelope

The plaintext of the outer envelope is one of two locked-payload records. Both contain a UTF-8 JSON manifest followed by binary runtime material. Manifest JSON is capped at 1 MiB; the total locked payload is capped at 256 MiB.

### 5.1 Native locked payload v1

Magic: `JSCVMN1\0`. The 20-byte fixed header is:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic |
| 8 | 4 | Manifest byte length (u32 LE) |
| 12 | 8 | Native addon byte length (u64 LE) |

The manifest is followed by exactly the declared native addon bytes. Manifest version is `1` and contains the entry module id, native target platform/architecture, and module records (`id`, `vmEntryFnId`). This is a target-bound native VM artifact; it contains no application WASM VM or JavaScript VM fallback.

### 5.2 Portable locked payload v2

Magic: `JSCVMP2\0`. The 36-byte fixed header is:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic |
| 8 | 4 | Manifest byte length (u32 LE) |
| 12 | 8 | Native addon byte length (u64 LE) |
| 20 | 8 | Application WASM VM byte length (u64 LE) |
| 28 | 8 | Serialized JavaScript VM image byte length (u64 LE) |

The manifest is followed by the declared native addon bytes, WASM VM bytes, and JavaScript VM image bytes in that order. Manifest version is `2`; it contains the entry module id, a nullable native target, and module records. A native target must be present exactly when native addon bytes are present. The JavaScript VM image is required in v2; native and WASM tiers are optional. The serializer requires at least one executable tier.

The application WASM VM tier and the cryptographic WASM helper are different components. `--no-wasm` omits the application VM's WASM tier; portable locked artifacts still include the crypto-only WASM helper needed to unlock the outer envelope.

## 6. Runtime credential flow and OS storage

The minimal loader checks the selected credential environment variable first. It removes that variable from the loader's `process.env` before application execution, then copies encoded credentials into mutable byte buffers and wipes those owned copies after use. JavaScript strings and copies held by the host, shell, or runtime cannot be reliably erased by the loader.

If an environment credential is absent or fails authentication, the loader can prompt through the controlling terminal. It does not use stdin/stdout for the secret. At most two interactive attempts are made. The final authentication error is generic. Cancellation or the absence of a controlling terminal is handled separately from an incorrect credential.

`--remember` and `--forget` are runtime flags on a generated locked artifact, not build-time CLI options:

```sh
node ./dist/app.locked.js --remember
node ./dist/app.locked.js --forget
```

`--remember` offers to store only the 32-byte DEK after successful authentication. The lookup key is the first 12 bytes (24 lowercase hexadecimal characters) of SHA-256 over the ASCII domain `JSCLOAK/BUNDLE-FINGERPRINT/V1\0` concatenated with the 16-byte bundle identifier. The Linux Secret Service item uses service `com.jscloak.protected-artifact.v1` and the fingerprint as its bundle attribute. `--forget` removes that bundle's saved DEK and exits before application VM initialization. Storage uses Linux Secret Service through `secret-tool`, Windows Credential Manager, or macOS Keychain through the native provider. If the OS store is unavailable, the loader does not fall back to a plaintext file. Store availability and deletion failures are reported; `--forget` cannot promise removal when the backing OS service is inaccessible.

The remembered DEK is a convenience feature, not a second factor. A process running with the same user's access to the OS credential store may be able to retrieve it according to that platform's credential-store policy.

## 7. Build-profile composition

- **Native locked profile:** requires a native addon for the build target and packages it in a v1 locked payload. The native minimal loader requires the native crypto provider to open the outer envelope. No application WASM or JavaScript VM fallback is packaged.
- **Portable locked profile:** packages a v2 payload with the JavaScript VM image and any successfully built/selected native and application WASM tiers. Runtime selection is limited to included compatible tiers. It also carries the freestanding crypto-only WASM helper required to unlock the envelope.
- **Ordinary non-locked output:** continues to use the regular launcher and existing transformation/profile rules. It does not acquire mandatory credential prompts or envelope encryption.

All modules in a locked build must pass strict whole-module VM eligibility. Unsupported source constructs, selective compilation, AST fallbacks, prechecks, and the ordinary standard launcher are not carried into a locked artifact.

## 8. Limits and compatibility

- Envelope v1, native locked payload v1, portable locked payload v2, the ChaCha20-Poly1305 suite id, and the HPKE suite selection are versioned independently. Unknown envelope flags, versions, suites, VM versions, or compression identifiers are rejected.
- The payload and manifest are not compressed by this format.
- The cryptographic WASM helper is a Node.js runtime component, not a browser build.
- The helper's linear memory is readable by host JavaScript. Its no-import property and cleanup behaviour do not isolate it from the process owner. In the current build it exports a mutable stack pointer and heap-base global; the adapter requires the stack pointer to start at 1 MiB and the heap base to be strictly above that region before using the provider. After each exported call returns, it clears the first 1 MiB and restores the pointer. This covers provider stack bytes in the configured WASM layout, not host JavaScript copies or decrypted plaintext.
- The current package declares Node.js `>=18`; the hosted qualification matrix currently exercises Node.js 22 and 24 on Ubuntu 24.04, Windows 2022, and macOS 26. That matrix does not establish support for every Node release or OS/toolchain combination.
- HACL Packages is based on revision `05c3d8fb321ed65e3db3a6a8b853019e86fb40a2` (2024-09-30), MIT; the selected Karamel minimal headers retain Apache-2.0 notices. Monocypher is based on revision `00264d3760640524f3a542d5f14d514169ac4471` (2026-12-21); JSCloak redistributes it under BSD-2-Clause. These are upstream provenance pins with local zeroization modifications in the working source, not pristine copies; the patch scope and rebase requirements are documented in `vendor/crypto/README.md`. Preserve the upstream notices.
- HACL's selected HPKE API is documented upstream as experimental. A dependency update requires reviewing its API and license state and rerunning the project's protocol vectors, differential tests, and cross-platform provider builds.

## 9. Reproducible implementation checks

From the repository root:

```sh
npm run build:crypto-provider
npm run build:crypto-wasm-provider
node --test tests/crypto/phase3-4.test.cjs
node --test tests/crypto/phase7-runtime-integration.test.cjs
node --test tests/crypto/phase9-security.test.cjs
node --test tests/crypto/m1-zeroization.test.cjs
npm test
```

The focused suites include envelope golden fixtures and malformed-header rejection, RFC 8439 ChaCha20-Poly1305 and RFC 9180 HPKE base-mode sequence-zero vectors, Argon2id reference output, native/WASM differential cases, authentication-before-execution checks, and provider memory-cleanup regressions. Passing tests establish the checked inputs and code revisions; they do not certify the cryptographic provider or prove security against a hostile owner of the runtime.
