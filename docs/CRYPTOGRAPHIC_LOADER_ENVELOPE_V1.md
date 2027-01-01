# JSCloak Cryptographic Envelope v1

**Status:** Implemented v1 wire format, integrated into native v1 and portable v2 locked-artifact profiles (Phase 7).
**Date:** 2026-12-30
**Wire format:** Version 1

This specification defines the v1 binary envelope for an encrypted serialized VM payload. It remains independent of the VM image encoding, but is now integrated into JSCloak's dedicated locked-artifact loaders. Native locked artifacts use the v1 payload framing; portable locked artifacts wrap the authenticated v1 envelope and their runtime tiers in the portable v2 payload framing.

## 1. Security model and invariants

A fresh random 256-bit Data Encryption Key (DEK) is generated for each artifact. The DEK encrypts the complete serialized VM image using ChaCha20-Poly1305. The chosen credential mode protects the DEK; it does not encrypt the payload directly.

Supported DEK-recovery modes:

1. **Symmetric key:** a caller-supplied 32-byte high-entropy key wraps the DEK with ChaCha20-Poly1305.
2. **Password:** Argon2id v1.3 derives a 32-byte KEK from a UTF-8 password; the KEK wraps the DEK with ChaCha20-Poly1305.
3. **Recipients:** HPKE Base mode wraps the DEK independently for one or more X25519 recipient public keys.

The payload authentication tag covers the exact serialized header, including the key envelope. The DEK wrapping operation separately authenticates a domain-separated artifact context containing the bundle ID and cryptographic mode. Authentication must succeed before any caller makes plaintext available to the VM. Phase 5/6 will enforce the packager and compiler boundary.

## 2. Binary envelope

All integers are unsigned and little-endian. There is no padding or alignment between fields. Version 1 has one fixed header followed by its key-envelope bytes, ciphertext, and a 16-byte Poly1305 tag.

```text
+----------------------+-------------------------------+
| Fixed header (68 B)  |                               |
+----------------------+                               |
| Key envelope         | headerLength - 68 bytes       |
+----------------------+-------------------------------+
| Payload ciphertext   | ciphertextLength bytes        |
+----------------------+-------------------------------+
| Poly1305 tag         | 16 bytes                       |
+----------------------+-------------------------------+
```

Total encoded size: `headerLength + ciphertextLength + 16`.

### 2.1 Fixed header layout

| Offset | Size | Field | v1 value / meaning |
|---:|---:|---|---|
| 0 | 8 | Magic | ASCII `JSCLOAK` followed by NUL: `4a53434c4f414b00` |
| 8 | 2 | Envelope version | `1` |
| 10 | 2 | Header length | Fixed header plus key-envelope byte count |
| 12 | 2 | Payload AEAD suite | `1` = ChaCha20-Poly1305 |
| 14 | 2 | VM image format | `1` for the initial serialized VM image contract |
| 16 | 1 | Key mode | `1` symmetric, `2` password, `3` recipients |
| 17 | 1 | Compression | `0` = none |
| 18 | 2 | Flags | Must be zero; unknown/nonzero critical flags reject |
| 20 | 16 | Bundle ID | Random public identifier |
| 36 | 12 | Payload nonce | Fresh random ChaCha20-Poly1305 nonce |
| 48 | 8 | Plaintext length | Serialized VM image size |
| 56 | 8 | Ciphertext length | Encrypted payload bytes, excluding the 16-byte tag |
| 64 | 4 | Key-envelope length | Number of bytes following the fixed header |

The fixed header is exactly 68 bytes. Version 1 has no extension fields or duplicate fields. Future additions require a new envelope version or an explicitly defined critical extension scheme; they must not be silently appended to v1.

Because compression is disabled and ChaCha20-Poly1305 does not expand ciphertext, `plaintextLength` must equal `ciphertextLength`. Both are limited to 256 MiB in this implementation. The header is limited to 65,535 bytes.

### 2.2 Key-envelope encoding

The key-mode byte determines exactly one key-envelope structure. There are no optional fields or unknown subfields in v1.

**Mode 1 — symmetric key (60 bytes)**

| Relative offset | Size | Meaning |
|---:|---:|---|
| 0 | 12 | DEK-wrap nonce |
| 12 | 32 | Wrapped DEK ciphertext |
| 44 | 16 | Wrapped DEK Poly1305 tag |

The credential is exactly 32 bytes. It is high-entropy key material, not an arbitrary human-readable passphrase. The API exposes `generateRecoveryKey()` and `sealPayloadWithGeneratedKey()`; the latter returns the recovery key separately from the encrypted artifact. The CLI's `--key` mode generates and prints the unpadded base64url recovery key to standard error so it can be stored separately. Callers remain responsible for protecting the returned key and wiping mutable copies when no longer needed.

**Mode 2 — password (88 bytes)**

| Relative offset | Size | Meaning |
|---:|---:|---|
| 0 | 16 | Argon2id salt |
| 16 | 4 | Memory cost in KiB |
| 20 | 4 | Pass count |
| 24 | 4 | Lane count |
| 28 | 12 | DEK-wrap nonce |
| 40 | 32 | Wrapped DEK ciphertext |
| 72 | 16 | Wrapped DEK Poly1305 tag |

The KDF is Argon2id v1.3, output length 32 bytes, with no Argon2 secret or associated-data input. Defaults are 65,536 KiB, three passes, and four lanes. Local parser/provider bounds are 8 × lanes KiB minimum, 65,536 KiB maximum, 1–10 passes, and 1–16 lanes, with `memoryKiB * passes <= 262,144 KiB-passes` (256 MiB-passes). Password input is UTF-8 and limited to 1–1,024 bytes. These values are local resource policy, not fields the parser trusts without validation. Artifacts above the current bounds, including ones produced under the former 262,144 KiB maximum, are rejected before Argon2 runs.

**Mode 3 — one or more HPKE recipients**

The key envelope begins with a 4-byte prefix:

| Relative offset | Size | Meaning |
|---:|---:|---|
| 0 | 1 | Recipient count: 1–16 |
| 1 | 3 | Reserved; must be zero |

It is followed by exactly `recipientCount` fixed-size 96-byte records:

| Record offset | Size | Meaning |
|---:|---:|---|
| 0 | 16 | Recipient fingerprint |
| 16 | 32 | HPKE encapsulated key (`enc`) |
| 48 | 32 | Wrapped DEK ciphertext |
| 80 | 16 | Wrapped DEK Poly1305 tag |

The HPKE suite is fixed for v1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, Base mode. Each recipient gets an independent fresh ephemeral X25519 private key and encapsulation.

The fingerprint is the first 16 bytes of SHA-256 over the raw 32-byte recipient X25519 public key. Records must be sorted by fingerprint in ascending byte order. Duplicate fingerprints, duplicate public keys, unknown recipient fields, and nonzero reserved bytes reject.

## 3. Authenticated context and AAD

The DEK-wrapping context is a canonical 34-byte sequence:

`magic[8] || envelopeVersion[u16le] || payloadSuite[u16le] || vmFormat[u16le] || keyMode[u8] || compression[u8] || flags[u16le] || bundleId[16]`

Symmetric and password modes use:

`keyWrapAAD = ASCII("JSCLOAK/KEYWRAP/V1") || NUL || context`

Recipient mode uses the same `keyWrapAAD` and the HPKE info:

`hpkeInfo = ASCII("JSCLOAK/HPKE/DEK/V1") || NUL || context`

The HPKE AEAD AAD is `keyWrapAAD`.

Payload encryption uses the entire serialized header—fixed header and all key-envelope bytes—as its AAD. The receiver reconstructs this as the exact byte sequence preceding the payload ciphertext. Do not reserialize parsed fields to create payload AAD: use the exact authenticated header bytes from the envelope.

This separation avoids circular dependencies. DEK wrapping does not depend on the final payload nonce/length fields, while the payload tag authenticates every key-envelope byte and all payload metadata.

## 4. Cryptographic construction

| Operation | Construction |
|---|---|
| Payload encryption | ChaCha20-Poly1305, fresh 32-byte DEK, fresh 12-byte nonce |
| Symmetric DEK wrap | ChaCha20-Poly1305 under caller's 32-byte key, fresh 12-byte nonce |
| Password KEK | Argon2id v1.3, 32-byte output, 16-byte random salt |
| Password DEK wrap | ChaCha20-Poly1305 under Argon2id KEK, fresh 12-byte nonce |
| Recipient DEK wrap | RFC 9180 HPKE Base mode, fixed v1 suite |
| Recipient fingerprint | SHA-256(raw X25519 public key), first 16 bytes |
| Randomness | Operating-system CSPRNG through Node `crypto.randomBytes()` |

The payload tag is stored adjacent to the payload ciphertext and excluded from the header's ciphertext length. The wrapped-DEK tags are stored adjacent to their wrapped ciphertexts inside the key envelope.

No fast unsalted password hash, custom stream cipher, S-box, CRC32, or proprietary recipient protocol participates in v1 cryptographic protection.

## 5. Parser rules and rejection behavior

The reference parser validates all structural fields before any KDF or decryption operation:

- exact magic and supported envelope version;
- exact fixed-header length, key-envelope length, and total file length;
- supported payload suite, VM format, key mode, and compression identifier;
- zero reserved flags and recipient reserved bytes;
- safe integer conversion and payload size caps before allocation;
- exact ciphertext/plaintext length equality for uncompressed v1;
- exact key-envelope length for its selected mode;
- Argon2id resource bounds;
- recipient count, record lengths, canonical sort order, and uniqueness.

Trailing bytes, truncation, unknown versions, unknown suites, unknown key modes, unknown compression, and nonzero critical flags are rejected. v1 has no noncritical extension mechanism.

Authentication failure during credential unwrap or payload decryption returns the same generic unlock error from the JavaScript envelope API. Structural parse errors remain distinguishable because they occur before credentials are processed. The packager/runtime must not turn either class of failure into a plaintext or AST fallback.

## 6. Phase 4 provider adapter

The native provider is exposed through Node-API in `src/crypto/provider_napi.c`. It exports:

- `aeadEncrypt(key, nonce, aad, plaintext)`
- `aeadDecrypt(key, nonce, aad, ciphertextAndTag)`
- `argon2id(passwordBytes, salt, memoryKiB, passes, lanes)`
- `hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext)`
- `hpkeOpen(enc, recipientPrivateKey, info, aad, ciphertextAndTag)`
- `x25519Public(privateKey)`
- `wipe(buffer)`

The JavaScript orchestration in `src/crypto/crypto.js` generates random DEKs, nonces, salts, bundle IDs, and per-recipient ephemeral private keys using Node's OS-backed CSPRNG. It then creates the key envelope, serializes the authenticated header, encrypts the payload, and provides the matching open path. Temporary copied key material is wiped on return/failure paths.

Provider sources are pinned under `vendor/crypto/`. HACL's upstream HPKE API is experimental; this implementation deliberately accepts that dependency risk and isolates it behind the JSCloak Node-API contract. Experimental status did not block Phase 4 mechanism implementation. Any provider upgrade must rerun the vector, negative-authentication, and cross-mode interoperability suite.

Build the native provider with:

`node scripts/build-crypto-provider.js`

**Implementation and qualification status:** The cryptographic provider and locked-loader integration now include native and freestanding-WASM adapters, a dedicated minimal loader, strict whole-module VM eligibility, portable runtime tiers, and TTY/OS credential-store workflows. The integrated revision passed all six Ubuntu 24.04 / Windows 2022 / macOS 26 × Node 22/24 jobs in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150). The API and provider details in this document remain version-specific; HACL's selected HPKE API is documented upstream as experimental.

## 7. Known v1 limitations

- No compression; v1 only accepts `compression=0`.
- No browser runtime.
- Credential UX is implemented by the minimal loader: mode-specific environment variables, hidden controlling-terminal prompts with bounded retries, and optional `--remember`/`--forget` integration with the platform credential store. Recovery-key export is build-time output to standard error; there is no generalized key-management or import service.
- No signature, anti-rollback service, remote revocation, or machine binding.
- Decryption necessarily makes plaintext available to the local process; encryption does not prevent a machine owner from inspecting authorized plaintext.
- The current hosted provider/loader matrix covers Ubuntu 24.04, Windows 2022, and macOS 26 on Node.js 22.x and 24.x. This does not imply support for every Node release or every platform/toolchain combination.
