# JSCloak Cryptographic Envelope v1

**Wire format:** Version 1 (implemented in `src/crypto/envelope.js` and `src/crypto/crypto.js`)

This document specifies the binary envelope format that wraps native (`v1`) and portable (`v2`) locked payloads. See [LOCKED_ARTIFACT_FORMAT.md](LOCKED_ARTIFACT_FORMAT.md) for the full payload framing, credential prompt, and OS-store contract.

## 1. Key hierarchy and invariants

Each build generates a random 256-bit data-encryption key (DEK), a 16-byte bundle identifier, and fresh 12-byte ChaCha20-Poly1305 nonces:

1. **Payload encryption:** ChaCha20-Poly1305 encrypts the inner locked payload under the DEK using the full serialized header as AAD.
2. **DEK wrapping:** One of three key modes protects the 32-byte DEK using domain-separated AAD:
   - **Symmetric key (mode `1`):** ChaCha20-Poly1305 under a 32-byte recovery key.
   - **Password (mode `2`):** Argon2id v1.3 derives a 32-byte KEK from a 1 to 1,024-byte UTF-8 password and 16-byte salt; ChaCha20-Poly1305 wraps the DEK under that KEK.
   - **Recipients (mode `3`):** RFC 9180 HPKE Base mode (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20-Poly1305`) wraps the DEK per X25519 recipient public key.

Callers must authenticate the complete envelope before exposing plaintext to any VM runtime. Failed authentication aborts execution with zero fallback tiers invoked.

## 2. Wire format

All integers are unsigned little-endian with no padding between fields:

```text
+----------------------+---------------------------------+
| Fixed header (68 B)  |                                 |
+----------------------+                                 |
| Key envelope         | headerLength - 68 bytes         |
+----------------------+---------------------------------+
| Payload ciphertext   | ciphertextLength bytes          |
+----------------------+---------------------------------+
| Poly1305 tag         | 16 bytes                        |
+----------------------+---------------------------------+
```

Total byte length: `headerLength + ciphertextLength + 16`.

### 2.1 Fixed header (68 bytes)

| Offset | Size | Field | v1 Constraint |
|---:|---:|---|---|
| 0 | 8 | Magic | `JSCLOAK\0` (`4a53434c4f414b00`) |
| 8 | 2 | Envelope version | `1` |
| 10 | 2 | Header length | `68 + keyEnvelopeLength`, max `65,535` |
| 12 | 2 | Payload AEAD suite | `1` (ChaCha20-Poly1305) |
| 14 | 2 | Outer payload version | `1` |
| 16 | 1 | Key mode | `1` symmetric, `2` password, `3` recipients |
| 17 | 1 | Compression | `0` (none) |
| 18 | 2 | Flags | Must be `0` |
| 20 | 16 | Bundle ID | Random per-artifact identifier |
| 36 | 12 | Payload nonce | Random 12-byte nonce |
| 48 | 8 | Plaintext length | `1` to `256 MiB` |
| 56 | 8 | Ciphertext length | Must equal `plaintextLength` |
| 64 | 4 | Key-envelope length | Variable key-envelope size |

Version 1 has no trailing extensions or optional flags. Future changes require incrementing `envelopeVersion`.

### 2.2 Key-envelope layouts

**Mode 1: Symmetric key (60 bytes)**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 12 | DEK-wrap nonce |
| 12 | 32 | Wrapped DEK ciphertext |
| 44 | 16 | Wrapped DEK Poly1305 tag |

`sealPayloadWithGeneratedKey()` generates the 32-byte key and returns it separate from the envelope. The CLI `--key` option prints the unpadded base64url key to `stderr`.

**Mode 2: Password with Argon2id (88 bytes)**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 16 | Argon2id salt |
| 16 | 4 | Memory cost in KiB (`memoryKiB`) |
| 20 | 4 | Passes (`passes`) |
| 24 | 4 | Lanes (`lanes`) |
| 28 | 12 | DEK-wrap nonce |
| 40 | 32 | Wrapped DEK ciphertext |
| 72 | 16 | Wrapped DEK Poly1305 tag |

Defaults are `65,536` KiB, `3` passes, and `4` lanes. Local policy enforces `8 * lanes <= memoryKiB <= 65,536`, `1 <= passes <= 10`, `1 <= lanes <= 16`, and `memoryKiB * passes <= 262,144` KiB-passes (256 MiB-passes) before calling Argon2id.

**Mode 3: HPKE recipients (`4 + count * 96` bytes)**

The 4-byte prefix stores `recipientCount` (`1` to `16`) in byte `0` and three `0x00` bytes in bytes `1..3`, followed by `recipientCount` 96-byte records sorted in ascending order of `fingerprint`:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 16 | `SHA-256(recipientPublicKey)[0..16]` |
| 16 | 32 | HPKE encapsulated key (`enc`) |
| 48 | 32 | Wrapped DEK ciphertext |
| 80 | 16 | Wrapped DEK Poly1305 tag |

Each recipient record receives a fresh ephemeral X25519 private key generated from Node's `crypto.randomBytes()`.

## 3. Domain separation and AAD

The 34-byte wrap context prevents cross-mode or cross-bundle ciphertext reuse:

```text
wrapContext = magic[8] || envelopeVersion[u16le] || payloadSuite[u16le] ||
              outerPayloadVersion[u16le] || keyMode[u8] || compression[u8] ||
              flags[u16le] || bundleId[16]
keyWrapAAD  = ASCII("JSCLOAK/KEYWRAP/V1\0") || wrapContext
hpkeInfo    = ASCII("JSCLOAK/HPKE/DEK/V1\0") || wrapContext
```

- Symmetric and password DEK wrapping pass `keyWrapAAD` as ChaCha20-Poly1305 AAD.
- HPKE recipient wrapping passes `hpkeInfo` as HPKE `info` and `keyWrapAAD` as HPKE AAD.
- Payload encryption passes the exact serialized header (`0..headerLength`) read from the envelope without reserializing parsed fields.

## 4. Provider contract

Both `src/crypto/provider_napi.c` and `src/crypto/wasm_provider.js` expose the same seven primitives:

- `aeadEncrypt(key, nonce, aad, plaintext)`
- `aeadDecrypt(key, nonce, aad, ciphertextAndTag)`
- `argon2id(passwordBytes, salt, memoryKiB, passes, lanes)`
- `hpkeSeal(ephemeralPrivateKey, recipientPublicKey, info, aad, plaintext)`
- `hpkeOpen(enc, recipientPrivateKey, info, aad, ciphertextAndTag)`
- `x25519Public(privateKey)`
- `wipe(buffer)`

No SHA-256 counter stream, custom S-box, or CRC32 check participates in v1 envelope protection. Build the providers with:

```sh
npm run build:crypto-provider
npm run build:crypto-wasm-provider
```
