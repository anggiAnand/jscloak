# JSCloak Locked Artifact Format and Key Management

This specification defines the v1 encrypted envelope and the inner v1 (`JSCVMN1\0`) and v2 (`JSCVMP2\0`) locked-payload formats implemented by `src/crypto/envelope.js`, `src/crypto/crypto.js`, `src/crypto/locked_payload.js`, `src/packager.js`, and the minimal loaders. Undocumented versions fail closed.

## 1. Scope and cryptographic suite

Locked artifacts encrypt the serialized payload with a random 256-bit data-encryption key (DEK) per build using **ChaCha20-Poly1305**. Each credential mode wraps that DEK instead of using the credential as the payload key:

- **Mode 1 (`--key`):** ChaCha20-Poly1305 under a 32-byte recovery key.
- **Mode 2 (`--password`):** ChaCha20-Poly1305 under a 32-byte key-encryption key (KEK) derived with **Argon2id v1.3**.
- **Mode 3 (`--recipients`):** **HPKE Base mode** (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20-Poly1305`) for 1 to 16 X25519 public keys.

Version 1 leaves payloads uncompressed (`compression = 0`). The parser rejects unknown versions, suites, compression IDs, nonzero reserved fields, malformed lengths, non-canonical recipient order, and trailing bytes before running any KDF or AEAD call.

Authentication covers the payload and metadata at rest. Once unlocked, a host owner can inspect or patch plaintext in process memory.

Publisher signatures (`jscloak sign` / `jscloak verify` in `src/artifact_signature.js`) live in a separate `<artifact>.sig.json` Ed25519 sidecar over the streamed SHA-256 hash of the final `.js` file. Verification must run out of band before invoking `node`.

## 2. Envelope v1 wire layout

All integers are unsigned little-endian unless noted otherwise. Total size equals `headerLength + ciphertextLength + 16`.

| Offset | Size | Field | Value / Meaning |
|---:|---:|---|---|
| 0 | 8 | Magic | ASCII `JSCLOAK\0` (`4a53434c4f414b00`) |
| 8 | 2 | Envelope version | `1` |
| 10 | 2 | Header length | `68 + keyEnvelopeLength` (max `65,535` bytes) |
| 12 | 2 | Payload AEAD suite | `1` (ChaCha20-Poly1305) |
| 14 | 2 | Outer payload format | `1` |
| 16 | 1 | Key mode | `1` key, `2` password, `3` recipients |
| 17 | 1 | Compression | `0` (none) |
| 18 | 2 | Flags | `0` (reserved) |
| 20 | 16 | Bundle identifier | Random 16-byte ID |
| 36 | 12 | Payload nonce | Random 12-byte ChaCha20-Poly1305 nonce |
| 48 | 8 | Plaintext length | Unencrypted payload length (`1` to `256 MiB`) |
| 56 | 8 | Ciphertext length | Equal to plaintext length; excludes tag |
| 64 | 4 | Key-envelope length | Variable key-envelope byte length |
| 68 | variable | Key envelope | Mode-specific DEK wrapper |
| `headerLength` | variable | Ciphertext and tag | Encrypted payload followed by 16-byte Poly1305 tag |

Payload AEAD authenticates the entire serialized header (`headerLength` bytes, covering the fixed header and key envelope) as its associated data (AAD).

## 3. Key-envelope modes

Each wrapped DEK encrypts 32 bytes into 48 bytes (ciphertext plus 16-byte tag) with a fresh 12-byte nonce and the domain-separated `wrapAad` from Section 4.

### 3.1 Mode 1: Symmetric recovery key (60 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 12 | DEK-wrap nonce |
| 12 | 48 | Encrypted DEK and 16-byte tag |

If the caller supplies no key at build time, `--key` generates 32 random bytes and prints the unpadded base64url string once to `stderr`. At runtime, the loader reads `JSCLOAK_KEY` (or `--key-env <name>`).

### 3.2 Mode 2: Password with Argon2id (88 bytes)

Passwords are UTF-8 strings from 1 to 1,024 bytes, read from `JSCLOAK_BUILD_PASSWORD` at build time and `JSCLOAK_PASSWORD` at runtime; the CLI accepts no literal password flag.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 16 | Random Argon2id salt |
| 16 | 4 | Memory cost in KiB |
| 20 | 4 | Passes |
| 24 | 4 | Lanes |
| 28 | 12 | DEK-wrap nonce |
| 40 | 48 | Encrypted DEK and 16-byte tag |

Default Argon2id parameters are `65,536` KiB (64 MiB), `3` passes, and `4` lanes. Both the JS parser and C/WASM providers enforce fixed caps before execution: `memoryKiB` from `8 * lanes` to `65,536` KiB, `passes` from `1` to `10`, `lanes` from `1` to `16`, and total work `memoryKiB * passes <= 262,144` KiB-passes (256 MiB-passes). Artifacts exceeding these caps fail before Argon2 runs.

### 3.3 Mode 3: X25519 HPKE recipients (`4 + count * 96` bytes)

`--recipients <file.json>` accepts a JSON array of 1 to 16 unpadded base64url 32-byte X25519 public keys. Each recipient gets an independent ephemeral keypair and HPKE encapsulation of the 32-byte DEK.

The key envelope starts with `[count (u8), 0, 0, 0]`, followed by `count` records sorted in ascending order of `fingerprint` (duplicate fingerprints reject):

| Offset | Size | Field |
|---:|---:|---|
| 0 | 16 | First 16 bytes of `SHA-256(recipientPublicKey)` |
| 16 | 32 | HPKE encapsulated ephemeral key (`enc`) |
| 48 | 48 | HPKE ciphertext and 16-byte tag for the DEK |

At runtime, `JSCLOAK_PRIVATE_KEYS` takes a JSON array of up to 16 unpadded base64url 32-byte private keys (capped at 4,096 UTF-8 bytes). Matching a fingerprint triggers an HPKE open attempt; an authentication failure continues checking remaining supplied keys.

## 4. Domain separation and error handling

`wrapContext` is the canonical 34-byte header prefix:

`magic[8] || envelopeVersion[u16le] || suite[u16le] || outerFormat[u16le] || keyMode[u8] || compression[u8] || flags[u16le] || bundleId[16]`

- `wrapAad`: ASCII `"JSCLOAK/KEYWRAP/V1\0"` + `wrapContext`
- `hpkeInfo`: ASCII `"JSCLOAK/HPKE/DEK/V1\0"` + `wrapContext` (with `wrapAad` passed as HPKE AAD)

Structural format errors fail before credentials run. Credential parsing errors (invalid base64url length or malformed JSON arrays) return distinct input errors, while wrong keys, wrong passwords, and tampered AEAD payloads all return `ERR_JSCLOAK_UNLOCK_FAILED`. Authentication failure stops execution with zero fallback tiers invoked.

## 5. Inner locked payloads

Decrypting the v1 envelope yields one of two payload records containing a UTF-8 JSON manifest (max 1 MiB) and raw runtime bytes (total cap 256 MiB).

### 5.1 Native payload v1 (`JSCVMN1\0`, 20-byte header)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic (`JSCVMN1\0`) |
| 8 | 4 | Manifest byte length (`u32le`) |
| 12 | 8 | Native `.node` addon byte length (`u64le`) |

Followed by the manifest (`version: 1`, `entryId`, `target: { platform, arch }`, `modules`, optional `vmCapabilities`) and the `.node` binary.

### 5.2 Portable payload v2 (`JSCVMP2\0`, 36-byte header)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic (`JSCVMP2\0`) |
| 8 | 4 | Manifest byte length (`u32le`) |
| 12 | 8 | Native `.node` addon byte length (`u64le`) |
| 20 | 8 | Application `.wasm` VM byte length (`u64le`) |
| 28 | 8 | Serialized VM image byte length (`u64le`) |

Followed by the manifest (`version: 2`, `entryId`, nullable `nativeTarget`, `modules`, optional `vmCapabilities`), native addon bytes (required when `nativeTarget !== null`), `.wasm` VM bytes, and the `JSC`/`JSC2` VM image bytes (required, non-empty).

`--no-wasm` omits only the application `.wasm` VM tier from v2; portable locked artifacts still embed the freestanding WASM crypto helper to open the outer envelope.

## 6. Runtime credential flow and OS storage

The loader checks the mode-specific env var first, clears that entry from `process.env`, copies bytes into mutable buffers, and wipes those buffers in `finally`. If the env credential is missing or fails unlock and a controlling TTY is open, the loader prompts hidden input for up to two attempts without reading application stdin.

Passing `--remember` or `--forget` to a built locked artifact manages cached DEKs keyed by the first 12 bytes (24 lowercase hex chars) of `SHA-256("JSCLOAK/BUNDLE-FINGERPRINT/V1\0" || bundleId)` under service `com.jscloak.protected-artifact.v1`:

```sh
node ./dist/app.locked.js --remember
node ./dist/app.locked.js --forget
```

Storage uses `secret-tool` (Linux), Credential Manager (Windows), or Keychain (macOS), with no plaintext-file fallback. `--forget` exits before VM initialization. Any local process sharing user OS store access can read a saved DEK.

## 7. Upstream crypto provenance and limits

- **Vendored C sources:** `vendor/crypto/` pins HACL Packages (`05c3d8fb321ed65e3db3a6a8b853019e86fb40a2`, MIT; Karamel headers Apache-2.0) and Monocypher (`00264d3760640524f3a542d5f14d514169ac4471`, BSD-2-Clause), with local zeroization patches tracked in `vendor/crypto/README.md`. Upstream documents HACL's HPKE module as experimental; any rebase requires re-running RFC vectors and cross-provider differential tests.
- **Node.js and browser scope:** Locked loaders target Node.js (`>=18` declared; Node 22 and 24 tested across Ubuntu 24.04, Windows 2022, and macOS 26), not browsers.
- **Verification commands:**

```sh
npm run build:crypto-provider
npm run build:crypto-wasm-provider
node --test tests/crypto/phase3-4.test.cjs tests/crypto/phase7-runtime-integration.test.cjs tests/crypto/phase9-security.test.cjs tests/crypto/m1-zeroization.test.cjs
npm test
```
