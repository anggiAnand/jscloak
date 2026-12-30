# Vendored cryptographic providers

This directory contains the exact pinned C source subset shared by the native Node-API and freestanding WebAssembly cryptographic provider adapters.

## HACL Packages

- Upstream: https://github.com/cryspen/hacl-packages
- Revision: 05c3d8fb321ed65e3db3a6a8b853019e86fb40a2
- Revision date: 2024-09-30
- License: MIT for HACL Packages; Karamel runtime headers carry Apache-2.0 notices.
- Source subset: Curve25519-51, HPKE Curve51/CP32/SHA256, ChaCha20, ChaCha20-Poly1305, Poly1305, HKDF, HMAC, and SHA-2. The runtime provider uses the X25519 / HKDF-SHA-256 / ChaCha20-Poly1305 HPKE suite. HACL's upstream HMAC and HKDF translation units also contain unrelated SHA-1, SHA-384, SHA-512, and BLAKE2 entry points; these were not included in the minimal provider source set because the selected HPKE suite never calls them. Instead, `src/crypto/hacl_sha256_hmac.c` and `hacl_sha256_hkdf.c` contain the unchanged upstream SHA-256 function bodies extracted from the pinned revision, with their MIT license notices retained. This removes unresolved unused-algorithm references on Windows without adding those unrelated hash implementations.

The source/API include closure consists of 33 headers. Four additional Karamel minimal-distribution headers required when GCC/Clang enables native 128-bit arithmetic are also vendored explicitly: `fstar_uint128_gcc64.h`, `FStar_UInt128.h`, `FStar_UInt_8_16_32_64.h`, and `LowStar_Endianness.h`. These live under upstream `karamel/krmllib/dist/minimal/`; the repository-wide `dist/` ignore rule otherwise excludes them, so they are force-added as a reviewed four-file dependency subset. No generated objects or unrelated distribution contents are included.
- HPKE suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305.

The upstream HPKE API is documented as experimental and subject to change. JSCloak isolates it behind `src/crypto/provider_napi.c` and `src/crypto/crypto_provider_wasm.c`; JavaScript callers use the adapter contracts, not HACL symbols. The WASM target is freestanding, has no WASI/host imports, uses a bounded 512 MiB linear memory, and exports only the provider operations listed in its builder. Upgrading this source requires rerunning RFC 8439/RFC 9180 vectors and reviewing API and authentication behavior.

## Monocypher

- Upstream: https://github.com/LoupVaillant/Monocypher
- Revision: 00264d3760640524f3a542d5f14d514169ac4471
- Revision date: 2026-12-21
- License: BSD-2-Clause OR CC0-1.0; JSCloak elects BSD-2-Clause for redistribution.

Only `monocypher.c` and `monocypher.h` are included. The used API is Argon2id v1.3 plus `crypto_wipe()` within Monocypher; JSCloak's provider adapters use the platform-aware `src/crypto/secure_zero.h` for their own temporary buffers.

## Update policy

These copies are intentionally pinned and reviewed as source dependencies. They are not auto-updated. Preserve all upstream license notices. Native and WASM builds use the same approved source files; the WASM target adds a small freestanding runtime shim and does not introduce a second cryptographic implementation. Run `npm run build:crypto-provider` and `npm run build:crypto-wasm-provider` to build the two adapters. Do not infer that API experimental status or platform support has changed without a fresh upstream review.
