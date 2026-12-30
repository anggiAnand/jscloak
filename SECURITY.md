# JSCloak Security Model

This document describes the security boundary, runtime backends, implementation mechanisms, and evidence currently available. It distinguishes observed behaviour from guarantees: JSCloak is an obfuscation tool, not a trusted execution environment.

## 1. Security boundary

**Client-side code protection is not a security boundary.** A user who controls the machine can inspect, instrument, or modify code running on it. JSCloak raises analysis cost but does not provide confidentiality for client-side code or secrets.

Do not distribute authoritative API credentials, private signing keys, database credentials, payment secrets, or authorization decisions in a client bundle. Keep those operations on a server the client does not control.

Terms such as *encrypted*, *hidden*, and *protected* refer to transformations or tested artifact properties. They do not imply that a determined analyst cannot recover the relevant information.

## 2. Build profiles and backend selection

JSCloak has two build profiles:

| Profile | Native Node-API | WebAssembly | JavaScript VM fallback |
|---|---|---|---|
| `native` (default) | Required | Not packaged | Not packaged |
| `portable` (opt-in) | Included when built | Included when built unless disabled | Included |

The native profile requires native compilation and native VM execution. A missing or incompatible native addon, a requested unavailable backend, or a native initialization failure stops execution. It does not silently downgrade to a portable tier.

The portable profile is intended for compatibility across environments. Its launcher may consider another included tier when a higher tier is absent, explicitly bypassed, or unavailable at load time. Once a native addon has loaded, VM initialization and proof errors propagate. WebAssembly decoding and initialization errors also propagate. These rules reduce accidental fallback after a detected runtime failure; they do not make backend transitions impossible to manipulate in a client-controlled process.

The former `--native-only` flag has been removed because native is now the default. Use `--profile portable` to opt into portable tiers. The `--no-compile` and `--no-wasm` options apply only where the selected profile permits those tiers to be omitted.

### Portable fallback warning

Portable builds warn that the JavaScript VM representation can be extracted from the generated artifact. If execution enters that fallback, the launcher also emits a runtime notice. `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` suppresses the notice only; it does not remove the fallback or change its security properties.

## 3. Payload transforms and cryptographic limitations

The launcher and VM backends use custom transformations to make static inspection less direct. These transformations are not standard authenticated encryption.

- The build-time variation generator is xorshift64*, seeded from an 8-byte random value unless a deterministic seed is supplied. It is not a cryptographically secure pseudorandom generator.
- Wrapper payloads use compression, substitution, a SHA-256-derived counter stream, and reversed Base64 encoding. The associated key material and inverse substitution data are embedded in the generated artifact.
- Native and WebAssembly VM images use a separate custom feedback/substitution envelope. Its CRC32 field detects accidental corruption; it does not authenticate the payload.
- Reusing a deterministic build seed reproduces corresponding generated values. Embedded runtime material can be recovered by an analyst with access to the artifact.

These mechanisms should be described as reversible obfuscation and integrity checks, not as independent cryptographic confidentiality or authenticated encryption.

### Key and precheck inputs

- `--key` is a build-time input. Command-line arguments may be exposed through process inspection, shell history, CI logs, or build tooling.
- `--key-env` selects the runtime environment variable (default `JSCLOAK_KEY`). The value is read by the client process and is therefore available to code or instrumentation in that process.
- A precheck runs locally. Its implementation and result are not a remote attestation mechanism; an analyst who controls the process can inspect or alter the check.
- The proof and key derivation use SHA-256 constructions, not a standardized password KDF, HMAC, or digital signature. Do not treat low-entropy human passwords as protected secrets.

The generated C SHA-256 implementation was compared with Node.js crypto over 21 deterministic vectors, including padding boundaries and the master-key input length. All tested vectors matched. This validates those vectors only; it does not certify the custom transformations around the hash.


## 4. Anti-debug policy

Anti-debugging is opt-in. The default is `off`. The CLI supports `--anti-debug-policy off|observe|enforce`; the legacy `--anti-debug` flag aliases `enforce` for the native profile.

| Policy | Behaviour |
|---|---|
| `off` | No anti-debug policy probes are run. |
| `observe` | Supported native signals are collected without blocking execution. |
| `enforce` | A positive signal or unavailable required probe rejects execution through the generic runtime failure path. Native profile only. |

The native detector currently checks platform-specific user-space indicators: Linux process tracing and preload state, macOS process tracing and injected-library state, and the Windows debugger-present API. Environment-variable indicators may reflect benign instrumentation; they do not prove malicious activity.

Portable enforcement is rejected because the WebAssembly and JavaScript fallback tiers do not perform the same native OS observations. Portable observation is tier-scoped and does not cover execution forced onto a non-native tier.

Detection, policy evaluation, and VM key derivation are separate. Detector results do not mutate dispatcher state or contribute to the VM master-key derivation. Enforcement uses a latched rejection rather than intentionally corrupting dispatcher state.

These checks are bypassable by a process owner, kernel-level instrumentation, a modified runtime, or a patched artifact. They are signals, not a security perimeter.


## 5. Runtime and VM hardening

The launcher checks selected host APIs and runtime properties before VM execution. The native dispatcher uses indirect dispatch, transformed opcode mappings, flattened control flow, and other analysis-cost techniques. WebAssembly moves some VM operations into a separate module, but host interaction still crosses the JavaScript bridge.

These mechanisms may obstruct straightforward inspection or tampering. They do not guarantee integrity against a user who can patch the launcher, native module, WebAssembly module, Node.js runtime, or operating system. No quantitative reverse-engineering resistance claim is made.

## 6. Image validation and resource bounds

The VM image is a little-endian record stream containing constants and function/code records. The native, WebAssembly, and JavaScript readers validate structural counts, record boundaries, constant tags, instruction widths, operand references, and branch destinations before dispatch.

The raw VM image and decompressed payload output are each bounded at 64 MiB in the tested implementation. The native/WebAssembly envelope checks a build-specific marker, raw length, and CRC32. CRC32 is a corruption check, not cryptographic authenticity.

The lifecycle tests cover selected recursion, re-entry, cleanup, and concurrent invocation cases, including a 256-active-invocation limit. These are bounded test results, not proof of general memory safety, full ECMAScript conformance, or absence of all resource-exhaustion conditions.

## 7. Cross-platform validation

The complete hosted matrix passed in [run 52554388620](https://github.com/anggiAnand/jscloak/actions/runs/52554388620) on commit `28f26cd`: Ubuntu 24.04, macOS 26, and Windows 2022 each passed on Node.js 22.x and 24.x (six of six jobs). The previously unexecuted macOS 26 / Node.js 22 job completed successfully in this run.

This validates execution of the complete build/test suite on the stated CI matrix and revision; it is not a guarantee for every operating-system release, toolchain, or runtime configuration. Some platform-specific integration fixtures remain intentionally scoped: for example, the positive anti-debug signal tests use Linux `LD_PRELOAD`. Future changes require their own hosted evidence before inheriting this validation claim.

## 8. Implementation and verification references

The mechanisms described here are implemented in `src/native_compiler.js`, `src/runtime/anti_debug.js`, `src/runtime/vm_hardening.js`, and `src/vm_image.js`. Their Phase 5 regression coverage is in `tests/vm-conformance/phase5.test.cjs`; evidence and platform limitations are tracked in `DEVELOPMENT_ROADMAP.md`.

**Operational conclusion:** The native profile removes the portable VM fallback representations, but its native binary remains extractable and the running process remains observable. The portable profile improves compatibility by including additional execution tiers, including a JavaScript fallback that is more directly inspectable. Neither profile protects secrets or authoritative decisions placed on a client-controlled machine.
