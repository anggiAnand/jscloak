# JSCloak

[![CI](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml/badge.svg?branch=testing&event=push)](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml?query=branch%3Atesting+event%3Apush)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

JSCloak is a JavaScript and TypeScript code obfuscator and packager for Node.js. It combines AST transforms, whole-program bytecode compilation into a native Node-API VM, and optional authenticated encryption for locked builds.

> **Security boundary:** Client-side obfuscation raises the cost of casual inspection. A person who controls the machine running the bundle can inspect, instrument, and patch process memory after execution begins. Keep authoritative authorization checks and long-lived secrets on infrastructure you control.

## Table of Contents

- [Features](#features)
- [How It Works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Presets and Profiles](#presets-and-profiles)
- [Locked Artifacts](#locked-artifacts)
- [Detached Signatures](#detached-signatures)
- [CLI Reference](#cli-reference)
- [Testing](#testing)
- [Project Layout](#project-layout)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Module bundling and TypeScript lowering:** Resolves local CommonJS, ESM, and JSON imports from an entry point and lowers modern syntax to ES5 primitives.
- **Whole-program bytecode VM:** Compiles bundled modules into per-build diversified bytecode (`JSC2` with constant-pool permutation and fused constant-binary operations) and rejects unsupported constructs before packaging.
- **Native Node-API and portable WASM/JS tiers:** Runs bytecode inside a compiled `.node` addon by default, with an opt-in portable profile that adds a `.wasm` interpreter and a JavaScript VM tier.
- **Dispatcher hardening and anti-debug:** Applies mixed boolean-arithmetic (MBA) state transitions, 256-slot indirect handler dispatch, handler cloning (`intense`), and opt-in OS tracer/debugger probes in native builds.
- **Authenticated locked artifacts:** Encrypts the packaged VM payload with ChaCha20-Poly1305 behind a per-build 32-byte data-encryption key (DEK), wrapped via recovery key, Argon2id password, or X25519 HPKE recipients.
- **Launcher transforms and Ed25519 signing:** Obfuscates the outer JavaScript bootstrap, compacts output with Terser, and supports detached Ed25519 artifact signing and verification.

## How It Works

1. `src/bundler.js` collects all local modules reachable from your entry file.
2. `src/lowerer.js` rewrites local `require` calls, `import.meta`, and modern syntax (including TypeScript) into ES5 primitives.
3. `src/ast_obf.js` applies optional source identifier renaming, constant encoding, and control-flow flattening.
4. `src/vm_compiler.js` compiles the bundle into a serialized VM image (`v1` or `JSC2` `v2`) and permutes constants and fuses eligible constant binary sequences.
5. `src/native_compiler.js` builds the native `.node` addon and, under `--profile portable`, the `.wasm` runtime.
6. `src/packager.js`, `src/runtime/loader_obfuscator.js`, and `src/runtime/finalizer.js` assemble, obfuscate, and finalize the single-file Node.js artifact.

## Requirements

- **Node.js 18 or later** (CI tests Node.js 22.x and 24.x).
- **C compiler and Node headers** (`gcc`, `clang`, or `cc`, plus `node_api.h`) for native `.node` builds. On Windows, you also need matching `node.lib` (`NODE_INCLUDE_DIR` and `NODE_LIB_FILE` or `NODE_LIB_DIR` override auto-discovery).
- **Clang and `wasm-ld`** to build the portable `.wasm` VM tier and the freestanding WASM crypto helper.
- **`binutils` (`nm`, `strings`, and `objdump` on Windows)** to run the native inspection checks in `npm test`.
- **TypeScript 5 or later** (optional peer dependency) when bundling `.ts` inputs or running the full test suite.

## Installation

Clone the repository and install runtime dependencies (`terser`):

```sh
git clone https://github.com/anggiAnand/jscloak.git
cd jscloak
npm install
```

Install TypeScript if you process `.ts` files or run the test suite:

```sh
npm install --no-save --no-package-lock typescript@5.9.3
```

You can invoke `node jscloak.js` from the repository root without a global install.

## Usage

Protect a JavaScript file with the default `standard` preset and `native` profile:

```sh
node jscloak.js ./app.js -o ./dist/app.protected.js
```

Use the `maximum` preset (native-only with intense VM hardening):

```sh
node jscloak.js ./app.js --preset maximum -o ./dist/app.maximum.js
```

Protect a TypeScript entry point and preserve exported names:

```sh
node jscloak.js ./app.ts --root ./ --preserve createClient,PublicError -o ./dist/app.protected.js
```

Inspect all CLI flags:

```sh
node jscloak.js --help
```

## Presets and Profiles

Presets define your protection policy. Profiles define which VM backends JSCloak packages.

| Preset | Profile | Native `.node` | Application `.wasm` | JS VM Tier | VM Hardening |
|---|---|---|---|---|---|
| `standard` (default) | `native` (default) | Required | Omitted | Omitted | `standard` (configurable) |
| `standard` | `portable` | Included if built | Included unless `--no-wasm` | Included | `standard` (configurable) |
| `maximum` | Locked to `native` | Required | Omitted | Omitted | Locked to `intense` |

`maximum` rejects `--profile portable`, `--no-compile`, `--no-vm`, or any `--vm-hardening` value other than `intense`.

```sh
# Standard preset with portable backends (.node + .wasm + JS VM)
node jscloak.js ./app.js --preset standard --profile portable -o ./dist/app.portable.js

# Maximum preset (native-only, intense hardening)
node jscloak.js ./app.js --preset maximum -o ./dist/app.maximum.js
```

- **Launcher formatting (`--no-minify`):** Retains readable launcher formatting and skips Terser local-name mangling. VM compilation, syntax validation, and `--loader-obfuscation` transforms (`off`, `standard`, `aggressive`) still run.
- **AST-only mode (`--no-vm`):** Skips bytecode compilation and applies AST transforms only. It operates outside `standard` and `maximum` VM guarantees and rejects `--legacy-key-proof` and `--precheck`.
- **Portable runtime toggles:** When testing a `portable` bundle, set `JSCLOAK_FORCE_WASM=1` to skip `.node` and run `.wasm`, `JSCLOAK_FALLBACK=1` to run the JavaScript VM tier, or `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` to silence the fallback stderr notice.

## Locked Artifacts

Adding `--key`, `--password`, or `--recipients` switches JSCloak to a dedicated minimal loader that encrypts the VM payload with ChaCha20-Poly1305 before emission. Locked builds reject selective/AST fallbacks and prechecks, and refuse to run if authentication fails.

```sh
# Symmetric 32-byte recovery key (printed once to stderr as unpadded base64url)
node jscloak.js ./app.js --key -o ./dist/app.locked.js

# Argon2id passphrase mode
JSCLOAK_BUILD_PASSWORD="correct-horse-battery" node jscloak.js ./app.js --password -o ./dist/app.locked.js

# X25519 HPKE multi-recipient mode (JSON array of 1 to 16 raw 32-byte base64url public keys)
node jscloak.js ./app.js --recipients ./customers.json -o ./dist/app.locked.js
```

For `--recipients`, supply raw 32-byte X25519 keys encoded as unpadded 43-character base64url strings (SPKI/PKCS8 PEM files are rejected). You can generate a raw keypair with Node's `crypto.generateKeyPairSync("x25519")` by extracting the trailing 32 bytes of DER (`spki` for `customers.json` and `pkcs8` for `JSCLOAK_PRIVATE_KEYS`).

At runtime, supply the credential through the corresponding environment variable (`JSCLOAK_KEY`, a custom `--key-env`, `JSCLOAK_PASSWORD`, or `JSCLOAK_PRIVATE_KEYS` JSON array). If no environment credential succeeds and a controlling terminal is present, the loader prompts up to two times without touching application stdin or stdout.

Locked artifacts accept two runtime storage flags before VM startup:

```sh
node ./dist/app.locked.js --remember
node ./dist/app.locked.js --forget
```

`--remember` requires unlocking the artifact first and, when a controlling TTY is present, prompts `[y/N]` to store the 32-byte DEK in Linux Secret Service (`secret-tool`), Windows Credential Manager, or macOS Keychain. `--forget` deletes the stored DEK for that bundle and exits.

> **Breaking change from legacy builds:** `--key` no longer accepts an inline string or acts as a proof-only check. Pass `--legacy-key-proof` (with `JSCLOAK_BUILD_LEGACY_KEY` / `JSCLOAK_LEGACY_KEY`) on non-locked builds to opt into the old proof behavior.

See [docs/LOCKED_ARTIFACT_FORMAT.md](docs/LOCKED_ARTIFACT_FORMAT.md) and [docs/CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md](docs/CRYPTOGRAPHIC_LOADER_ENVELOPE_V1.md) for wire layout and key-derivation limits.

## Detached Signatures

Use `sign` and `verify` to attach an out-of-band Ed25519 signature over the SHA-256 digest of the final `.js` artifact:

```sh
node jscloak.js sign ./dist/app.locked.js --key ./release-private.pem [--signature ./custom.sig.json]
node jscloak.js verify ./dist/app.locked.js --key ./trusted-public.pem [--signature ./custom.sig.json]
```

By default, JSCloak writes `<artifact>.sig.json` and refuses to overwrite an existing signature file. You can pass `--key` multiple times during `verify` for key rotation and set `JSCLOAK_SIGNING_KEY_PASSPHRASE` when signing with an encrypted PEM key. Running `node ./dist/app.locked.js` skips signature verification, so run `verify` in your deployment check before executing the artifact.

## CLI Reference

| Option | Description |
|---|---|
| `-o, --output <file>` | Output file path |
| `-r, --root <dir>` | Project root directory for relative imports |
| `-p, --preserve <names>` | Comma-separated identifier names to preserve |
| `--compiler <cc>` | C compiler (`gcc`, `clang`, or `cc`) |
| `--preset <name>` | Protection preset: `standard` (default) or `maximum` |
| `--profile <name>` | Runtime profile: `native` (default) or `portable` |
| `--vm-hardening <lvl>` | VM hardening level: `off`, `standard` (default), or `intense` |
| `--anti-debug` | Enable anti-debug checks (`native` profile only) |
| `--anti-debug-policy <mode>` | Anti-debug policy: `off` (default), `observe`, or `enforce` |
| `--key` | Encrypt output with a generated 32-byte recovery key (also accepts Ed25519 PEM path under `sign`/`verify`) |
| `--key-env <var>` | Runtime environment variable for `--key` (default: `JSCLOAK_KEY`) |
| `--signature <file>` | Override default `<artifact>.sig.json` path under `sign` and `verify` |
| `--password` | Encrypt output with Argon2id using `JSCLOAK_BUILD_PASSWORD` |
| `--recipients <file.json>` | Encrypt output for 1 to 16 X25519 public keys (base64url JSON array) |
| `--legacy-key-proof` | Legacy runtime key check for non-locked builds (not encryption) |
| `--legacy-key-env <var>` | Runtime variable for legacy proof (default: `JSCLOAK_LEGACY_KEY`) |
| `--legacy-key-build-env <var>` | Build variable for legacy proof (default: `JSCLOAK_BUILD_LEGACY_KEY`) |
| `--precheck <file.js>` | Pre-initialization JS check script (standard builds) |
| `--precheck-expected <val>` | Expected return value for `--precheck` / `@cloak-precheck` |
| `--no-compile` | Skip native addon build (`portable` profile) |
| `--no-wasm` | Skip application `.wasm` runtime (`portable` profile) |
| `--no-vm` | Skip VM compilation and apply AST transforms only |
| `--no-minify` | Keep unminified launcher formatting |
| `--loader-obfuscation <level>` | Launcher obfuscation: `off`, `standard` (default), or `aggressive` |
| `--no-rename` | Skip identifier renaming |
| `--no-const-enc` | Skip source constant encoding |
| `--no-flatten` | Skip control-flow flattening |
| `--debug-telemetry` | Enable diagnostics when `JSCLOAK_DEBUG=1` |
| `--force-recloak` | Allow re-processing an already-protected artifact |
| `--seed <int>` | Deterministic PRNG seed |
| `-q, --quiet` | Suppress build status output |
| `-v, --version` | Print version and exit |
| `-h, --help` | Print CLI help and exit |

## Testing

Build the native and WASM cryptographic providers (if modifying files under `src/crypto/` or `vendor/crypto/`) and run the full test suite:

```sh
npm run build:crypto-provider
npm run build:crypto-wasm-provider
npm test
```

The hosted matrix in [.github/workflows/ci.yml](.github/workflows/ci.yml) runs `ubuntu-24.04`, `windows-2022`, and `macos-26` on Node.js 22.x and 24.x. All six jobs passed on commit `f698aa3` in [run 53208973649](https://github.com/anggiAnand/jscloak/actions/runs/53208973649).

## Project Layout

| Path | Role |
|---|---|
| `jscloak.js` | CLI parser, `sign`/`verify` subcommands, and build orchestrator |
| `src/bundler.js` | Dependency graph traversal and CJS/ESM/JSON collection |
| `src/lowerer.js` | TypeScript and modern JS syntax lowering |
| `src/ast_obf.js` | Identifier renaming, constant encoding, and AST control-flow flattening |
| `src/vm_compiler.js` | Bytecode compiler and post-compile diversification passes |
| `src/vm_image.js` | Versioned (`v1` / `JSC2` `v2`) image serializer and C/JS validators |
| `src/native_compiler.js` | Native `.node` and `wasm32` C compilation wrapper |
| `src/packager.js` | Standard and locked artifact assembly |
| `src/artifact_signature.js` | Detached Ed25519 signing and verification |
| `src/crypto/` | Envelope v1, locked payload framing, HACL/Monocypher N-API and WASM providers |
| `src/runtime/` | Native/WASM/JS VM templates, minimal loaders, anti-debug probes, and finalizer |
| `scripts/` | Build scripts for the native and WASM crypto providers |
| `tests/` | Conformance, diversification, security, signature, and integration suites |
| `docs/` | Security model, binary format specifications, and development records |

## Security

Read [docs/SECURITY.md](docs/SECURITY.md) for the full threat model, backend isolation details, cryptographic limitations, and tested behavior.

## Contributing

Open an issue or pull request targeting `main` with a reproduction, updated tests, and exact `npm test` results (including Node.js version, OS, and compiler). Avoid committing generated bundles, compiled binaries, `.env` files, or credentials.

Report security issues through GitHub Security Advisories instead of filing public issues.

## License

MIT. See [LICENSE](LICENSE).
