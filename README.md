# JSCloak

[![CI](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml)

**JSCloak** is a JavaScript and TypeScript obfuscation tool combining source transformation with a custom bytecode virtual machine. It is designed to increase the effort required to inspect or modify distributed client-side code.

> **Security boundary:** Obfuscation does not make client-side code or embedded secrets inaccessible to a person who controls the machine on which it runs. Keep authoritative authorization decisions and long-lived secrets on infrastructure you control.

## Contents

| Section | Description |
|---|---|
| [Features](#features) | High-level capabilities |
| [How it works](#how-it-works) | Build pipeline overview |
| [Requirements](#requirements) | Runtime and toolchain prerequisites |
| [Installation](#installation) | Get the project running |
| [Quick start](#quick-start) | Basic usage |
| [Build profiles](#build-profiles) | Native and portable output |
| [CLI reference](#cli-reference) | Common command-line options |
| [Testing](#testing) | Run tests and CI |
| [Project layout](#project-layout) | Main source directories |
| [Security](#security) | Threat model and implementation details |
| [Contributing](#contributing) | Contribution workflow |
| [License](#license) | License terms |

## Features

- JavaScript and TypeScript input with local module bundling.
- AST-based transformations, including identifier renaming, constant transformation, and control-flow flattening.
- Selective compilation of eligible functions into a custom bytecode VM.
- Native Node-API execution, with an optional portable profile.
- Configurable runtime checks and anti-debug policy.
- Optional authenticated locked artifacts using ChaCha20-Poly1305, Argon2id, and HPKE recipient wrapping.
- Authenticated locked artifacts with strict whole-module VM eligibility; native and portable profiles use a dedicated minimal loader and never emit an AST source fallback.
- Cross-platform build and test automation for supported Node.js environments.

JSCloak is a build-time tool. It does not replace server-side authorization, secret management, code signing, or operating-system isolation.

## How it works

1. **Collect modules** reachable from the selected entry point.
2. **Lower syntax** into the supported compilation subset.
3. **Transform the AST** according to the selected options.
4. **Compile eligible functions** into the custom VM representation.
5. **Build and package runtime components** for the selected profile.
6. **Initialize the generated program** with runtime validation and backend selection.

Not every JavaScript construct is eligible for VM compilation. Selective compilation and compatibility checks determine which functions can be represented by the VM. See [SECURITY.md](SECURITY.md) for backend behaviour and limitations.

## Requirements

- **Node.js 18 or later.**
- **A supported C toolchain** and matching Node.js headers for native builds.
- **Clang/LLVM and wasm-ld** when building the portable WebAssembly tier.
- **TypeScript 5 or later** when processing TypeScript input or running TypeScript-dependent fixtures. TypeScript is an optional peer dependency.

Toolchain availability varies by platform. Consult the [CI workflow](.github/workflows/ci.yml) and its completed runs for current validation evidence.

## Installation

Clone the repository:

```sh
git clone https://github.com/anggiAnand/jscloak.git
cd jscloak
```

Install TypeScript if your project uses TypeScript or you want to run the TypeScript integration fixtures:

```sh
npm install --no-save --no-package-lock typescript@5
```

The CLI can be invoked directly with Node.js; no global installation is required.

## Quick start

Protect a JavaScript entry point:

```sh
node jscloak.js ./src/index.js --output ./dist/index.protected.js
```

For TypeScript input:

```sh
node jscloak.js ./src/index.ts --root ./ --output ./dist/index.protected.js
```

Preserve names that must remain stable across an API boundary:

```sh
node jscloak.js ./src/index.js --preserve createClient,PublicError
```

Show all available options:

```sh
node jscloak.js --help
```

## Build profiles

JSCloak provides two build profiles:

- **native (default):** requires a successful native Node-API build and does not package the portable WebAssembly or JavaScript VM fallback tiers.
- **portable (explicit opt-in):** packages the native tier when available, a WebAssembly VM tier unless `--no-wasm` is selected, and a JavaScript VM fallback. The JavaScript fallback is more inspectable and is accompanied by a warning.

Choose the profile explicitly when portability is required:

```sh
node jscloak.js ./src/index.js --profile portable --output ./dist/index.portable.js
```

The portable profile is a compatibility option, not an equivalent security boundary. Backend selection and failure handling are described in [SECURITY.md](SECURITY.md).

### Locked artifacts

The locked-artifact path is independent of ordinary obfuscation output and has profile-specific payload formats. The native profile emits a v1 payload for its platform-bound native VM; the portable profile emits a v2 payload containing the available native and WASM VM tiers plus an encrypted JavaScript VM image. Both require every bundled module to compile into the VM before packaging; neither emits an AST-source fallback. Portable locked artifacts warn on stderr if execution actually selects the JavaScript VM tier; `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` suppresses only that notice.

    node jscloak.js ./src/index.js --key --output ./dist/index.locked.js

The build generates a random 32-byte recovery key and reports it separately on standard error. Store it outside the artifact. At runtime, provide its unpadded base64url value through JSCLOAK_KEY (or a custom name selected with --key-env). Do not put the recovery key in source control, artifact text, shell history, or process arguments.

Alternative credentials are selected with --password or --recipients <file.json>. Password builds read JSCLOAK_BUILD_PASSWORD; the resulting program reads JSCLOAK_PASSWORD. Recipient files contain a JSON array of 1–16 raw X25519 public keys encoded as unpadded base64url strings; the running program reads the matching private keys from JSCLOAK_PRIVATE_KEYS, also as a JSON array of base64url strings (up to 4,096 UTF-8 bytes). Credential UX, interactive TTY input, and OS credential storage are not yet implemented.

Locked builds run a strict whole-module VM eligibility pass immediately after bytecode compilation and before native compilation or artifact emission. Every bundled module—including imported modules and JSON module wrappers—must have a complete VM entry in the serialized image. The validator rejects unsupported constructs with the source module, function name, optional line/column, and reason; it also rejects @cloak-ast, async generators, prechecks, --selective, --vm-only, and --skip-vm. Ineligible builds fail before a loader artifact is written. Ordinary non-locked selective compilation remains unchanged. The v1 payload is not compressed. A local machine owner can still instrument the loader and inspect decrypted material in process memory; locked mode is not a substitute for server-side secrets or authorization. The decrypted native addon is staged in a temporary file for loading: POSIX unlinks it after dlopen, while Windows cleanup is retried at process exit because the mapped file may remain locked.

The meaning of --key has changed: it now enables 32-byte symmetric envelope encryption and takes no argument. The former proof-only behavior is isolated behind --legacy-key-proof for standard, non-locked artifacts and is not encryption.

## CLI reference

| Option | Description |
|---|---|
| `-o, --output <file>` | Output protected JavaScript file. |
| `-r, --root <dir>` | Project root for resolving local imports. |
| `-p, --preserve <names>` | Comma-separated names excluded from renaming. |
| `--compiler <cc>` | Select a compatible C compiler. |
| `--profile <name>` | Build profile: `native` (default) or `portable`. |
| `--vm-hardening <level>` | Dispatcher hardening level. |
| `--anti-debug-policy <mode>` | Anti-debug policy: `off`, `observe`, or `enforce`. |
| `--anti-debug` | Compatibility alias for the enforcing policy. |
| --key | Build a locked artifact with a generated 32-byte recovery key; no argument. |
| --key-env <name> | Runtime variable for symmetric recovery key; defaults to JSCLOAK_KEY. |
| --password | Build a password-locked artifact using JSCLOAK_BUILD_PASSWORD; runtime uses JSCLOAK_PASSWORD. |
| --recipients <file.json> | Build for 1–16 X25519 recipients from a base64url JSON array. |
| --legacy-key-proof | Retain the former local proof-only behavior for standard builds; not encryption. |
| --legacy-key-env <name> | Runtime variable for the legacy proof; defaults to JSCLOAK_LEGACY_KEY. |
| --legacy-key-build-env <name> | Build-time variable for the legacy proof; defaults to JSCLOAK_BUILD_LEGACY_KEY. |
| `--precheck <file.js>` | Load a pre-initialization JavaScript check. |
| `--precheck-expected <value>` | Expected precheck result. |
| `--no-compile` | Skip native compilation where the selected profile permits it. |
| `--no-wasm` | Skip the portable WebAssembly VM tier. Portable locked artifacts still embed the crypto-only WASM helper needed for password/recipient unlocking. |
| `--no-vm` | Disable VM compilation and use AST transformations only. |
| `--selective` | Virtualize selected or annotated functions only. |
| `--vm-only <names>` | Functions to force into the VM. |
| `--skip-vm <names>` | Functions to keep outside the VM. |
| `--target-context <context>` | Partial-VM binding context. |
| `--no-rename` | Disable identifier renaming. |
| `--no-const-enc` | Disable constant transformation. |
| `--no-flatten` | Disable control-flow flattening. |
| `--debug-telemetry` | Enable gated diagnostics. |
| `--force-recloak` | Permit processing existing JSCloak output. |
| `--seed <integer>` | Set a deterministic build seed. |
| `-q, --quiet` | Suppress normal status output. |
| `-v, --version` | Print the version. |
| `-h, --help` | Print CLI help. |

## Testing

Run the complete test suite:

```sh
npm test
```

Install the optional TypeScript peer dependency first when running TypeScript integration cases. The suite covers CLI behaviour, transformed program execution, VM semantics, runtime validation, native/WebAssembly integration, secure-zero behaviour under optimization, portable locked runtime-tier selection, and cross-provider cryptographic vectors. `npm run build:crypto-wasm-provider` builds the freestanding cryptographic helper used by portable locked artifacts.

When changing compiler or runtime code, add focused regression coverage and run the complete suite. Report platform-specific skips and toolchain limitations accurately.

Phase 5's requested qualification matrix is Ubuntu 24.04 and Windows 2022 on Node.js 22.x and 24.x. macOS is deliberately excluded from this Phase 5 run; its compatibility is not inferred from these results.

## Project layout

| Path | Purpose |
|---|---|
| `jscloak.js` | CLI entry point and build orchestration. |
| `src/bundler.js` | Local module collection. |
| `src/lowerer.js` | Syntax lowering. |
| `src/ast_obf.js` | AST transformations. |
| `src/vm_compiler.js` | Custom VM compilation. |
| `src/native_compiler.js` | Native and WebAssembly build orchestration. |
| `src/runtime/` | Runtime templates and hardening logic. |
| `src/packager.js` | Generated artifact construction. |
| `tests/` | Unit and integration tests. |
| `SECURITY.md` | Security model, backend design, evidence, and limitations. |

## Security

JSCloak increases the cost of casual inspection; it does not make a client-controlled program confidential or tamper-proof. Native binaries and WebAssembly can be analyzed, and runtime state can be observed by the process owner.

The native profile reduces the number of packaged execution tiers. The portable profile trades some of that separation for compatibility and includes a more inspectable fallback. Runtime checks and anti-debugging signals can be bypassed and must not be used as the sole basis for trust or authorization.

See [SECURITY.md](SECURITY.md) for the threat model, backend mechanisms, cryptographic limitations, and test evidence.

## Contributing

Contributions are welcome. Issues and pull requests should describe the problem, expected behaviour, and relevant test evidence.

Before submitting a change:

1. Include a minimal reproduction for bug fixes where practical.
2. Add or update tests for runtime, compiler, or CLI changes.
3. Run `npm test` and report the Node.js version, operating system, compiler, and skipped checks.
4. Update documentation when changing user-facing behaviour or security assumptions.
5. Do not commit generated bundles, native binaries, local environment files, credentials, or unrelated build output.

Pull requests should target **main**. Keep changes focused and explain compatibility impact and trade-offs. For suspected vulnerabilities, use GitHub private vulnerability reporting where available rather than publishing exploit details in a public issue.

## License

JSCloak is distributed under the MIT License. See [LICENSE](LICENSE).
