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
- **portable (explicit opt-in):** allows additional execution tiers for environments where portability is required. The JavaScript fallback is more inspectable and is accompanied by a warning.

Choose the profile explicitly when portability is required:

```sh
node jscloak.js ./src/index.js --profile portable --output ./dist/index.portable.js
```

The portable profile is a compatibility option, not an equivalent security boundary. Backend selection and failure handling are described in [SECURITY.md](SECURITY.md).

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
| `--key <secret>` | Build-time input for local VM initialization. |
| `--key-env <name>` | Runtime environment variable name; defaults to `JSCLOAK_KEY`. |
| `--precheck <file.js>` | Load a pre-initialization JavaScript check. |
| `--precheck-expected <value>` | Expected precheck result. |
| `--no-compile` | Skip native compilation where the selected profile permits it. |
| `--no-wasm` | Skip WebAssembly compilation. |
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

Install the optional TypeScript peer dependency first when running TypeScript integration cases. The suite covers CLI behaviour, transformed program execution, VM semantics, runtime validation, and native/WebAssembly integration where the local toolchain permits it.

When changing compiler or runtime code, add focused regression coverage and run the complete suite. Report platform-specific skips and toolchain limitations accurately.

The hosted CI matrix was last fully validated by [run 52554388620](https://github.com/anggiAnand/jscloak/actions/runs/52554388620): Ubuntu 24.04, macOS 26, and Windows 2022 on Node.js 22.x and 24.x (all six jobs passed).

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
