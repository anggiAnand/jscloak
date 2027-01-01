# JSCloak

[![CI](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml/badge.svg?branch=testing&event=push)](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml?query=branch%3Atesting+event%3Apush)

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
| [Protection presets](#protection-presets) | Standard and Maximum protection policy |
| [Build profiles](#build-profiles) | Native and portable runtime composition |
| [Locked artifacts](#locked-artifacts) | Encrypted packaging and credential modes |
| [CLI reference](#cli-reference) | Common command-line options |
| [Testing](#testing) | Run tests and CI |
| [Project layout](#project-layout) | Main source directories |
| [Security](#security) | Threat model and implementation details |
| [Contributing](#contributing) | Contribution workflow |
| [License](#license) | License terms |

## Features

- JavaScript and TypeScript input with local module bundling.
- AST-based transformations, including identifier renaming, constant transformation, and control-flow flattening; generated JavaScript launchers are also compacted and have eligible local bindings mangled without renaming external properties.
- Full-program bytecode virtualization for supported application modules, with unsupported constructs rejected before artifact emission.
- Per-build VM diversification, including constant-pool permutation and selected fused instructions, across native, WebAssembly, and JavaScript execution tiers.
- Standard and Maximum protection presets, separate from native and portable runtime profiles.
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
4. **Compile the complete application bundle** into the selected VM image representation; unsupported constructs fail before packaging.
5. **Build and package runtime components** for the selected profile.
6. **Initialize the generated program** with runtime validation and backend selection.

Not every JavaScript construct is eligible for VM compilation. Selective compilation and compatibility checks determine which functions can be represented by the VM. See [SECURITY.md](docs/SECURITY.md) for backend behaviour and limitations.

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

Protect a JavaScript entry point with the default Standard preset and native runtime profile:

```sh
node jscloak.js ./src/index.js --output ./dist/index.protected.js
```

Choose the native-only Maximum preset:

```sh
node jscloak.js ./src/index.js --preset maximum --output ./dist/index.maximum.js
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

## Protection presets

A protection preset defines the user-facing security policy. It is separate from the runtime profile, which determines which VM execution tiers are packaged.

**Standard** is the default. It requires complete VM compilation, uses the existing standard VM hardening level, and keeps the native runtime as the default profile. Select the portable profile separately when additional execution tiers are needed.

**Maximum** is a native-only preset. It requires successful native Node-API compilation, enables intense native VM hardening, and omits the application WASM and JavaScript VM fallback tiers. It fails rather than silently downgrading when native compilation is unavailable. It cannot be combined with `--profile portable`, `--no-compile`, `--no-vm`, or a conflicting explicit `--vm-hardening` value.

```sh
# Standard + portable runtime tiers
node jscloak.js ./src/index.js --preset standard --profile portable

# Maximum + native-only + intense hardening
node jscloak.js ./src/index.js --preset maximum
```

`--no-minify` is a diagnostic/compatibility opt-out for compact formatting and finalizer local identifier mangling. It keeps expanded formatting, still verifies the required hashbang, JSCloak marker, strict-mode directive, and JavaScript syntax, and does not disable VM compilation or change the VM image. The selected loader obfuscation level still applies.

`--loader-obfuscation` applies source-level transforms to the assembled JavaScript loader independently of `--no-minify`: `off` disables them, `standard` (default) conceals eligible strings in a lazy split pool, and `aggressive` also flattens the generated string-decoder helper. This changes loader source appearance, not the crypto or VM security guarantees.

The separate `--no-vm` AST-only mode is outside both VM preset guarantees. It does not receive the whole-program virtualization contract. The AST transformation switches (`--no-rename`, `--no-const-enc`, and `--no-flatten`) affect eligible source transformations or launcher snippets. They are not controls for VM dispatcher diversification, VM constant-pool encryption, or backend handler representation. Pre-compilation renaming may change source-level names that are later represented in the VM image, but it does not select or rewrite the VM instruction schema.

## Build profiles

For Standard builds, JSCloak provides two runtime profiles:

- **native (default):** requires a successful native Node-API build and does not package the portable WebAssembly or JavaScript VM fallback tiers.
- **portable (explicit opt-in):** packages the native tier when available, a WebAssembly VM tier unless `--no-wasm` is selected, and a JavaScript VM fallback. The JavaScript fallback is more inspectable and is accompanied by a warning.

Maximum is always native-only; the runtime profile is therefore not configurable for that preset.

Choose the profile explicitly when portability is required:

```sh
node jscloak.js ./src/index.js --preset standard --profile portable --output ./dist/index.portable.js
```

The portable profile is a compatibility option, not an equivalent security boundary. Backend selection and failure handling are described in [SECURITY.md](docs/SECURITY.md).

### VM eligibility and locked artifacts

Locked packaging is separate from ordinary obfuscation. Every VM-enabled build—native, portable, and locked—requires strict whole-module VM eligibility: every bundled executable module must have a valid entry in the serialized VM image. Unsupported constructs and `@cloak-ast` modules fail before native/WASM compilation or artifact emission; VM builds never retain residual application source as a fallback. Portable artifacts contain only VM execution tiers (native, application WASM, and/or the JavaScript bytecode interpreter), and tier selection never exits the VM. The explicit `--no-vm` mode remains a separate AST-only product path and is not covered by the VM guarantee. Locked builds additionally encrypt the serialized VM payload and use a dedicated minimal loader; they continue to reject prechecks and launcher-side JavaScript. Locked artifacts do not contain an AST-source fallback or the ordinary self-decrypting launcher.

The native profile packages a platform-bound native VM payload. The portable profile packages a JavaScript VM image plus the available native and application-WASM VM tiers. Portable locked execution warns on stderr when it selects the JavaScript VM tier; `JSCLOAK_SUPPRESS_FALLBACK_WARNING=1` suppresses only that notice. `--no-wasm` omits the application VM's WASM tier, not the separate crypto-only WASM helper required to unlock a portable artifact.

Build a locked artifact with a generated recovery key:

```sh
node jscloak.js ./src/index.js --key --output ./dist/index.locked.js
```

The build generates a random 32-byte recovery key and reports its unpadded base64url form to standard error. Store it separately from the artifact. At runtime, provide it through `JSCLOAK_KEY`, or use `--key-env <name>` to select a custom environment-variable name. Do not place the key in source control, artifact text, shell history, or process arguments.

Two alternative modes are available. `--password` reads the build password from `JSCLOAK_BUILD_PASSWORD`; the generated artifact reads `JSCLOAK_PASSWORD` at runtime. Literal command-line passwords are not accepted. `--recipients <file.json>` reads a JSON array of 1–16 unpadded-base64url X25519 public keys; runtime private keys are supplied through `JSCLOAK_PRIVATE_KEYS` as a JSON array (maximum 4,096 UTF-8 bytes and 16 keys). The symmetric key and recipient private keys are 32 bytes each. Passwords are UTF-8 and limited to 1,024 bytes.

When the selected environment credential is absent or fails authentication, the loader can prompt through the controlling terminal. The prompt does not consume application stdin or write the secret to stdout. It allows at most two interactive attempts. After successful authentication, `--remember` can offer to save only the 32-byte data-encryption key (DEK) in the platform credential store. `--forget` removes the saved DEK for that artifact and exits before application VM initialization:

```sh
node ./dist/index.locked.js --remember
node ./dist/index.locked.js --forget
```

Storage uses Linux Secret Service (`secret-tool`), Windows Credential Manager, or macOS Keychain. If the platform credential store is unavailable, JSCloak does not fall back to a plaintext file. Remembering is a convenience feature, not a second factor; the DEK remains accessible according to the current user's OS credential-store permissions.

### Detached artifact signatures

For publisher-authenticity checks, create a detached Ed25519 signature after building the protected artifact and verify it with trusted public keys before running the artifact:

```sh
node jscloak.js sign ./dist/index.locked.js --key ./release-private.pem
node jscloak.js verify ./dist/index.locked.js --key ./trusted-publisher.pem
```

The default sidecar is `index.locked.js.sig.json`. Keep the private signing key outside the artifact and under release-process control. Verification keys must come from a trusted channel independent of the artifact. Multiple `--key` options can be supplied to `verify` during key rotation. Signing binds the exact artifact bytes through a streamed SHA-256 digest and Ed25519 signature. Encrypted PEM private keys may use `JSCLOAK_SIGNING_KEY_PASSPHRASE`; the passphrase is removed from the signing process environment before key import.

Verification is a separate command: running `node ./dist/index.locked.js` directly does not verify its sidecar. A party able to replace the artifact can also replace its loader, so the verifier itself and trusted keys must be obtained through a trusted channel. Detached signatures detect artifact changes only when verification is performed; they do not prevent a process owner from inspecting or patching runtime memory, and they do not provide rollback protection for older valid artifacts.

The `--key` meaning is a breaking change: it now enables encrypted packaging with a generated 32-byte recovery key and takes no argument. The former proof-only behaviour is isolated behind `--legacy-key-proof` for standard, non-locked artifacts; that proof is not encryption. Ordinary obfuscation and locked-format details are described in [SECURITY.md](docs/SECURITY.md) and the [locked-artifact format specification](docs/LOCKED_ARTIFACT_FORMAT.md).

## CLI reference

| Option | Description |
|---|---|
| `-o, --output <file>` | Output protected JavaScript file. |
| `-r, --root <dir>` | Project root for resolving local imports. |
| `-p, --preserve <names>` | Comma-separated names excluded from renaming. |
| `--compiler <cc>` | Select a compatible C compiler. |
| `--preset <name>` | Protection policy: `standard` (default) or `maximum` (native-only, intense hardening). |
| `--profile <name>` | Standard runtime profile: `native` (default) or `portable`. |
| `--vm-hardening <level>` | Native/WASM VM dispatcher hardening: `off`, `standard`, or `intense`; Maximum requires `intense`. |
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
| `--no-vm` | Use the separate AST-only mode, outside the Standard/Maximum VM guarantees. |
| `--no-minify` | Keep expanded formatting and skip final local-name mangling; loader transforms and header/syntax checks remain enabled. |
| `--loader-obfuscation <level>` | Loader source transforms: `off`, `standard` (default), or `aggressive`; independent of `--no-minify`. |
| `--selective`, `--vm-only`, `--skip-vm` | Removed. VM-enabled builds require complete whole-module virtualization; use `--no-vm` for the separate AST-only mode. |
| `--no-rename` | Disable pre-compilation AST identifier renaming and eligible snippet renaming; does not disable VM dispatcher/opcode diversification. |
| `--no-const-enc` | Disable AST-source and eligible snippet constant transforms; it is not a VM constant-pool encryption switch. |
| `--no-flatten` | Disable AST-source and eligible snippet control-flow flattening; it does not flatten VM instruction streams. |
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

Install the optional TypeScript peer dependency first when running TypeScript integration cases. The suite covers CLI behaviour, transformed program execution, VM semantics, runtime validation, native/WebAssembly integration, secure-zero behaviour under optimization, portable locked runtime-tier selection, and cross-provider cryptographic vectors. `npm run build:crypto-provider` and `npm run build:crypto-wasm-provider` build the native and freestanding WASM cryptographic providers.

The current hosted qualification matrix exercises Ubuntu 24.04, Windows 2022, and macOS 26 on Node.js 22.x and 24.x. The integrated encrypted-loader/M1 revision (`ebd2e113`) passed all six jobs in [run 52927751150](https://github.com/anggiAnand/jscloak/actions/runs/52927751150). This qualifies the tested provider build and regression matrix; it does not prove that every process-memory copy, register, or compiler spill is erased. The earlier Phase 9-only baseline is retained in [run 52888822268](https://github.com/anggiAnand/jscloak/actions/runs/52888822268).

When changing compiler or runtime code, add focused regression coverage and run the complete suite. Report platform-specific skips and toolchain limitations accurately.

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
| [Security documentation](docs/SECURITY.md) | Security model, backend design, evidence, and limitations. |

## Security

JSCloak increases the cost of casual inspection; it does not make a client-controlled program confidential or tamper-proof. Native binaries and WebAssembly can be analyzed, and runtime state can be observed by the process owner.

The native profile reduces the number of packaged execution tiers. The portable profile trades some of that separation for compatibility and includes a more inspectable fallback. Runtime checks and anti-debugging signals can be bypassed and must not be used as the sole basis for trust or authorization.

See [SECURITY.md](docs/SECURITY.md) for the threat model, backend mechanisms, cryptographic limitations, and test evidence.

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
