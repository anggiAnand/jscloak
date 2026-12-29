# JSCloak

**JSCloak** is a JavaScript and TypeScript obfuscation tool built around an AST transformation pipeline and a custom bytecode virtual machine. This branch is the original hybrid implementation: it prefers a native Node-API addon when available and can package WebAssembly and an encrypted JavaScript fallback as portable execution tiers.

> **Security boundary:** JSCloak raises the effort required to inspect or modify client-side code. It does not make code or embedded secrets inaccessible to a determined person who controls the machine on which the program runs. Do not put long-lived API credentials, private signing keys, or authoritative authorization decisions in a client bundle.

## Contents
- What it does
- Architecture
- Requirements and installation
- Quick start
- CLI reference
- Runtime tier selection
- Testing
- Project layout
- Security notes
- Contributing
- Development branches
- License

## What it does

JSCloak combines more than identifier renaming:
- Bundles local modules reachable from an entry file.
- Lowers supported modern JavaScript and TypeScript syntax.
- Applies configurable identifier renaming, constant transformations, and control-flow flattening.
- Compiles eligible functions into a custom bytecode format with a per-build opcode mapping.
- Packages the transformed program and runtime loaders into a generated JavaScript output.
- Can build a native Node-API VM addon and a WebAssembly VM module when the required toolchains are available.

Selective VM compilation lets a project choose which functions should be virtualized. Some functions may remain as transformed JavaScript when they rely on bindings or syntax outside the VM's supported execution contract.

JSCloak is a build-time tool. It does not replace application authorization, server-side secret management, code signing, or runtime isolation.

## Architecture

The broad pipeline is:

1. **Module collection** resolves the local module graph from the selected entry file.
2. **Syntax lowering** transforms supported language features before VM compilation and packaging.
3. **AST transformations** apply identifier renaming, constant transformation, and control-flow flattening where enabled.
4. **VM compilation** compiles eligible functions into a custom bytecode representation and produces opcode metadata.
5. **Runtime packaging** constructs a self-contained protected JavaScript launcher and embeds the available execution tiers.
6. **Runtime selection** attempts the native Node-API tier, then WebAssembly, then the JavaScript fallback, subject to the generated artifact and runtime environment.

Implementation details and the threat assessment are documented in [SECURITY.md](SECURITY.md).

## Requirements

- **Node.js 18 or later.**
- **TypeScript 5 or later** when processing TypeScript input. TypeScript is an optional peer dependency and is loaded lazily.
- **A C compiler** such as GCC or Clang, plus Node.js headers, to build the native addon.
- **LLVM/Clang with wasm-ld** to build the WebAssembly tier.

The hybrid build can continue without an unavailable compiler tier where the implementation permits it. Use **--native-only** when a native artifact is mandatory; that mode fails rather than silently producing a portable fallback.

Toolchain availability varies by operating system. Consult actual CI results before assuming an untested toolchain combination is supported.

## Installation

Clone the repository and enter its directory:

    git clone https://github.com/anggiAnand/jscloak.git
    cd jscloak

For TypeScript input and TypeScript-dependent integration tests:

    npm install --no-save --no-package-lock typescript@5

The CLI can be invoked directly with Node.js; no global installation is required.

## Quick start

Protect a JavaScript entry point:

    node jscloak.js ./src/index.js --output ./dist/index.protected.js

Protect a TypeScript entry point:

    node jscloak.js ./src/index.ts --root ./ --output ./dist/index.protected.js

Preserve names that must remain stable across an API boundary:

    node jscloak.js ./src/index.js --preserve createClient,PublicError

Run interactive mode by invoking the CLI without an entry file:

    node jscloak.js

Show all options:

    node jscloak.js --help

## CLI reference

| Option | Description |
|---|---|
| -o, --output <file> | Output protected JavaScript file. |
| -r, --root <dir> | Project root used to resolve local relative imports. |
| -p, --preserve <names> | Comma-separated names that must not be renamed. |
| --compiler <cc> | Select GCC, Clang, or another compatible C compiler. |
| --vm-hardening <level> | Dispatcher hardening: off, standard (default), or intense. |
| --anti-debug | Enable the native user-space debugger/environment probe. |
| --key <secret> | Bind local VM initialization to a value supplied at runtime; the raw value is not written into the bundle. |
| --key-env <name> | Runtime key environment variable; defaults to JSCLOAK_KEY. |
| --precheck <file.js> | Load a pre-initialization JavaScript check. |
| --precheck-expected <value> | Expected result for the precheck. Required when configured. |
| --native-only | Omit WebAssembly and JavaScript fallback tiers. |
| --no-compile | Skip native addon compilation. |
| --no-wasm | Skip WebAssembly compilation. |
| --no-vm | Disable custom VM compilation and use AST transformations only. |
| --selective | Virtualize only selected or annotated functions. |
| --vm-only <names> | Comma-separated top-level functions to force into the VM. |
| --skip-vm <names> | Comma-separated top-level functions to keep outside the VM. |
| --target-context <context> | Partial-VM binding context: cjs (default), esm, browser, or stripped. |
| --no-rename | Disable identifier renaming. |
| --no-const-enc | Disable AST constant transformation. |
| --no-flatten | Disable AST control-flow flattening. |
| --debug-telemetry | Enable gated diagnostics when JSCLOAK_DEBUG=1 is set. |
| --force-recloak | Permit processing a file that already contains JSCloak output. |
| --seed <integer> | Set a deterministic build seed. |
| -q, --quiet | Suppress normal status output. |
| -v, --version | Print the version. |
| -h, --help | Print CLI help. |

## Runtime tier selection

The generated hybrid launcher can select among tiers that were successfully built:

1. Native Node-API addon.
2. WebAssembly VM.
3. Encrypted JavaScript fallback.

Runtime environment selectors:
- **JSCLOAK_FORCE_WASM=1** skips the native addon and selects WebAssembly when present.
- **JSCLOAK_FALLBACK=1** skips native and WebAssembly and selects the JavaScript fallback.

These variables change the execution path; they do not strengthen the security of the generated artifact. A portable fallback necessarily places executable logic on the client side.

## Testing

Run the project test suite:

    npm test

Install the optional TypeScript peer dependency first when running TypeScript integration cases. Tests cover CLI behaviour, transformed program execution, runtime tier behaviour, and native/WASM integration where the local toolchain permits it.

When changing compiler or runtime code, add a focused regression test and run the complete suite. Record platform-specific skips and toolchain limitations rather than treating them as successful runtime coverage.

## Project layout

| Path | Purpose |
|---|---|
| jscloak.js | CLI entry point and build orchestration. |
| src/bundler.js | Local module collection. |
| src/lowerer.js | Syntax lowering. |
| src/ast_obf.js | AST transformations and build-time randomization. |
| src/vm_compiler.js | Custom VM compilation. |
| src/native_compiler.js | Native addon and WebAssembly build orchestration. |
| src/runtime/ | Embedded runtime templates and hardening logic. |
| src/packager.js | Protected bundle construction. |
| tests/ | CLI and runtime integration tests. |
| SECURITY.md | Security model, threat assessment, and known limitations. |

## Security notes

Obfuscation is not encryption of a secret against the owner of the client machine. Native code and WebAssembly can still be reverse-engineered or instrumented; JavaScript fallback payloads can be extracted from the generated artifact. A runtime key only helps when the expected value is supplied through a channel that is not itself exposed to the attacker. A value delivered to an untrusted client can ultimately be observed there.

The debugger probe is a user-space signal, not a guarantee that debugging or instrumentation can be detected. It may be bypassed and should not be the sole basis for authorization or trust decisions.

Read [SECURITY.md](SECURITY.md) before using JSCloak in a security-sensitive deployment. Keep authoritative checks and secrets on a server you control.

## Contributing

Contributions are welcome. No prior approval is required to open an issue or submit a pull request.

Before opening a pull request:
1. Describe the problem or proposed change and its expected behaviour.
2. Include a minimal reproduction for bug fixes where practical.
3. Add or update tests for runtime, compiler, or CLI changes.
4. Run **npm test** and report the Node.js version, operating system, compiler, and skipped platform checks.
5. Update documentation when changing user-facing flags, build output, or security assumptions.
6. Do not commit generated bundles, native binaries, local environment files, credentials, or unrelated build output.

Pull requests should target **testing**, the integration branch. Changes are promoted to **main** after the maintainer completes and reviews the intended development work. Keep contributions focused and explain trade-offs, compatibility impact, and test evidence.

For suspected security vulnerabilities, do not publish exploit details in a public issue. Use GitHub private vulnerability reporting where available, or contact the maintainer privately.

## Development branches

- **main** — stable snapshot of the original implementation represented by this branch.
- **testing** — active development and integration branch for staged hardening and cross-platform work.

The branches are intentionally kept separate while the workcopy changes are being completed and validated.

## License

JSCloak is distributed under the MIT License. See [LICENSE](LICENSE).
