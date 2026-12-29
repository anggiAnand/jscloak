# JSCloak

[![CI](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml/badge.svg?branch=testing)](https://github.com/anggiAnand/jscloak/actions/workflows/ci.yml)

**JSCloak** is a JavaScript and TypeScript obfuscation tool built around an AST transformation pipeline and a custom bytecode virtual machine. This development branch uses a **native-first** build profile: the native Node-API VM is required by default, while the more inspectable portable runtime is an explicit opt-in.

> **Security boundary:** JSCloak raises the effort required to inspect or modify client-side code. It does not make code or embedded secrets inaccessible to a determined person who controls the machine on which the program runs. Do not put long-lived API credentials, private signing keys, or authoritative authorization decisions in a client bundle.

## Contents
- What it does
- Architecture
- Requirements and installation
- Quick start
- Build profiles
- CLI reference
- Anti-debug policy
- Testing and CI
- Project layout
- Security notes
- Contributing
- Development branches
- License

## What it does

JSCloak combines source transformation with a custom bytecode VM:
- Bundles local modules reachable from an entry file.
- Lowers supported modern JavaScript and TypeScript syntax before VM compilation.
- Applies configurable identifier renaming, constant transformations, and control-flow flattening.
- Compiles eligible functions into a custom bytecode representation with a per-build opcode mapping.
- Packages the transformed program with the selected runtime tier.
- Builds a native Node-API addon and, in portable mode, can include WebAssembly and a JavaScript fallback.

Selective VM compilation lets a project choose which functions should be virtualized. Functions that depend on unsupported constructs or execution-context bindings may remain outside the VM; the build reports limitations rather than implying that all source code is always virtualized.

JSCloak is a build-time obfuscation tool. It is not a substitute for server-side authorization, secret management, code signing, or operating-system isolation.

## Architecture

1. **Module collection** resolves the local module graph from the entry file.
2. **Syntax lowering** transforms supported modern language constructs into a runtime-compatible subset.
3. **AST transformations** apply identifier renaming, constant transformation, and control-flow flattening where enabled.
4. **VM compilation** constructs the VM image and opcode metadata for eligible functions.
5. **Native build** compiles the Node-API runtime addon for the selected platform and architecture.
6. **Portable packaging (optional)** builds the WebAssembly middle tier and includes the JavaScript fallback when the portable profile is selected.
7. **Runtime checks and dispatch** validate packaged runtime state and initialize the selected execution tier.

See [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md), [SECURITY.md](SECURITY.md), and [reports/](reports/) for the implementation history and current assessment.

## Requirements

- **Node.js 18 or later.**
- **A supported native C toolchain** and Node.js headers for the native Node-API addon.
- **Clang/LLVM and wasm-ld** when building the portable WebAssembly tier.
- **TypeScript 5 or later** when processing TypeScript source or running TypeScript-dependent integration fixtures. It is an optional peer dependency and is loaded lazily.

The current CI setup uses MSYS2 UCRT64 MinGW and the Node.js import library on Windows. On macOS and Linux, the workflow installs or resolves the required compiler and inspection tools. The hosted matrix is the authoritative place to confirm platform support: a configured job is not evidence of success until its run result is recorded.

## Installation

Clone the repository and enter the project:

    git clone https://github.com/anggiAnand/jscloak.git
    cd jscloak

Install TypeScript for TypeScript input and TypeScript-dependent integration fixtures:

    npm install --no-save --no-package-lock typescript@5.9.3

The CLI can be run directly with Node.js; no global installation is required.

## Quick start

The native profile is the default and requires native compilation to succeed:

    node jscloak.js ./src/index.js --output ./dist/index.protected.js

For TypeScript input:

    node jscloak.js ./src/index.ts --root ./ --output ./dist/index.protected.js

Preserve externally visible names:

    node jscloak.js ./src/index.js --preserve createClient,PublicError

Start interactive mode:

    node jscloak.js

Show the complete CLI help:

    node jscloak.js --help

## Build profiles

JSCloak provides two distinct build profiles.

### native — default

The native profile requires the native Node-API VM. A missing compiler, missing Node import library, or failed native build is a build error rather than a reason to silently downgrade to a more inspectable execution tier.

The native profile does not package the portable WebAssembly and JavaScript fallback tiers. This reduces the runtime implementation shipped in the generated artifact, but does not prevent native reverse engineering, memory inspection, or runtime instrumentation.

### portable — explicit opt-in

Choose portable mode when deployment portability is more important than keeping the runtime implementation native-only:

    node jscloak.js ./src/index.js --profile portable --output ./dist/index.portable.js

The portable profile can include the native tier, WebAssembly, and a JavaScript fallback. JSCloak prints a warning because the JavaScript fallback can be extracted and inspected from the generated artifact. The fallback is a compatibility path, not an equivalent security boundary.

Runtime selectors in portable builds:
- **JSCLOAK_FORCE_WASM=1** skips the native tier and selects WebAssembly when present.
- **JSCLOAK_FALLBACK=1** skips native and WebAssembly and selects the JavaScript fallback.
- **JSCLOAK_SUPPRESS_FALLBACK_WARNING=1** suppresses the fallback notice only; it does not change tier selection or security properties.

The former **--native-only** option has been removed: native is now the default profile. Use **--profile portable** to request portable tiers.

## CLI reference

| Option | Description |
|---|---|
| -o, --output <file> | Output protected JavaScript file. |
| -r, --root <dir> | Project root used to resolve local relative imports. |
| -p, --preserve <names> | Comma-separated names that must not be renamed. |
| --compiler <cc> | Select GCC, Clang, or another compatible C compiler. |
| --vm-hardening <level> | Dispatcher hardening: off, standard (default), or intense. |
| --profile <name> | Build profile: native (default) or portable. |
| --anti-debug | Compatibility alias for --anti-debug-policy enforce; native profile only. |
| --anti-debug-policy <mode> | Anti-debug policy: off (default), observe, or enforce. |
| --key <secret> | Require a runtime environment value for local VM initialization; the raw value is not bundled. |
| --key-env <name> | Runtime key environment variable; defaults to JSCLOAK_KEY. |
| --precheck <file.js> | Load a pre-initialization JavaScript check. |
| --precheck-expected <value> | Expected result for the precheck. Required when configured. |
| --no-compile | Skip native compilation; portable profile only. |
| --no-wasm | Skip WebAssembly compilation. |
| --no-vm | Disable custom VM compilation and use AST transformations only. |
| --selective | Virtualize only explicitly selected or annotated functions. |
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

## Anti-debug policy

Anti-debug checks are opt-in and have three modes:

- **off** — do not run the anti-debug observation/enforcement policy.
- **observe** — collect supported environment signals without turning them into an enforcement decision.
- **enforce** — apply the native runtime policy when supported; this mode requires the native profile.

The legacy **--anti-debug** flag is an alias for the enforcing mode. Use the explicit policy flag in new scripts so intended behaviour is clear.

These checks rely on user-space operating-system signals. They are not a general detector for all debuggers, instrumentation frameworks, kernel-level tracing, or virtualized environments. See [SECURITY.md](SECURITY.md) for tested signals and scope limits.

## Testing and CI

Run the suite locally:

    npm install --no-save --no-package-lock typescript@5.9.3
    npm test

The CI workflow targets:

| Operating system | Node.js |
|---|---|
| Ubuntu 24.04 | 22.x and 24.x |
| macOS 26 | 22.x and 24.x |
| Windows 2022 | 22.x and 24.x |

The matrix performs toolchain preflight checks and then runs the complete test suite. Platform-specific tests may be skipped when their underlying facility is not applicable. A skipped test is not equivalent to a runtime test on that platform.

Read local Linux results and hosted matrix results separately. Do not infer Windows or macOS runtime compatibility from a Linux pass or workflow configuration alone; consult the GitHub Actions run records.

## Project layout

| Path | Purpose |
|---|---|
| jscloak.js | CLI entry point and build orchestration. |
| src/bundler.js | Local module collection. |
| src/lowerer.js | Syntax lowering. |
| src/ast_obf.js | AST transformations and build-time randomization. |
| src/vm_compiler.js | Custom VM compilation. |
| src/vm_image.js | VM image validation and parsing. |
| src/native_compiler.js | Native addon and WebAssembly build orchestration. |
| src/runtime/ | Runtime templates, anti-debug policy, and hardening logic. |
| src/packager.js | Protected bundle construction. |
| tests/ | CLI, VM conformance, and runtime integration tests. |
| reports/ | Phase reports and recorded local test output. |
| DEVELOPMENT_ROADMAP.md | Staged development plan and completion status. |
| SECURITY.md | Security model, threat assessment, and known limitations. |

## Security notes

Obfuscation is not a cryptographic security boundary. Native code and WebAssembly can still be reverse-engineered or instrumented. A portable JavaScript fallback is client-side executable content and can be extracted. If a runtime key or precheck value reaches an untrusted client, it may ultimately be observed there.

A randomized opcode map, encrypted packaging, and native dispatcher hardening increase analysis work; they do not establish that the artifact is impossible to recover. Do not rely on obscurity for authorization, entitlement enforcement, or protection of long-lived secrets.

Anti-debug enforcement depends on user-space signals and can be bypassed or unavailable. The observe mode is distinct from enforcement, and the selected policy should be documented in the deployment context.

Read [SECURITY.md](SECURITY.md) and the phase-specific security reports before using JSCloak in a security-sensitive deployment. Keep authoritative checks and secrets on a server you control.

## Contributing

Contributions are welcome. No prior approval is required to open an issue or submit a pull request.

### Before proposing a change
- Explain the problem, expected behaviour, and the reason for the proposed approach.
- For bugs, provide a minimal reproduction and the observed versus expected result.
- Include the operating system, Node.js version, architecture, compiler, and relevant toolchain versions when reporting build or runtime problems.
- For security-sensitive findings, avoid posting exploit details publicly; use private vulnerability reporting where available or contact the maintainer privately.

### Pull request expectations

1. Target the **testing** branch. It is the active integration branch.
2. Keep each pull request focused and explain the compatibility impact.
3. Add or update regression tests for compiler, VM, runtime, and CLI changes.
4. Run **npm test** and include the result. Mention skipped or unexecuted platform checks explicitly.
5. Update the README, roadmap, or security documentation when changing user-visible behaviour or the threat model.
6. Do not commit credentials, environment files, generated protected bundles, native binaries, local artifacts, or unrelated formatting changes.

The maintainer reviews changes on **testing**. Merging the development branch into **main** is a separate promotion step and is intentionally deferred until the staged work is complete and accepted.

## Development branches

- **main** — stable snapshot of the original implementation.
- **testing** — active workcopy containing the staged VM, runtime, security, and cross-platform CI changes.

The branches are intentionally kept separate during development. CI runs on pushes to **testing** and on pull requests targeting **main**.

## License

JSCloak is distributed under the MIT License. See [LICENSE](LICENSE).
