# Contributing to Wireglass

Thank you for your interest in contributing to **Wireglass**, a pure-Blood, zero-upload `.pcap` / `.pcapng` packet capture analyser, post-quantum cryptography (PQC) auditor, and telemetry cockpit compiled to WASM32.

## Prerequisites

- **[Blood](https://blood-lang.org/) toolchain `0.0.26`** (`blood`) for building, checking, linting, and testing the core package (`bordersquirrel_wireglass`) under `src/` and the isolated UI package (`bordersquirrel_wireglass_ui`) under `ui/`.
- **Clang 16+** as required by Blood for native builds and tests.
- **`bandage`** (optional local check) to enforce `bandage.toml` rules (`duplicate-function = "error"`, `new-access = "error"`, cognitive complexity `<= 25`).
- **No Node.js or npm required.** The legacy web/JavaScript shell has been retired completely.

## Local Development Workflow

1. **Build the WASM32 binary** from the repository root:

   ```sh
   ./scripts/build-wasm.sh
   ```

   This runs `env -u BLOOD_DB blood --db "${BLOOD_DB:-$PWD/.blood-db}" build bordersquirrel_wireglass --target wasm32 --emit cdylib -o dist/wireglass.wasm`.

2. **Check, lint, and test the Blood core (`src/`):**

   ```sh
   env -u BLOOD_DB blood --db .blood-db check
   env -u BLOOD_DB blood --db .blood-db lint
   env -u BLOOD_DB blood --db .blood-db test
   ```

3. **Check, lint, and test the pure-Blood UI package (`ui/`):**

   ```sh
   (cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui check)
   (cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui lint)
   (cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui test)
   ```

   > **Note:** On environments where `BLOOD_DB` points inside the checkout, pass `--db <path>` with `env -u BLOOD_DB` as shown above (or point `--db` at a temporary directory outside the checkout). A native desktop entrypoint is not yet implemented in `ui/`; UI verification currently runs through headless `ui.Scene` tests.

## Coding Standards

### Core (`src/`)

- Keep packet and protocol parsers defensive against untrusted `.pcap` and `.pcapng` inputs (subtraction-based bounds checks, saturating arithmetic, explicit nesting/length caps, and fail-closed error handling).
- Preserve `caps: []` in [`package.blood`](package.blood) and declare any exported or C-linked FFI symbols under `ffi.symbols`.
- Keep the freestanding C ABI shim (`src/wasm_abi_state.c`) minimal and warning-clean, enforcing overflow-safe span validation (`valid_span`).
- Keep `src/ai/` strictly loopback-only by default, with zero redirects (`MAX_REDIRECTS = 0`), sensitive header redaction, and control-character/query sanitisation.
- Add unit tests alongside modules using `*_tests.blood` files with zero `pub` items and zero wall-clock sleeps or timing assertions.
- Use Australian spelling in documentation and user-facing prose (for example: *analyser*, *visualisation*, *sanitisation*, *behaviour*, *serialisation*).

### UI (`ui/src/`)

- Build on first-party `pkg/color`, `pkg/ui`, `pkg/ui.tokens`, and `pkg/ui.web` following the `bordersquirrel_design` (BDS) Ironbark & Obsidian contract (`--bds-*` tokens, `wireglass_*` local state prefix, window title `Wireglass`).
- Preserve `caps: []` in [`ui/package.blood`](ui/package.blood) and keep the AI drawer collapsed and fail-closed by default (never restore `ai_opted_in` from persisted JSON).
- Add headless `ui.Scene` and parity tests in `ui/src/*_tests.blood` for new behaviour and bug fixes.

### Modularity & Static Checks

- Keep modified and new production files `<= 600` non-blank LOC (and test files `<= 800` non-blank LOC with zero `pub` items).
- Keep cognitive complexity `<= 25` and avoid duplicate functions (`bandage.toml`).

## Pre-Push Verification

Before pushing or opening a pull request, run the full local verification suite:

```sh
env -u BLOOD_DB blood --db .blood-db check
env -u BLOOD_DB blood --db .blood-db lint
env -u BLOOD_DB blood --db .blood-db test
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui test)
./scripts/build-wasm.sh
```

If `bandage` is installed locally, run `bandage` as well.

### Local `.githooks/pre-push` Hook

This repository includes `.githooks/pre-push` for automated pre-push checks. You can enable the repository hook path locally with:

```sh
git config core.hooksPath .githooks
```

## Pull Request Expectations

- Keep pull requests focused on a single issue or logical change.
- Include deterministic, sleep-free tests covering new functionality, edge cases, or bug fixes.
- Ensure core and UI `blood check`, `blood lint`, `blood test`, and `./scripts/build-wasm.sh` pass.
- Do not commit secrets, credentials, internal hostnames, or local filesystem paths.
- Use `.github/PULL_REQUEST_TEMPLATE.md` and note any privacy, security, CSP, or WASM ABI impact.
- Update [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/adr/INDEX.md`](docs/adr/INDEX.md), or [`docs/sdr/INDEX.md`](docs/sdr/INDEX.md) when architectural or security boundaries change.
