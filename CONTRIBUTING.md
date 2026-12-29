# Contributing to Wireglass

Thank you for your interest in contributing to **Wireglass**, an in-browser packet capture analyser and visualiser written in [Blood](https://blood-lang.org/) (compiled to WASM32) and TypeScript.

## Prerequisites

- **Blood toolchain** (`blood`, tested with v0.0.23+) for building and testing the WASM32 packet parser and dissectors under `src/`.
- **Node.js and npm** (LTS recommended) for the browser UI, TypeScript checks, Vite bundling, and Vitest suite under `web/`.

## Local Development Workflow

1. **Build the WASM32 binary** from the repository root:

   ```sh
   ./scripts/build-wasm.sh
   ```

   This runs `env -u BLOOD_DB blood --db "${BLOOD_DB:-$PWD/.blood-db}" build bordersquirrel_wireglass --target wasm32 --emit cdylib -o dist/wireglass.wasm`.

2. **Install web dependencies:**

   ```sh
   npm --prefix web install
   ```

3. **Start the local Vite dev server:**

   ```sh
   npm --prefix web run dev
   ```

## Coding Standards

### Blood (`src/`)

- Keep packet and protocol parsers defensive against untrusted `.pcap` and `.pcapng` inputs (explicit bounds checks, length validation, and no unchecked pointer arithmetic).
- Declare any exported or C-linked FFI symbols in `package.blood`.
- Add unit tests alongside modules using `*_tests.blood` files.

### TypeScript (`web/src/`)

- Follow the strict compiler settings in `web/tsconfig.json` (`strict: true`, `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`, `noUncheckedIndexedAccess`).
- Preserve Wireglass's zero-upload privacy model: never send capture bytes or parsed packet data to external services.
- Keep the Content Security Policy in `web/index.html` and `web/vite.config.ts` (`CSP_POLICY`) verbatim in sync. Any change to CSP directives or allowed origins must be reflected in both files and verified by `web/src/csp.test.ts`.
- Add or update Vitest unit tests (`*.test.ts`) for new behaviour and bug fixes.

## Pre-Push Verification

Before pushing or opening a pull request, run the full local verification suite:

```sh
npm --prefix web run test && npm --prefix web run build
env -u BLOOD_DB blood --db .blood-db test
```

If you modified Blood sources or FFI bindings, also re-run `./scripts/build-wasm.sh` to ensure the WASM32 build succeeds cleanly.

### Local `.githooks/pre-push` Hook

This repository includes `.githooks/pre-push`, which invokes `bsq review pre-push --root "$(git rev-parse --show-toplevel)"` to run automated pre-push checks. You can enable the repository hook path locally with:

```sh
git config core.hooksPath .githooks
```

## Pull Request Expectations

- Keep pull requests focused on a single issue or logical change.
- Include tests covering new functionality, edge cases, or bug fixes.
- Ensure `npm --prefix web run test`, `npm --prefix web run build`, and `env -u BLOOD_DB blood --db .blood-db test` pass.
- Do not commit secrets, credentials, internal hostnames, or local filesystem paths.
- Use `.github/PULL_REQUEST_TEMPLATE.md` and note any CSP, privacy, or WASM ABI impact.
