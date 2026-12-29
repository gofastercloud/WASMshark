# Wireglass Benchmark & Smoke Verification Results

**Date:** 2026-12-30
**Base Commit:** `ea9026c` (with task #19 working-tree edits)
**Product:** Wireglass (`bordersquirrel_wireglass` + `bordersquirrel_wireglass_ui`)

> **Honesty Note:** This file records only commands and artefacts actually executed in this repository on the date above. Controlled throughput microbenchmarks (e.g. `250+ MiB` capture indexing MiB/s and peak heap usage) and native desktop GUI benchmarks are **not** reported because no benchmark harness, large capture fixtures, or native desktop entrypoint exist in the repository yet.

---

## 1. Environment

| Field | Value |
| --- | --- |
| OS / Architecture | `Darwin arm64` |
| Blood Toolchain | `blood 0.0.26 (#26b18274, store vintage #33f2e756)` |
| C Compiler | `Apple clang version 21.0.0 (clang-2100.5.3.3)` |
| Static Analyser | `bandage 0.2.0` |
| Node.js / npm | Not required (legacy `web/` shell retired) |

---

## 2. Smoke Verification Status

| Check | Scope | Result | Details |
| --- | --- | --- | --- |
| `blood check` | Core (`src/`) | Pass | `ok: check` (exit `0`) |
| `blood lint` | Core (`src/`) | Pass (with advisories) | Exit `0`; 19 pre-existing findings (`3` `empty_catch_swallow` warnings in `src/wasm_abi_convert.blood` and `src/wasm_abi_dissect_tests.blood`, `16` `needless_clone` / `unmarked_copy` advice items across `src/wasm_abi*.blood` and `src/stream/tcp_reassemble.blood`) |
| `blood test` | Core (`src/`) | Pass | `ok listed=0 picked=201 executed=201 passed=201 failed=0 skipped=0 refused=0` |
| `bandage` | Repo (`70` files) | Pass (with warnings) | `0 errors, 5 warnings in 70 files` (`0.5% duplicated`); `4 functions over the complexity limit` (`bandage complexity` lists them) |
| `blood check` | UI (`ui/`) | Pass | `ok: check` (exit `0`) |
| `blood lint` | UI (`ui/`) | Pass | `ok: 0 lint findings` (exit `0`) |
| `blood test` | UI (`ui/`) | Pass | `ok listed=0 picked=21 executed=7 passed=21 failed=0 skipped=0 refused=0 cached=14` (headless `ui.Scene` tests only) |
| `./scripts/build-wasm.sh` | WASM32 cdylib | Pass | `ok: built bordersquirrel_wireglass -> dist/wireglass.wasm` |
| Native Desktop Smoke | UI (`ui/`) | **Not implemented** | Native desktop entrypoint is not yet implemented in `ui/` (see Section 4) |

Total wall time for the combined sequential smoke run (core check/lint/test, `bandage`, UI check/lint/test, and WASM32 build) was `35s`. That figure is informational only and includes compilation and caching effects—it is not a controlled benchmark.

---

## 3. Build Artefact Metrics

| Artefact | Target | Size (bytes) | Human Size |
| --- | --- | --- | --- |
| `dist/wireglass.wasm` | `wasm32` (`--emit cdylib`, `caps: []`) | `322,398` | `315 KiB` |

*Note:* `dist/` is gitignored and rebuilt deterministically via `./scripts/build-wasm.sh`.

---

## 4. Benchmark Coverage Gaps

### 4.1 Native Desktop Entrypoint Not Yet Implemented (`ui/`)

The native desktop entrypoint is **not yet implemented in `ui/`**. Specifically:

- `ui/package.blood` declares `bordersquirrel_wireglass_ui` (`toolchain: "0.0.26"`, `caps: []`) with dependencies on `ui`, `ui.web`, `ui.tokens`, and `color` only—no `ui.desktop` dependency is configured.
- `ui/src/` contains library modules and headless `ui.Scene` tests; there is no `pub fn main()` executable entry point.
- Consequently, native desktop startup latency, frame times, and interactive GPU/windowing smoke checks have **not** been run.

### 4.2 Capture Throughput & Memory Benchmarks

- No `blood bench` targets or large synthetic/real `.pcap`/`.pcapng` fixtures are checked into the repository.
- Historical target figures mentioned in [`docs/REQUIREMENTS.md`](../docs/REQUIREMENTS.md) (`>= 50 MiB/s` indexing, heap `<= 4×` capture size) are **unmeasured** on the current pure-Blood `0.0.26` WASM32 build (`dist/wireglass.wasm`).
- **Status:** `Pending` — requires a checked-in deterministic fixture generator / benchmark driver and browser/WASM host harness.

### 4.3 Pre-Existing Code Quality Warnings Observed During Smoke Run

- `blood lint` reported `3` `empty_catch_swallow` warnings and `16` advice items (pre-existing outside task #19's documentation/audit scope).
- `bandage` reported `5` `code-duplication` warnings (`0.5%` duplicated) and `4` functions over the `max = 25` complexity limit (pre-existing outside task #19's scope).

---

## 5. Reproduction Commands

```sh
# Core check, lint, and tests (pass --db when BLOOD_DB points inside checkout)
blood check
blood lint
blood test

# Static analysis
bandage

# Isolated UI package check, lint, and headless tests
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-19-ui check)
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-19-ui lint)
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-19-ui test)

# WASM32 cdylib build and artefact size
./scripts/build-wasm.sh
wc -c dist/wireglass.wasm
```
