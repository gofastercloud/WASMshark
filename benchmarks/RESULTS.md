# Wireglass Benchmark & Smoke Verification Results

**Date:** 2026-12-30
**Base Commit:** `ea9026c` (with task #19 working-tree edits)
**Product:** Wireglass (`bordersquirrel_wireglass` + `bordersquirrel_wireglass_ui`)

> **Honesty Note:** This file records only commands and artefacts actually executed in this repository on the date above. Controlled throughput microbenchmarks (e.g. `250+ MiB` capture indexing MiB/s and peak heap usage) and interactive native GPU/windowing latency benchmarks are **not** reported because no benchmark harness or large capture fixtures exist in the repository yet.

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
| `blood lint` | UI (`ui/`) | Warnings (26 pre-existing) | `blood lint src/main.blood src/main_tests.blood` -> `ok: 0 lint findings` (exit `0`); whole-package `blood lint` exits `1` with `26` pre-existing `unwired_export` warnings on library exports in `ui/src/{ai_drawer,app,theme,viz_*}.blood` now that `ui/` also contains `pub fn main()` |
| `blood test` | UI (`ui/`) | Pass | `ok listed=0 picked=26 executed=12 passed=26 failed=0 skipped=0 refused=0 cached=14` (includes headless desktop smoke tests in `ui/src/main_tests.blood`) |
| `./scripts/build-wasm.sh` | WASM32 cdylib | Pass | `ok: built bordersquirrel_wireglass -> dist/wireglass.wasm` |
| Native Desktop Smoke | UI (`ui/`) | Pass (headless + build) | `blood build wireglass.ui.main` produced a `Mach-O 64-bit executable arm64` binary (`1,588,401` bytes); `ui/src/main_tests.blood` passed headless `ui.Window.headless(.Dark)` + `ui.Scene.step_outline` smoke tests (interactive display-server latency remains unmeasured) |

Total wall time for the combined sequential smoke run (core check/lint/test, `bandage`, UI check/lint/test, and WASM32 build) was `35s`. That figure is informational only and includes compilation and caching effects—it is not a controlled benchmark.

---

## 3. Build Artefact Metrics

| Artefact | Target | Size (bytes) | Human Size |
| --- | --- | --- | --- |
| `dist/wireglass.wasm` | `wasm32` (`--emit cdylib`, `caps: []`) | `322,398` | `315 KiB` |
| `/tmp/wireglass-ui-desktop` (smoke build, removed after check) | `arm64-apple-darwin` (`wireglass.ui.main`) | `1,588,401` | `1.51 MiB` |

*Note:* `dist/` is gitignored and rebuilt deterministically via `./scripts/build-wasm.sh`.

---

## 4. Benchmark Coverage Gaps

### 4.1 Native Desktop Entrypoint Implemented (`ui/src/main.blood`)

The native desktop smoke gap is **closed for build and headless verification**:

- `ui/src/main.blood` implements `pub fn main() -> u8` using `pkg/ui`'s built-in `ui.WindowHost`, `ui.Window.open`, `ui.Scene.open`, and `ui.Window.run_app` with `WireglassApp` (no new external package or `ui/package.lock` change required).
- `ui/src/main_tests.blood` exercises the desktop surface configuration, `ui.Window.headless(.Dark)`, initial frame rendering at `1280x800`, tab navigation, AI drawer toggling, and WCAG AA `4.5:1` text contrast checks without wall-clock sleeps.
- Targeted `blood lint src/main.blood src/main_tests.blood` passes with `0` findings; whole-package `blood lint` reports `26` pre-existing `unwired_export` warnings on public library exports in `ui/src/{ai_drawer,app,theme,viz_*}.blood` because `ui/` contains both library code and `pub fn main()` (no `ui/blood-lint.json` suppression file is added).
- **Remaining gap:** Interactive OS window startup latency and live GPU frame times are still **unmeasured** because CI runs headlessly without a display-server benchmark harness.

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

# Isolated UI package check, lint, tests, and native desktop build
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-22-ui check)
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-22-ui lint src/main.blood src/main_tests.blood)
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-22-ui test)
(cd ui && env -u BLOOD_DB blood --db /tmp/bt-22-ui build wireglass.ui.main -o /tmp/wireglass-ui-desktop)

# WASM32 cdylib build and artefact size
./scripts/build-wasm.sh
wc -c dist/wireglass.wasm
```
