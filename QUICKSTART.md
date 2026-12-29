# Wireglass 60-Second Quick Start

Go from a fresh clone to a compiled **WASM32 packet dissector** (`dist/wireglass.wasm`) and a running **native desktop cockpit** (`Wireglass`) in under a minute — with **zero npm dependencies** and **zero ambient capabilities** (`caps: []`).

- **Licence:** [MIT License](LICENSE)
- **Repository:** <https://github.com/gofastercloud/wireglass>
- **Site:** <https://wireglass.bordersquirrel.io>
- **Toolchain:** [Blood](https://blood-lang.org/) `0.0.26` + Clang 16+

---

## Prerequisites

- **[Blood](https://blood-lang.org/) `0.0.26`** on your `PATH` (`blood --version`).
- **Clang 16+** (required by Blood for native builds and tests).
- **No Node.js, npm, Vite, or TypeScript required.**

---

## 1. Clone

```sh
git clone https://github.com/gofastercloud/wireglass.git
cd wireglass
```

---

## 2. Build the WASM32 Dissector (`dist/wireglass.wasm`)

From the repository root, run the build script:

```sh
./scripts/build-wasm.sh
```

This compiles `bordersquirrel_wireglass` (`src/` + minimal freestanding shim `src/wasm_abi_state.c`) to a zero-capability WebAssembly module:

```text
dist/wireglass.wasm
```

Under the hood, the script executes:

```sh
env -u BLOOD_DB blood --db "${BLOOD_DB:-$PWD/.blood-db}" build bordersquirrel_wireglass \
  --target wasm32 \
  --emit cdylib \
  -o dist/wireglass.wasm
```

### Verify the Artefact

```sh
wc -c dist/wireglass.wasm
```

### Exported WASM32 ABI

`dist/wireglass.wasm` exposes six linear-memory entry points with no ambient filesystem, network, clock, or process authority:

| Export | Signature | Purpose |
| --- | --- | --- |
| `alloc` | `(len: u32) -> u32` | Allocate capture input buffer in WASM linear memory. |
| `dealloc` | `(ptr: u32, len: u32)` | Free a previously allocated buffer (clears published result if matching). |
| `parse_capture` | `(ptr: u32, len: u32) -> u32` | Index `.pcap` / `.pcapng` bytes; returns status code (`0` = OK). |
| `dissect_capture` | `(ptr: u32, len: u32) -> u32` | Full L2–L7, TLS, PQC, and session dissection published as UTF-8 JSON. |
| `result_ptr` | `() -> u32` | Offset of the latest published result buffer in linear memory. |
| `result_len` | `() -> u32` | Byte length of the latest published result buffer. |

- **`parse_capture` binary layout (little-endian):** 16-byte header (`status`, `format`, `packet_count`, `flags`, each `u32`, where `format` is `0` unknown, `1` pcap, `2` pcapng, and flag bit `0` marks truncation) followed by `packet_count × 36`-byte packet records (`index`, `ts_sec: u64`, `ts_nsec`, `cap_len`, `orig_len`, `data_offset`, `link_type`, `interface_id`).
- **`dissect_capture` JSON layout:** UTF-8 JSON containing `status`, `format`, `truncated`, `packet_count`, `packets`, and `sessions` (with flow IDs, TCP anomaly flags, and TLS/PQC summaries).

#### Minimal Host Call Pattern (JavaScript)

```js
const bytes = await (await fetch("dist/wireglass.wasm")).arrayBuffer();
const { instance } = await WebAssembly.instantiate(bytes);
const { memory, alloc, dealloc, dissect_capture, result_ptr, result_len } = instance.exports;

const capture = new Uint8Array(pcapArrayBuffer);
const inPtr = alloc(capture.byteLength);
new Uint8Array(memory.buffer, inPtr, capture.byteLength).set(capture);

const status = dissect_capture(inPtr, capture.byteLength);
const outBytes = new Uint8Array(memory.buffer, result_ptr(), result_len());
const report = JSON.parse(new TextDecoder().decode(outBytes));
dealloc(inPtr, capture.byteLength);

console.log({ status, packets: report.packet_count, sessions: report.sessions.length });
```

> Capture bytes stay strictly inside local WASM linear memory — nothing is uploaded over the network.

---

## 3. Launch the Native Desktop UI (`wireglass.ui.main`)

The isolated pure-Blood cockpit package (`ui/`) builds a standalone native executable using `pkg/ui` (`ui.WindowHost`) and the `bordersquirrel_design` Ironbark & Obsidian dark theme.

```sh
mkdir -p dist
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui build wireglass.ui.main -o ../dist/wireglass-ui)
./dist/wireglass-ui
```

### What Launches

- **Window:** `Wireglass` (`1280×800` logical points, minimum `960×600`, dark theme).
- **Pre-loaded fixture:** An 8-packet deterministic multi-protocol sample capture covering DNS, QUIC `X25519MLKEM768` PQC handshakes, a TLS 1.1 legacy cipher/HNDL warning, HTTP, a high-entropy DNS tunnelling suspect, TLS 1.3 PQC traffic, and ARP.
- **Six workspace tabs:** `Overview`, `Packets`, `Constellation`, `Waterfall`, `Timeline`, and `Hex`.
- **Controls:** Display filter bar, packet sort/selection, colour mode toggle (`Posture` / `Protocol`), accessibility toggles (reduced motion and high contrast), and `Sample` / `Unload` capture buttons.
- **AI Capsule drawer:** Collapsed and fail-closed by default — opt-in state is never restored from persisted JSON (`wireglass_*` local state prefix).
- **Exit codes:** Returns `0` on clean window shutdown, or `2` when the native window host cannot open a surface (for example, in headless CI environments without a display server).

### Headless UI Verification (No Display Server Required)

If you are running on a headless machine, verify the desktop entrypoint and scene rendering directly:

```sh
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui test)
```

This executes deterministic `ui.Window.headless(.Dark)` and `ui.Scene.step_outline` smoke tests, checking layout bounds, tab navigation, AI drawer toggling, and WCAG AA `4.5:1` text contrast with zero wall-clock sleeps.

---

## 4. Run Full Local Checks

From the repository root:

```sh
# Core dissector: typecheck, lint, and unit tests
env -u BLOOD_DB blood --db .blood-db check
env -u BLOOD_DB blood --db .blood-db lint
env -u BLOOD_DB blood --db .blood-db test

# UI cockpit: typecheck, targeted desktop lint, and headless/unit tests
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui check)
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui lint src/main.blood src/main_tests.blood)
(cd ui && env -u BLOOD_DB blood --db ../.blood-db-ui test)
```

> Whole-package `blood lint` inside `ui/` currently emits pre-existing `unwired_export` warnings because `ui/` houses both public library modules and the `wireglass.ui.main` desktop entrypoint; target `src/main.blood src/main_tests.blood` for a clean lint check on the desktop launcher.

---

## 5. Optional: Local OpenAI-Compatible AI Endpoint

Wireglass includes an opt-in, loopback-first AI client (`src/ai/`) that sends **sanitised, metadata-only capsules** — never raw packet bytes or decrypted payloads — with redirects disabled (`MAX_REDIRECTS = 0`) and sensitive headers redacted.

| Provider | Default Base URL | Endpoint Suffix |
| --- | --- | --- |
| Ollama | `http://127.0.0.1:11434` | `/v1/chat/completions` |
| LM Studio | `http://127.0.0.1:1234` | `/v1/chat/completions` |
| vLLM | `http://127.0.0.1:8000` | `/v1/chat/completions` |

Remote endpoints require explicit opt-in, metadata/link-local/multicast/unspecified hosts are blocked, and non-loopback plaintext `http://` endpoints with credentials fail closed.

---

## Troubleshooting

- **`BLOOD_DB` rejected when pointing inside the checkout:** Pass `env -u BLOOD_DB blood --db <dir> ...` (as shown above and handled automatically by `./scripts/build-wasm.sh`), or point `BLOOD_DB` at a directory outside the repository.
- **Wrong Blood version:** Confirm `blood --version` reports `0.0.26` (the toolchain pinned in `package.blood` and `ui/package.blood`).
- **Desktop binary exits with code `2`:** No graphical window host is available in the current session. Run the headless UI test suite instead.
- **`dist/wireglass.wasm` missing after clone:** `dist/` is gitignored; regenerate it anytime with `./scripts/build-wasm.sh`.

---

## Where to Go Next

- [`README.md`](README.md) — Project overview, features, and cockpit screenshots
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Pure-Blood layer boundaries and WASM32 design
- [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) — Recorded smoke verification and artefact sizes
- [`SECURITY.md`](SECURITY.md) & [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Security guarantees, CSP baseline, and threat model
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Development workflow, coding standards, and pull request checklist
- [`docs/adr/INDEX.md`](docs/adr/INDEX.md) & [`docs/sdr/INDEX.md`](docs/sdr/INDEX.md) — Architecture and Security Decision Records
- [`LICENSE`](LICENSE) — MIT License
