<p align="center"><img src="docs/assets/wasmshark-logo.png" alt="WASMshark logo" width="160" height="160" /></p>

# WASMshark

**Client-side, zero-upload `.pcap` / `.pcapng` packet capture analyser and 3D visualiser powered by [Blood](https://blood-lang.org/) → WASM32.**

WASMshark brings high-throughput network forensics directly to your browser—combining a bounds-checked WebAssembly packet dissector, post-quantum cryptography (PQC) TLS posture analysis, JA4 fingerprinting, interactive 3D traffic visualisations, and opt-in local WebGPU/WASM AI under a strict Content Security Policy.

---

## Why WASMshark?

- **Zero-upload client-side analysis:** Every `.pcap` and `.pcapng` file is validated, parsed, and dissected locally in a browser Web Worker running Blood compiled to `wasm32`. Capture bytes never leave your machine.
- **PQC TLS posture & JA4 fingerprinting:** Inspect TLS 1.3 hybrid key exchange (such as `X25519MLKEM768`), classify Harvest-Now-Decrypt-Later (HNDL) exposure and deprecated TLS versions, and compute JA4 client fingerprints.
- **Opt-in local AI with strict CSP:** Run on-device session classification and insights via `@huggingface/transformers` (WebGPU with WASM fallback), self-hosted ONNX Runtime assets, and explicit CSP allowlists—enabled only when you opt in.

---

## Features

- **L2–L7, TLS, QUIC, PQC & JA4 Dissection:** Bounds-checked Blood WASM32 parsers for libpcap (`.pcap`) and PCAPNG (`.pcapng`) captures covering Ethernet, IPv4/IPv6, TCP/UDP, DNS, HTTP, QUIC, TLS records/handshakes, PQC posture classification, and JA4 fingerprinting (`src/`).
- **Cockpit Header, Popovers & View Transitions:** Sticky smoked-glass cockpit bar (`z-index: 30`) with live capture, packet count, and PQC/HNDL posture telemetry pills, responsive two-row wrapping on narrow/mobile viewports (`<= 1080px` / `<= 540px`), native `[popover]` controls for `ASN Table` and `AI Settings`, an `Intake` view toggle, and `startViewTransition()` transitions (respecting `prefers-reduced-motion: reduce`) across intake, workspace, and 3D views (`web/src/App.ts`, `web/src/viz3d/ui/Viz3dViewport.ts`).
- **Keyboard Shortcuts:** Fast workspace navigation with `/` (focus filter), `j`/`↓` and `k`/`↑` (step packets), `1`/`2` (switch 3D Constellation / Waterfall), `e`/`c` (expand / collapse dissection tree), `?` (shortcuts dialog), and `Esc` (close dialog).
- **3D Constellation & Waterfall Views:** Interactive Three.js WebGL2 visualisations for exploring host/ASN topology (`3D Constellation`) and time-ordered packet/flow sequences (`3D Waterfall`) (`web/src/viz3d/`).
- **Virtualised Packet Inspector:** High-frame-rate virtualised packet list with relative capture timestamps (`+0.000000s` from the first packet, with absolute timestamps on hover), hierarchical protocol tree, and hex/ASCII byte inspector (`web/src/components/inspector/`).
- **Display Filter Bar:** Fast client-side expression filtering over protocol, IP, port, ASN, PQC posture, and packet metadata (`web/src/filter/`).
- **Session Stream Follower:** Reassemble and inspect TCP/application payload streams across client and server directions (`web/src/components/stream/`).
- **Offline ASN Lookup:** Built-in, zero-network IPv4/ASN prefix resolution for instant autonomous system attribution (`web/src/asn/`).

---

## Screenshots

### 3D ASN Constellation & Post-Quantum TLS Posture Audit
![WASMshark 3D ASN Constellation and Post-Quantum TLS Posture Audit](docs/assets/screenshot-constellation.png)

### 3D Time-Strata Waterfall View
![WASMshark 3D Time-Strata Waterfall View](docs/assets/screenshot-waterfall.png)

### 4-Pane Deep Inspector, Synchronised Hex Dump & On-Device AI
![WASMshark 4-Pane Deep Inspector, Synchronised Hex Dump and On-Device AI](docs/assets/screenshot-inspector-ai.png)

## Architecture

```mermaid
flowchart LR
    Capture["Capture (.pcap/.pcapng)"] --> Worker["Blood WASM32 Worker"]
    Worker --> Store["Indexed Store"]
    Store --> Views["3D Constellation/Waterfall + Virtualised Inspector + Optional Local AI"]
```

1. **Intake & Validation:** Captures are checked client-side for `.pcap`/`.pcapng` extensions, size bounds (`100 MiB` default cap), and libpcap/PCAPNG magic bytes before entering the worker.
2. **Blood WASM32 Worker:** The compiled `wasmshark.wasm` module (`src/` → `web/public/wasm/wasmshark.wasm`) dissects frames in linear memory inside a dedicated Web Worker (`web/src/worker/`), keeping the UI thread responsive.
3. **Indexed Store:** Dissected packet summaries, flows, ASN attributions, and TLS/PQC metadata are indexed in browser memory for instant filtering, stream reassembly, and 3D rendering.
4. **Visualisation & Optional Local AI:** The store feeds the Three.js 3D Constellation/Waterfall views, the virtualised packet/hex inspector, and—only when explicitly enabled—the local WebGPU/WASM AI pipeline (`web/src/ai/`).
5. **Blood-Sonar Obsidian Design System:** The UI is styled via [`web/src/styles.css`](web/src/styles.css) using a five-layer CSS cascade (`@layer tokens, base, layout, components, utilities`), perceptual `oklch()` / `color-mix(in oklab, ...)` tokens, compositor-only `prefers-reduced-motion: no-preference` animations, `forced-colors: active` fallbacks, an isolated `.viz3d-stage-host` stacking context (`isolation: isolate`) beneath the sticky cockpit header, and zero external style/font dependencies—documented in [`web/DESIGN_SYSTEM.md`](web/DESIGN_SYSTEM.md).

---

## Privacy & CSP Guarantees

WASMshark enforces a strict Content Security Policy in both [`web/index.html`](web/index.html) (`<meta http-equiv="Content-Security-Policy">`) and [`web/vite.config.ts`](web/vite.config.ts) (`CSP_POLICY` for `server` and `preview` headers), verified in sync by [`web/src/csp.test.ts`](web/src/csp.test.ts):

| Directive | Value | Purpose |
| --- | --- | --- |
| `default-src` | `'self'` | Restrict all resource loading to same-origin by default |
| `script-src` | `'self' 'wasm-unsafe-eval'` | Allow same-origin scripts and WebAssembly compilation (no `'unsafe-inline'` or `'unsafe-eval'`) |
| `worker-src` | `'self' blob:` | Allow dedicated Web Workers and ONNX WASM worker threads |
| `connect-src` | `'self' https://huggingface.co https://*.hf.co https://cas-bridge.xethub.hf.co` | Restrict outbound requests solely to opt-in Hugging Face model weight downloads |
| `img-src` | `'self' data:` | Allow same-origin images and inline SVG/data URLs |
| `style-src` | `'self'` | Allow only same-origin stylesheets |
| `object-src` | `'none'` | Block legacy plugins (`<object>`, `<embed>`) |
| `base-uri` | `'none'` | Prevent `<base>` tag injection |
| `form-action` | `'none'` | Disallow form submissions |

- **No capture telemetry or uploads:** `.pcap`/`.pcapng` bytes never leave the browser.
- **Self-hosted ONNX Runtime:** `ort-wasm-simd-threaded.jsep.mjs` and `ort-wasm-simd-threaded.jsep.wasm` are served from `/onnx/` via [`web/vite.config.ts`](web/vite.config.ts) rather than third-party CDNs.

---

## Quick Start

### Prerequisites

- **[Blood](https://blood-lang.org/) toolchain** (`blood`, v0.0.23+) for compiling `src/` to `wasm32` and running Blood unit tests.
- **Node.js & npm** (LTS recommended) for the `web/` TypeScript + Vite application and Vitest suite.

### Build, Run & Test

```sh
# 1. Build the Blood -> WASM32 dissector (outputs web/public/wasm/wasmshark.wasm)
./scripts/build-wasm.sh

# 2. Install web dependencies
npm --prefix web install

# 3. Start the local Vite dev server
npm --prefix web run dev

# 4. Run TypeScript type-check and production bundle
npm --prefix web run build

# 5. Run the web unit & integration test suite (Vitest)
npm --prefix web run test

# 6. Run the Blood dissector unit tests
env -u BLOOD_DB blood --db .blood-db test
```

### Built-in Synthetic Sample Captures

No capture file on hand? Load any of the deterministic synthetic captures built into [`web/src/samples/index.ts`](web/src/samples/index.ts) directly from the hero intake stage (each sample card displays format, packet count, and protocol highlight pills):

| Filename | Format | Highlights |
| --- | --- | --- |
| `dns-http.pcap` | `pcap` | 8-packet deterministic DNS lookup, TCP handshake, HTTP `GET`/`200`, and teardown in libpcap format |
| `dns-http.pcapng` | `pcapng` | 8-packet deterministic DNS lookup, TCP handshake, HTTP `GET`/`200`, and teardown in PCAPNG format |
| `multi-asn-pqc-showcase.pcapng` | `pcapng` | Multi-ASN showcase featuring `X25519MLKEM768` TLS 1.3 (`PQC_PROTECTED`), QUIC v1, classical TLS 1.2 ECDHE (`CLASSICAL_HNDL_EXPOSED`), DNS tunnelling/NXDOMAIN anomaly, and weak TLS 1.0 + TCP retransmit/RST burst |

---

## Browser Compatibility

| Platform | Browser | WebAssembly (Core Dissector) | WebGL2 (3D Constellation & Waterfall) | WebGPU (Opt-in Local AI) |
| --- | --- | --- | --- | --- |
| **Desktop** | Chrome / Edge 113+ | Supported | Supported | Supported (WASM fallback available) |
| **Desktop** | Firefox 115+ | Supported | Supported | Experimental / WASM fallback |
| **Desktop** | Safari 17+ (macOS) | Supported | Supported | Partial / WASM fallback |
| **Mobile** | Chrome (Android) | Supported | Supported | Supported on modern devices / WASM fallback |
| **Mobile** | Safari (iOS 17+) | Supported | Supported | Partial / WASM fallback |

---

## Governance & Community

- **License:** [MIT License](LICENSE)
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for development workflow, coding standards, and pre-push checks.
- **Code of Conduct:** Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Security:** See [SECURITY.md](SECURITY.md) for our browser security model and private vulnerability reporting.
