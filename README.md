<p align="center"><img src="docs/assets/wireglass-logo.png" alt="BorderSquirrel / Wireglass logo" width="160" height="160" /></p>

# Wireglass

**Pure-Blood, zero-upload `.pcap` / `.pcapng` packet capture analyser, post-quantum cryptography (PQC) auditor, and telemetry cockpit compiled to WASM32.**

- **Repository:** <https://github.com/gofastercloud/wireglass>
- **Site:** <https://wireglass.bordersquirrel.io>
- **License:** [MIT License](LICENSE) (MIT Open Source)
- **Toolchain:** [Blood](https://blood-lang.org/) `0.0.25` — **zero npm dependencies**

Wireglass replaces the legacy npm/Vite/TypeScript/Three.js/SmolLM2-135M web shell with a 100% pure-Blood stack: a zero-capability (`caps: []`) packet dissection and security core (`src/`) paired with an isolated pure-Blood UI cockpit (`ui/`) built on first-party `pkg/color`, `pkg/ui`, and `pkg/ui.web` following the `bordersquirrel_design` (BDS) Ironbark & Obsidian theme contract.

---

## Why Wireglass?

- **Zero npm, zero third-party JS runtime:** No `node_modules`, no Vite/TypeScript build chain, no Three.js bundle, and no in-browser SmolLM2-135M/ONNX model downloads.
- **Zero ambient capabilities (`caps: []`):** Both the core package (`bordersquirrel_wireglass` in [`package.blood`](package.blood)) and the UI package (`bordersquirrel_wireglass_ui` in [`ui/package.blood`](ui/package.blood)) declare `caps: []`—no ambient filesystem, network, clock, or process authority inside the core dissector.
- **Zero-upload client-side analysis:** Captures are validated, indexed, dissected, filtered, and optionally decrypted locally in WebAssembly (`dist/wireglass.wasm`) linear memory. Capture bytes never leave your machine.
- **PQC posture, fingerprinting & threat detection:** Inspect TLS 1.3 hybrid key exchanges (such as `X25519MLKEM768`), classify Harvest-Now-Decrypt-Later (HNDL) exposure, compute JA4/JA4S/JA4H fingerprints, and run deterministic threat and anomaly detectors across sessions.

---

## Features

- **Capture Containers (`src/pcap.blood`, `src/pcapng.blood`):** Classic libpcap (LE/BE, microsecond/nanosecond) and PCAPNG (SHB/IDB/SPB/EPB) parsers with exact `if_tsresol` scaling, saturating nanosecond timestamp arithmetic, and graceful truncation.
- **L2–L7 Protocol Dissection (`src/dissect/`):** Bounds-checked parsers for Ethernet, 802.1Q/QinQ VLAN stacks, Linux SLL, BSD loopback, ARP, IPv4/IPv6 (with extension headers), TCP, UDP, ICMP/ICMPv6, DNS, HTTP/1 & HTTP/2 framing, and QUIC v1/v2.
- **HashDoS-Safe Session Tracking (`src/dissect/session/tracker.blood`):** Bidirectional 5-tuple tracker backed by `std.SecureMap` + `std.SipHash` (`std.crypto.SipKey`), capped at `MAX_FLOWS = 128_000`.
- **TLS, X.509, PQC & Keylog Decryption (`src/tls/`):** TLS 1.0–1.3 records and handshakes, bounded DER/ASN.1 and X.509 parsing, PQC posture classification, RFC 9001 QUIC Initial AEAD unprotection, and linear `std.crypto.Secret<T>` `SSLKEYLOGFILE` decryption (RFC 5246 / RFC 8448 KAT-verified) fenced with `ExportPolicy.NonExportableToAi`.
- **Fingerprinting & Threat Detection (`src/security/`):** JA4/JA4S/JA4H fingerprinting (cookie values redacted from `Show`/`std.Json` output) and deterministic detectors for cleartext credentials, DNS tunnelling, C2 beaconing, SYN floods, port scans, and suspicious TLS certificates.
- **Display Filter & Stream Reassembly (`src/filter/`, `src/stream/`):** Compound predicate display filter with fail-closed field allowlist and protocol-gated port lookups, plus bidirectional TCP/L7 stream reassembly enforcing an aggregate `MAX_STREAM_BYTES = 16 MiB` cap (including out-of-order segments).
- **Opt-In Local AI Endpoint Client & Scrubber (`src/ai/`):** Default loopback-only OpenAI-compatible client (Ollama / LM Studio / vLLM / custom) with strict URL/SSRF validation, zero redirects (`MAX_REDIRECTS = 0`), sensitive header redaction, and control-character/query-value sanitisation—never sending raw or decrypted payloads.
- **Pure-Blood Wireglass Cockpit (`ui/`):** Isolated Blood `0.0.25` UI package built on first-party `pkg/color`, `pkg/ui`, and `pkg/ui.web` using the `bordersquirrel_design` (BDS) Ironbark & Obsidian D65 OKLCH palette, WCAG contrast and reduced-motion preferences, Constellation/Waterfall/Timeline/Hex visualisations, packet table, and opt-in AI drawer (`wireglass_*` local state prefix, window title `Wireglass`).

---

## Screenshots

*Rendered directly from the pure-Blood `ui/` (`wireglass.ui`) `ui.web.Surface` frame draw list using the built-in deterministic sample capture (`wireglass-sample-pqc.pcapng`) under the `bordersquirrel_design` (BDS) Ironbark & Obsidian theme.*

### Pure-Blood BDS Cockpit Overview
![Wireglass Pure-Blood BDS Cockpit Overview showing PQC metrics, timeline chart, packet table, and collapsed AI Capsule](docs/assets/wireglass-ui.png)

### Pure-Blood BDS ASN Constellation View
![Wireglass Pure-Blood BDS ASN Constellation View showing orbital rings, host nodes, and curved flow conduits coloured by posture](docs/assets/wireglass-constellation.png)

---

## Architecture

```mermaid
flowchart LR
    Capture["Capture (.pcap / .pcapng)"] --> Abi["WASM32 ABI & C Shim (dist/wireglass.wasm)"]
    Abi --> Core["Pure Blood 0.0.25 Core (src/, caps: [])"]
    Core --> Ui["Pure-Blood Wireglass Cockpit (ui/, BDS / caps: [])"]
    Core -. "Redacted metadata only" .-> Ai["Opt-In Loopback AI Client (src/ai/)"]
```

| Path | Package / Role |
| --- | --- |
| [`package.blood`](package.blood) | Root manifest `bordersquirrel_wireglass` (`toolchain: "0.0.25"`, `caps: []`) with declared WASM32 `ffi.symbols` and minimal freestanding shim `src/wasm_abi_state.c`. |
| `src/` | Pure-Blood capture parsers, L2–L7 dissectors, TLS/QUIC/X.509/PQC/keylog engine, JA4H & threat detectors, display filter, stream reassembly, loopback AI client/scrubber, and WASM32 ABI. |
| [`ui/package.blood`](ui/package.blood) | Isolated pure-Blood cockpit package (`bordersquirrel_wireglass_ui`, `caps: []`) linking first-party `pkg/ui`, `pkg/ui.web`, and `pkg/color` under the BDS Ironbark & Obsidian contract. |
| [`scripts/build-wasm.sh`](scripts/build-wasm.sh) | Builds `bordersquirrel_wireglass` to `dist/wireglass.wasm` (`--target wasm32 --emit cdylib`). |
| `docs/` | Architecture Decision Records ([`ADR-001`](docs/adr/ADR-001-pure-blood-zero-caps-core-and-direct-ui-linkage.md), [`ADR-002`](docs/adr/ADR-002-bordersquirrel-design-system-and-compact-ai-capsule.md)), Security Decision Records ([`SDR-001`](docs/sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md), [`SDR-002`](docs/sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)), [`REQUIREMENTS.md`](docs/REQUIREMENTS.md), and [`THREAT_MODEL.md`](docs/THREAT_MODEL.md). |

---

## Quick Start

### Prerequisites

- **[Blood](https://blood-lang.org/) toolchain `0.0.25`** (plus Clang 16+ as required by Blood for native builds/tests).
- **No Node.js or npm required.**

### Build & Test

```sh
# 1. Build the Blood -> WASM32 dissector (outputs dist/wireglass.wasm)
./scripts/build-wasm.sh

# 2. Run the Blood dissector core unit tests
env -u BLOOD_DB blood --db .blood-db test

# 3. Check & lint the Blood core
env -u BLOOD_DB blood --db .blood-db check
env -u BLOOD_DB blood --db .blood-db lint

# 4. Run the pure-Blood UI cockpit tests
(cd ui && env -u BLOOD_DB blood --db ../.blood-db test)
```

> **Note:** On environments where `BLOOD_DB` points inside the checkout, pass `--db <path>` with `env -u BLOOD_DB` as shown above (handled automatically by [`scripts/build-wasm.sh`](scripts/build-wasm.sh)).

---

## Governance & Community

- **License:** [MIT License](LICENSE)
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for development workflow and repository standards.
- **Code of Conduct:** Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Security Policy:** See [SECURITY.md](SECURITY.md) for our threat model, pure-Blood security guarantees, strict CSP baseline for `wireglass.bordersquirrel.io`, and private vulnerability reporting.
