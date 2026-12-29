# Wireglass Architecture

**Package:** `bordersquirrel_wireglass` (`package.blood`)
**Target Namespaces & ABI:** `wireglass.*`, `wireglass_rt_*`, `wireglass.ui`, `wireglass.wasm`
**Toolchain:** Blood `0.0.25` (zero ambient capabilities: `caps: []`)
**Design System:** `bordersquirrel_design` (**BDS**) with BloodHeroUI `v0.2.0`

---

## 1. Executive Summary

Wireglass is a client-side, zero-upload `.pcap` and `.pcapng` packet capture analyser, cryptographic posture auditor, and 3D traffic visualiser built on a pure Blood `0.0.25` dissection core compiled to `wasm32`. Every capture is validated, indexed, dissected, filtered, and optionally decrypted strictly on the user's device.

Key architectural principles:

1. **Zero Ambient Capabilities:** `package.blood` declares `caps: []`. The dissector core performs no filesystem, network, clock, or process I/O.
2. **Memory-Safe, Bounds-Checked Parsing:** All capture and protocol decoders operate over bounded slices using `std.bytes.Reader` and saturating integer math, returning explicit error variants or truncation flags rather than trapping on hostile inputs.
3. **Minimal ABI Surface:** Only a small freestanding C shim (`src/wasm_abi_state.c`) bridges WASM32 linear-memory allocation and validated byte-span staging for the declared `ffi.symbols`.
4. **Direct UI Linkage:** The Blood UI package (`ui/package.blood`) links directly against `ui`, `ui.web`, `color`, and BloodHeroUI `v0.2.0` using canonical BDS D65 OKLCH tokens—no IPC daemon or runtime theme bridge.
5. **Strict Privacy & AI Isolation:** Decrypted TLS streams and `SSLKEYLOGFILE` secrets use linear `std.crypto.Secret<T>` wrappers with explicit wipe and `ExportPolicy.NonExportableToAi`. Any AI features are opt-in, collapsed into a compact AI capsule, and fenced by strict CSP and loopback-only SSRF rules.

> **Portfolio Cutover Status:** The root package manifest (`package.blood`) has been renamed to `bordersquirrel_wireglass`. Internal module namespaces, exported C shim identifiers, and build artifact filenames are transitioning to `wireglass.*` / `wireglass_rt_*` / `wireglass.wasm` in the atomic follow-up cutover so active feature branches remain conflict-free.

---

## 2. System Topology

```mermaid
flowchart LR
    subgraph Host["Browser / Host Origin (Strict CSP)"]
        Intake["Intake Validator\n(512 MiB cap, magic sniff)"]
        Worker["Dedicated Web Worker\n(WASM32 linear memory)"]
        Store["Indexed In-Memory Store\n(Zero-copy slices, lazy trees)"]
        UI["Cockpit Shell (BDS / BloodHeroUI)\nInspector, Hex, Filter, Stream"]
        Viz["3D Constellation & Waterfall\n(WebGL2 isolated stage)"]
        AI["Compact AI Capsule (Opt-In)\nWebGPU/WASM + Non-Exportable Fence"]
    end

    subgraph Core["Pure Blood 0.0.25 Core (caps: [])"]
        ABI["WASM32 ABI + C Shim\n(16B hdr + 36B LE records)"]
        Cap["Containers\npcap.blood / pcapng.blood"]
        Dis["L2-L7 Dissectors & Sessions\nSecureMap + SipHash"]
        Tls["TLS/QUIC/X.509/JA4/PQC\nKeylog & Local Decrypt"]
        Flt["Filter & Stream Engine\nAllowlist eval + 16 MiB cap"]
    end

    Intake --> Worker
    Worker --> ABI
    ABI --> Cap --> Dis --> Tls
    Dis --> Flt
    ABI --> Store
    Store --> UI
    Store --> Viz
    Store -->|"Redacted metadata only"| AI
```

---

## 3. Repository & Module Architecture

### 3.1 Pure Blood Dissector Core (`src/`)

| Layer | Modules | Responsibility |
| --- | --- | --- |
| Core Types | `src/types.blood` | `CaptureFormat`, `ParseError`, `PacketMeta` with saturating `timestamp_ns()`, `CaptureIndex`, `MAX_PACKETS`, and `std.bytes.Reader` endian helpers. |
| Capture Containers | `src/pcap.blood`, `src/pcapng.blood` | Classic libpcap (LE/BE, usec/nsec) and PCAPNG (SHB/IDB/SPB/EPB) parsers with exact O(1) decimal/binary `if_tsresol` scaling and graceful truncation. |
| Dissection Cursor | `src/dissect/cursor/reader.blood` | Bounds-checked packet cursor abstraction shared across protocol layers. |
| L2 / L3 | `src/dissect/l2l3/{link,network}.blood` | Ethernet, 802.1Q/QinQ VLAN stacks, Linux SLL, BSD loopback endianness, ARP, IPv4, IPv6 and extension headers. |
| L4 | `src/dissect/l4/{tcp,udp_icmp}.blood` | TCP header/flags/options, UDP, ICMP, and ICMPv6 parsing. |
| Application (L7) | `src/dissect/dns/dns.blood`, `src/dissect/http/http.blood`, `src/dissect/quic/quic.blood` | DNS name decompression & entropy tunnelling heuristics, HTTP/1 & HTTP/2 frame headers, QUIC v1/v2 varints and frame parsing. |
| Session Tracker | `src/dissect/session/tracker.blood` | HashDoS-safe 5-tuple tracker backed by `std.SecureMap` + `std.SipHash` (`std.crypto.SipKey`), capped at `MAX_FLOWS = 128_000`. |
| Dissect Pipeline | `src/dissect/pipeline/{pipeline,pipeline_helpers}.blood` | Orchestrates L2–L7 decoding from `PacketMeta` + capture slice into `PacketSummary` and structured `DissectDiagnostic` entries. |
| TLS / QUIC / PQC | `src/tls/{types,record,handshake,asn1,x509,pqc,ja4,quic,quic_aead,mod}.blood` | TLS 1.0–1.3 records & handshakes, bounded DER/ASN.1 & X.509 parsing, JA4/JA4S fingerprinting, hybrid/PQC posture classification (e.g., `X25519MLKEM768`), RFC 9001 QUIC Initial AEAD unprotection. |
| Keylog & Decrypt | `src/tls/{keylog,decrypt,decrypt_prf}.blood` | Linear `std.crypto.Secret<T>` SSLKEYLOGFILE parser, constant-time random lookup, RFC 8448/5246 TLS 1.3 & 1.2 decryption, HTTP/2 frame extraction, `ExportPolicy.NonExportableToAi`. |
| Display Filter | `src/filter/{lexer,parser,eval}.blood` | Bounded lexer/parser/evaluator with fail-closed field allowlist and protocol-gated port lookups. |
| Stream Reassembly | `src/stream/{tcp_reassemble,l7_reassemble}.blood` | Bidirectional TCP stream reassembly with RTT/retransmit/zero-window diagnostics, aggregate 16 MiB cap (including OOO segments), and HTTP/TLS/DNS framing summaries. |
| WASM32 ABI | `src/wasm_abi.blood`, `src/wasm_abi_convert.blood`, `src/wasm_abi_json.blood`, `src/wasm_abi_state.c` | Exported entry points (`alloc`, `dealloc`, `parse_capture`, `dissect_capture`, `result_ptr`, `result_len`), 16-byte header + 36-byte LE packet records, per-flow TLS aggregation (`MAX_CERT_CHAIN_LEN = 32`), and validated JSON serialization. |

### 3.2 Pure Blood UI Package (`ui/`)

`ui/package.blood` links directly to Blood `ui`, `ui.web`, `color`, and BloodHeroUI `v0.2.0` (`hero.core`, `hero.theme`, `hero`; `hero.scene` in `test_deps`). It implements `ui/src/theme.blood`—the canonical `bordersquirrel_design` (BDS) theme contract—providing:

- D65 OKLCH Obsidian Noir, Cherenkov Cyan, and Arterial Crimson color functions and parity swatch tables.
- High-contrast (`>= 7:1` WCAG AAA) and reduced-motion (`ui.MotionPref`) preference structs.
- Synchronized `GpuPalette` for 3D constellation and waterfall shaders.
- Brand primitives (geometric squirrel monogram, tail curve divider, 4% obsidian watermark).
- Direct `ui.web.Surface` mount descriptors for embedding pure-Blood WASM islands.

### 3.3 Browser Client Shell (`web/`)

| Directory | Responsibility |
| --- | --- |
| `web/src/intake/` | File extension check (`.pcap`, `.pcapng`), `DEFAULT_MAX_CAPTURE_BYTES = 512 MiB`, and magic-byte sniffing before invoking the worker. |
| `web/src/worker/` | Dedicated Web Worker hosting the compiled WASM32 module, zero-copy `Uint8Array.subarray()` frame slicing, and lazy `DissectionNode` tree building on packet selection. |
| `web/src/components/` | Virtualised packet table, hierarchical dissection tree, synchronised hex/ASCII viewer, stream follower, posture audit panels, and compact AI controls. |
| `web/src/viz3d/` | Three.js WebGL2 3D Constellation (host/ASN topology) and Time-Strata Waterfall views inside an isolated stacking context (`isolation: isolate; z-index: 0`). |
| `web/src/filter/` | Client-side display filter AST, autocomplete, and fast evaluator matching backend semantics. |
| `web/src/asn/` | Built-in offline IPv4/ASN prefix trie and validated CSV import (zero network lookups). |
| `web/src/ai/` | Opt-in local heuristic classifier and WebGPU/WASM runtime with self-hosted ONNX Runtime assets (`/onnx/`), anti-loop guards, and prompt grounding. |
| `web/src/samples/` | Deterministic synthetic `.pcap`/`.pcapng` fixtures including multi-ASN PQC/HNDL/DNS-tunnelling showcases. |

---

## 4. WASM32 Binary ABI & Data Flow

The capture indexing path avoids JSON overhead across the WASM boundary:

1. Host validates file metadata and magic bytes, then allocates input span via exported `alloc(len)`.
2. Host copies capture bytes into WASM linear memory and invokes `parse_capture(ptr, len)`.
3. Core validates span bounds via the C shim (`valid_span`), dispatches to `parse_pcap` or `parse_pcapng`, and serialises a little-endian buffer:
   - **Header (16 bytes):** `status: u32`, `format: u32`, `packet_count: u32`, `flags: u32` (`FLAG_TRUNCATED = 1`).
   - **Records (`36 * packet_count` bytes):** `index: u32`, `ts_sec: u64`, `ts_nsec: u32`, `cap_len: u32`, `orig_len: u32`, `data_offset: u32`, `link_type: u32`, `interface_id: u32`.
4. Host reads output via `result_ptr()` and `result_len()`, constructs zero-copy `Uint8Array` views, and calls `dealloc`.
5. Deep per-packet dissection (`dissect_capture`) runs lazily on selection or flow inspection, returning structured JSON summaries.

---

## 5. Trust Boundaries & Capability Isolation

| Boundary | Untrusted Input / Crossing | Enforcement Mechanism |
| --- | --- | --- |
| TB-1: File / Network → Worker | Crafted `.pcap`/`.pcapng` files and L2–L7 payloads | Extension + magic sniff, `512 MiB` intake cap, `MAX_PACKETS`, `std.bytes.Reader` bounds checks, saturating timestamps, `caps: []`. |
| TB-2: WASM32 ↔ Host / C Shim | Linear memory pointers, lengths, result buffers | `valid_span(ptr, len)` overflow-safe check (`len <= limit - ptr`), `MAX_SERIALISED_PACKETS`, `status` error headers, isolated Web Worker. |
| TB-3: Keylog → Decrypt Engine | User-supplied `SSLKEYLOGFILE` text | `16 MiB` / `65_536` entry caps, exact label/hex lengths, `std.crypto.Secret<T>` linear storage, `ct_eq`, wipe on error/drop. |
| TB-4: Core → Compact AI Capsule | Decrypted payloads and adversarial packet strings | `ExportPolicy.NonExportableToAi`, omitted `std.Json` derives, redacted metadata summaries, quoted-data prompt framing. |
| TB-5: Client → External Origins | Model weight downloads & optional loopback LLM | Strict CSP `connect-src`, self-hosted `/onnx/` JSEP runtime, normative loopback-only SSRF fence with redirect refusal. |

---

## 6. Performance Envelope

Measured end-to-end in-browser throughput (file drop → WASM32 indexing → ASN/TLS/PQC indexing → first virtualised table render, Apple Silicon Chromium, single-threaded Web Worker):

| Capture Size | Packets | Parse & Load | Throughput | Packet Rate | JS Heap (Used) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `10.0 MiB` | `10,052` | `0.31 s` | `32.8 MiB/s` | `32,957 pkt/s` | `75.4 MB` |
| `50.0 MiB` | `50,256` | `0.92 s` | `54.3 MiB/s` | `54,508 pkt/s` | `197.5 MB` |
| `100.1 MiB` | `100,600` | `1.75 s` | `57.4 MiB/s` | `57,650 pkt/s` | `354.1 MB` |
| `250.2 MiB` | `251,500` | `4.20 s` | `59.5 MiB/s` | `59,852 pkt/s` | `832.6 MB` |

Sustained throughput plateaus near `~60 MiB/s` (`~60k pkt/s`) with `~3.3×` raw capture size JS heap usage due to lazy `DissectionNode` materialisation and zero-copy byte slicing.

---

## 7. Static Guardrails & Verification

- **Manifest Hygiene:** `package.blood` pins `toolchain: "0.0.25"` and `caps: []`; all exported and C-linked symbols are explicitly listed under `ffi.symbols`.
- **Complexity & Duplication (`bandage.toml`):** `duplicate-function = "error"`, `new-access = "error"`, cognitive complexity `max = 25`.
- **File Size Budget:** Every source, test, and governance file must remain `<= 600` non-blank LOC (production module split target `<= 450` LOC).
- **Deterministic Tests:** Unit and integration tests use zero wall-clock sleeps and hardcoded RFC known-answer vectors where cryptography is verified.
- **Related Records:**
  - Requirements: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)
  - Threat Model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
  - ADRs: [ADR-001](docs/adr/ADR-001-pure-blood-zero-caps-core-and-direct-ui-linkage.md), [ADR-002](docs/adr/ADR-002-bordersquirrel-design-system-and-compact-ai-capsule.md)
  - SDRs: [SDR-001](docs/sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md), [SDR-002](docs/sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)
