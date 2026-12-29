# Wireglass Requirements Specification

**Product:** Wireglass (`bordersquirrel_wireglass`)
**Scope:** Core Blood `0.0.25` Dissector, WASM32 ABI, Direct Blood UI (`wireglass.ui`), Browser Client Shell, and Optional Local AI
**Status Legend:** `Implemented` (present in repository) · `Partial` (baseline present; gap noted) · `Planned` (normative target)

---

## 1. Functional Requirements (FR)

| ID | Requirement | Acceptance Criteria | Status |
| --- | --- | --- | --- |
| FR-001 | Classic `.pcap` container parsing | Parse LE/BE microsecond (`0xa1b2c3d4`, `0xd4c3b2a1`) and nanosecond (`0xa1b23c4d`, `0x4d3cb2a1`) captures; validate major version `2`; stop gracefully with `truncated = true` on short records or `MAX_PACKETS`. | Implemented |
| FR-002 | `.pcapng` container parsing | Parse SHB, IDB, SPB, and EPB blocks in mixed section endianness; decode decimal (`exp <= 19`) and binary (`exp <= 63`) `if_tsresol` options in O(1) without `u64` overflow. | Implemented |
| FR-003 | L2–L4 dissection | Support Ethernet, 802.1Q/QinQ (up to `MAX_VLAN_TAGS = 8`), Linux SLL, BSD loopback endianness, ARP, IPv4, IPv6 (`MAX_IPV6_EXT_HEADERS = 16`), TCP flags/options, UDP, ICMP, and ICMPv6. | Implemented |
| FR-004 | L7 DNS / HTTP / QUIC dissection | Decompress DNS labels (`MAX_POINTER_HOPS = 16`, `MAX_DNS_NAME_LEN = 255`) and flag high-entropy tunnelling candidates; parse HTTP/1 headers (`MAX_HTTP_HEADERS = 64`) and HTTP/2 frame headers; parse QUIC v1/v2 varints, frames, and RFC 9001 Initial AEAD unprotection. | Implemented |
| FR-005 | TLS, X.509, JA4/JA4S & PQC posture | Parse TLS 1.0–1.3 records and handshakes, DER/ASN.1 (`MAX_ASN1_DEPTH = 32`), and X.509 certificates (`MAX_CERT_CHAIN_LEN = 32`, `MAX_RDN_ATTRS = 64`, `MAX_SAN_ENTRIES = 128`); compute JA4/JA4S fingerprints; classify hybrid/PQC key exchanges (`ML-KEM`, `X25519MLKEM768`, `ML-DSA`, `SLH-DSA`) and HNDL exposure. | Implemented |
| FR-006 | HashDoS-safe 5-tuple session tracking | Track bidirectional flows in `std.SecureMap<FlowKey, Session>` keyed with OS-randomized `std.crypto.SipKey` via `std.SipHash`; cap new flows at `MAX_FLOWS = 128_000` while continuing to update existing flows. | Implemented |
| FR-007 | Wireshark-style display filter | Lex, parse, and evaluate compound predicates (`&&`, `\|\|`, `not`, comparisons) with strict allowlist field validation (fail closed on unknown fields so `not <unknown>` never evaluates `true`) and protocol-gated port lookups (`tcp.*` requires `has_tcp`; `udp.*` requires `has_udp`). | Implemented |
| FR-008 | Stream reassembly & diagnostics | Reassemble TCP C2S/S2C streams and emit RTT, retransmit, and zero-window diagnostics; summarise HTTP, TLS, and DNS streams; enforce aggregate `MAX_STREAM_BYTES = 16 MiB` including out-of-order buffered segments. | Implemented |
| FR-009 | Local `SSLKEYLOGFILE` & TLS decryption | Parse `CLIENT_RANDOM`, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, and `SERVER_TRAFFIC_SECRET_0`; support local TLS 1.2/1.3 record decryption and HTTP/2 frame extraction verified against RFC 5246 and RFC 8448 known-answer vectors. | Implemented |
| FR-010 | Offline ASN attribution | Resolve IPv4 prefixes to ASNs and organisations via an in-memory prefix trie with optional validated local CSV import and zero outbound network calls. | Implemented |
| FR-011 | 3D Constellation & Waterfall views | Render interactive host/ASN topology and time-strata packet sequences in WebGL2 inside an isolated stacking context beneath the sticky cockpit header. | Implemented |
| FR-012 | Synthetic sample captures | Bundle deterministic in-memory `.pcap` and `.pcapng` fixtures covering DNS/HTTP, PQC TLS 1.3, QUIC v1, classical HNDL exposure, DNS tunnelling, and TCP retransmit/RST bursts. | Implemented |
| FR-013 | Compact AI capsule & grounded insights | Provide opt-in, collapsed-by-default AI summary and `Ask AI` capsule backed by local WebGPU/WASM inference with anti-loop repetition guards and redacted session metadata. | Planned |

---

## 2. Security & Privacy Requirements (SR)

| ID | Requirement | Acceptance Criteria | Status |
| --- | --- | --- | --- |
| SR-001 | Zero-upload local execution | Raw `.pcap`/`.pcapng` bytes and dissected packet contents never leave the user's device or browser origin. | Implemented |
| SR-002 | Zero ambient capabilities | `package.blood` declares `caps: []` and enumerates all exported/C-linked symbols under `ffi.symbols`. | Implemented |
| SR-003 | Strict Content Security Policy | Synchronised `<meta>` and server/preview headers enforce `default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self' blob:`, `img-src 'self' data:`, `style-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, no `'unsafe-inline'`/`'unsafe-eval'`/`*`/`https:`/`http:` wildcards, and an explicit `connect-src` allowlist with zero host wildcards. Currently ships `connect-src 'self' https://huggingface.co https://*.hf.co https://cas-bridge.xethub.hf.co` in `web/index.html` and `web/vite.config.ts`; eliminating the `https://*.hf.co` subdomain wildcard remains open (see [SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)). | Partial |
| SR-004 | Self-hosted AI runtime assets | ONNX Runtime Web JSEP assets are served locally from `/onnx/` rather than third-party CDNs; model weight fetches occur only after explicit user opt-in. | Implemented |
| SR-005 | Untrusted capture DoS bounds | Enforce `DEFAULT_MAX_CAPTURE_BYTES = 512 MiB`, `MAX_PACKETS = 119_304_646`, `MAX_SERIALISED_PACKETS = 119_304_646`, `MAX_FLOWS = 128_000`, `MAX_STREAM_BYTES = 16 MiB`, and per-protocol caps documented in [SDR-001](sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md). | Implemented |
| SR-006 | Overflow-free timestamp arithmetic | `PacketMeta.timestamp_ns()` uses `std.u64.saturating_mul` and `std.u64.saturating_add`; PCAPNG subsecond ticks clamp to `< 1_000_000_000`. | Implemented |
| SR-007 | Real error payloads | Parser error variants preserve the real offending byte, offset, or frame type rather than fabricating synthetic zeros. | Implemented |
| SR-008 | Linear secret handling | Keylog entries, derived TLS traffic keys, and QUIC Initial AEAD materials live inside `linear struct` + `std.crypto.Secret<T>`, omit `Copy`/`Show`/`std.Json`, match `client_random` via `std.crypto.ct_eq`, and explicitly wipe on error/drop/limit overflow. | Implemented |
| SR-009 | Non-exportable decrypted payloads | `DecryptedTlsRecord`, `DecryptedStream`, `DecryptedHttp2Frame`, and `DecryptedHttp2Stream` carry `ExportPolicy.NonExportableToAi`, omit `std.Json`, and are excluded from all AI prompts. | Implemented |
| SR-010 | Zero hardcoded secret-like literals | Source and test files contain no hardcoded secret/token/key/password-named string/hex assignments and no contiguous PEM header literals. | Implemented |
| SR-011 | Local LLM SSRF fence | Any optional loopback LLM connector must enforce default-off opt-in, exact canonical `127.0.0.1` / `[::1]` host matching, redirect refusal, pinned address resolution, metadata/RFC 1918/IPv4-mapped IPv6 blocking, timeouts, and response size caps per [SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md). | Planned |
| SR-012 | Prompt-injection resistance | Untrusted packet metadata passed to local AI must be redacted (no decrypted payload or key material), size-bounded, and delimited strictly as data. | Implemented |

---

## 3. UI, Design System & Accessibility Requirements (UIR)

| ID | Requirement | Acceptance Criteria | Status |
| --- | --- | --- | --- |
| UIR-001 | `bordersquirrel_design` (BDS) parity | Share D65 OKLCH Obsidian Noir / Cherenkov Cyan / Arterial Crimson swatches, `12/14/16/20/30/36 pt` scale, squirrel monogram, tail divider, and 4% obsidian watermark across `ui/src/theme.blood` and web CSS. | Implemented |
| UIR-002 | Cartesian `oklab` color mixing | Use `color-mix(in oklab, ...)` exclusively for tints, hovers, and hairlines; prohibit `color-mix(in oklch, ...)` on neutrals. | Implemented |
| UIR-003 | Five-layer CSS cascade | Organise stylesheets as `@layer tokens, base, layout, components, utilities` with zero `!important` outside `[hidden]`, zero external font/CSS CDNs, and `tabular-nums` for telemetry/hex offsets. | Implemented |
| UIR-004 | WCAG AA/AAA contrast | Default palette achieves `>= 7:1` for primary text and `>= 4.5:1` for muted/border/focus; high-contrast mode achieves `>= 7:1` across foreground, muted, border, and focus, and disables the background watermark. | Implemented |
| UIR-005 | Motion & forced-colors support | Gate all animations/View Transitions inside `prefers-reduced-motion: no-preference` (plus `CockpitPrefs.reduced_motion` → `ui.MotionPref.Reduced`); provide crisp system-color fallbacks under `forced-colors: active`. | Implemented |
| UIR-006 | Narrow/mobile (`390×844`) ergonomics | Sticky cockpit header wraps cleanly to two rows at `<= 1080px` with ellipsis truncation on pills, zero clipping at `<= 540px`, horizontal scroll on packet table, and `>= 44px` touch targets on primary interactive controls. | Implemented |
| UIR-007 | Keyboard navigation | Support `/` (focus filter), `j`/`k` or arrow keys (step packets), `1`/`2` (3D view switch), `e`/`c` (expand/collapse tree), `?` (shortcuts dialog), and `Esc` (dismiss). | Implemented |
| UIR-008 | Compact AI capsule footprint | When idle or collapsed, AI occupies at most one compact header/edge capsule control so packet tables, hex dumps, dissection trees, and 3D canvases retain maximum viewport area. | Planned |

---

## 4. Non-Functional & Governance Requirements (NFR)

| ID | Requirement | Acceptance Criteria | Status |
| --- | --- | --- | --- |
| NFR-001 | Throughput & heap efficiency | Index and render `250+ MiB` captures at `>= 50 MiB/s` in a single-threaded Chromium Web Worker with steady-state JS heap `<= 4×` capture size via lazy `DissectionNode` trees and zero-copy byte slicing. | Implemented |
| NFR-002 | Modularity & file size cap | Every modified or newly authored file is `<= 600` non-blank LOC (production module split target `<= 450` LOC). | Implemented |
| NFR-003 | Complexity & duplication | `bandage.toml` enforces cognitive complexity `max = 25`, `duplicate-function = "error"`, and `new-access = "error"`. | Implemented |
| NFR-004 | Deterministic, sleep-free tests | Unit and integration tests contain zero wall-clock sleeps and pass reliably via `blood test` and `vitest`. | Implemented |
| NFR-005 | Single-brand Wireglass naming | New governance, ADRs, SDRs, and target namespaces use `Wireglass` / `bordersquirrel_wireglass` / `bordersquirrel_design` (BDS) exclusively. | Implemented |

---

## 5. Verification Mapping (VR)

| Requirement Group | Primary Verification Mechanism |
| --- | --- |
| FR-001–FR-002, SR-005–SR-006 | `src/pcap_tests.blood`, `src/pcapng_tests.blood`, `src/wasm_abi_tests.blood` boundary tests |
| FR-003–FR-006, SR-007 | `src/dissect/**/*_tests.blood`, `src/tls/{x509,quic,handshake,ja4,pqc}_tests.blood`, `SessionTracker` `MAX_FLOWS` test |
| FR-007–FR-008 | `src/filter/expr_tests.blood` (incl. `not` unknown-field & protocol-gating regressions), `src/stream/reassemble_tests.blood` (incl. OOO `MAX_STREAM_BYTES` test) |
| FR-009, SR-008–SR-010 | `src/tls/keylog_tests.blood`, `src/tls/decrypt_tests.blood`, `src/tls/decrypt_prf_tests.blood` (RFC 8448 & RFC 5246 KATs) |
| SR-003–SR-004, UIR-001–UIR-006 | `ui/src/theme_*_tests.blood`, `web/src/csp.test.ts`, `web/src/styles.test.ts`, `web/src/ai/runtime/onnx_wasm_paths.test.ts` |
| SR-011–SR-012 | `web/src/ai/runtime/guard.test.ts`, future SSRF unit matrix covering encoded/mapped loopback & `3xx` refusal |
| NFR-002–NFR-004 | `blood check`, `blood test`, `blood lint`, `bandage` audit, CI line-count check |
