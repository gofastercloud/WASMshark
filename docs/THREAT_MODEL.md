# Wireglass Threat Model

**Product:** Wireglass (`bordersquirrel_wireglass`)
**Methodology:** STRIDE per trust boundary, grounded in repository controls
**Related Records:** [SDR-001](sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md) · [SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md) · [SECURITY.md](../SECURITY.md)

---

## 1. Scope & Security Objectives

Wireglass analyses **hostile, untrusted network packet captures** (`.pcap`, `.pcapng`) captured from live or compromised environments while optionally decrypting TLS sessions with user-supplied `SSLKEYLOGFILE` secrets and presenting opt-in local AI insights.

Security objectives:

1. **Confidentiality:** Capture bytes, `SSLKEYLOGFILE` secrets, and decrypted TLS/HTTP/2 plaintexts never leave the user's device and never enter AI prompts or diagnostic logs.
2. **Integrity:** Malicious packets cannot corrupt parser state, spoof ABI status/bounds, invert filter allowlist logic, or inject executable script/style into the UI.
3. **Availability:** Crafted captures, HashDoS 5-tuples, decompression loops, or deep ASN.1/TLS nesting cannot cause panics, integer overflow traps, unbounded memory growth, or UI freezes.

### Out of Scope

- Compromise of the user's OS, browser engine, or active browser extensions inside the same origin.
- Physical/microarchitectural side channels beyond constant-time `client_random` matching (`std.crypto.ct_eq`).
- Production cryptographic assurance of pre-1.0 unaudited Blood `std.crypto` primitives (used here for local forensic decryption, not key agreement or authentication of live traffic).

---

## 2. Protected Assets

| Asset ID | Asset | Sensitivity | Storage Location |
| --- | --- | --- | --- |
| A-1 | Raw `.pcap` / `.pcapng` capture bytes | High (may hold PII, creds, topology) | Browser memory / WASM32 linear memory |
| A-2 | Dissected packet, flow, and ASN metadata | Medium–High | Indexed JS store & Web Worker memory |
| A-3 | `SSLKEYLOGFILE` traffic/master secrets | Critical | Linear `std.crypto.Secret<T>` inside core |
| A-4 | Decrypted TLS / HTTP/2 payload plaintext | Critical | `DecryptedTlsRecord` / `DecryptedStream` (local-only, wiped on drop) |
| A-5 | Browser origin DOM & WebGL/WASM sandbox | High | Same-origin CSP-isolated document |
| A-6 | Local host & loopback services | High | Host OS loopback (relevant only if optional loopback LLM is enabled) |

---

## 3. Trust Boundaries & Data Flow

```mermaid
flowchart LR
    U["Untrusted Capture\n(.pcap/.pcapng, L2-L7)"] -->|"TB-1"| I["Intake + Worker\n(512 MiB cap)"]
    I -->|"TB-2 (C ABI)"| W["Blood WASM32 Core\n(caps: [])"]
    K["User SSLKEYLOGFILE\n(<=16 MiB)"] -->|"TB-3"| W
    W -->|"TB-2 (LE/JSON)"| S["Indexed Store\n& BDS UI"]
    W -.->|"BLOCKED: NonExportableToAi"| AI["Compact AI Capsule\n(Opt-In)"]
    S -->|"Redacted Metadata"| AI
    AI -->|"TB-5 (CSP / SSRF Fence)"| N["HF Model Weights or\nLoopback LLM (planned)"]
```

- **TB-1 (Capture → Intake & Worker):** Completely untrusted binary input from external networks or incident response artefacts.
- **TB-2 (WASM32 Linear Memory ↔ JS Host & C Shim):** Numeric offsets, pointers, packet counts, and JSON strings cross the freestanding ABI boundary.
- **TB-3 (User Keylog File → Decryption Engine):** Textual secret material that must be strictly validated, isolated, and wiped.
- **TB-4 (Dissector / Decryptor → Compact AI Capsule):** Packet payloads contain attacker-controlled strings (SNI, DNS labels, HTTP headers, URIs) and potentially decrypted secrets.
- **TB-5 (Client → External / Loopback Endpoints):** Outbound HTTPS model-weight downloads (browser) and any future opt-in local LLM HTTP endpoint.

---

## 4. STRIDE Threat Register

| ID | Boundary | Category | Threat Description | Primary Mitigation | Control / Module |
| --- | --- | --- | --- | --- | --- |
| T-01 | TB-1 | Tampering / DoS | Integer overflow in `ts_sec * 1e9`, `data_offset + cap_len`, or `count * 36` causing trap or OOB slice. | Saturating `timestamp_ns()`, subtraction-based bounds checks (`cap_len <= len - offset`), `MAX_PACKETS`, `MAX_SERIALISED_PACKETS`. | `src/types.blood`, `src/pcap.blood`, `src/pcapng.blood`, `src/wasm_abi.blood` ([SDR-001](sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md)) |
| T-02 | TB-1 | DoS | Packet/flow flood or crafted 5-tuples triggering hash-collision quadratic slowdown (HashDoS). | `DEFAULT_MAX_CAPTURE_BYTES = 512 MiB`, `std.SecureMap` + `std.SipHash` (`std.crypto.SipKey`), `MAX_FLOWS = 128_000`. | `web/src/intake/validate.ts`, `src/dissect/session/tracker.blood` |
| T-03 | TB-1 | DoS | Decompression/nesting bombs in DNS pointers, VLAN stacks, IPv6 ext headers, TLS records, ASN.1 DER, X.509 RDNs, or QUIC frames. | Hard bounds at every parser loop (`MAX_POINTER_HOPS = 16`, `MAX_VLAN_TAGS = 8`, `MAX_IPV6_EXT_HEADERS = 16`, `MAX_ASN1_DEPTH = 32`, `MAX_RDN_ATTRS = 64`, `MAX_CERT_CHAIN_LEN = 32`, `MAX_TLS_RECORDS = 1024`, `MAX_QUIC_FRAMES = 1024`). | `src/dissect/**`, `src/tls/{asn1,x509,record,handshake,quic}.blood` |
| T-04 | TB-1 | DoS | TCP out-of-order segment flood exhausting heap during stream reassembly. | Charge OOO buffered bytes against aggregate `MAX_STREAM_BYTES = 16 MiB`; cap `MAX_OOO_SEGMENTS = 256` and `MAX_PENDING_ACKS = 128`; drop and set `diag.truncated = true`. | `src/stream/tcp_reassemble.blood` |
| T-05 | TB-1 | Elevation / Spoofing | Filter logic bypass via negated unknown field (`not tcp.prot == 443`) or UDP packets matching `tcp.dstport == 443`. | Fail-closed field allowlist at parse/eval time; gate `tcp.*` on `has_tcp` and `udp.*` on `has_udp`. | `src/filter/{parser,eval}.blood` |
| T-06 | TB-2 | Tampering / Info Disc | Malformed pointer/length passed to C ABI shim causing OOB read/write or stale result aliasing. | `valid_span(ptr, len)` overflow-safe check; clear `g_result_ptr`/`g_result_len` before free/republish; `caps: []`; WASM32 linear-memory sandbox. | `src/wasm_abi_state.c`, `src/wasm_abi.blood`, `package.blood` |
| T-07 | TB-3 | Info Disclosure | `SSLKEYLOGFILE` secrets leaked via cloning, debug formatting, JSON export, or error paths. | `linear struct` + `std.crypto.Secret<T>`, no `Copy`/`Show`/`std.Json`, `buf.zeroize()` on hex parse error, wipe on `push_with_limit` overflow and table drop, `ct_eq` matching. | `src/tls/keylog.blood`, `src/tls/decrypt.blood`, `src/tls/quic_aead.blood` ([SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)) |
| T-08 | TB-4 | Info Disclosure | Decrypted TLS/HTTP/2 plaintext accidentally forwarded into AI prompts or telemetry. | `ExportPolicy.NonExportableToAi` type tag, `is_ai_exportable()` returns `false`, omitted `std.Json` derives, redacted metadata-only summaries. | `src/tls/decrypt.blood`, `web/src/ai/classifier/summary.ts` |
| T-09 | TB-4 | Tampering (XSS / Prompt Inj.) | Attacker-controlled DNS/SNI/HTTP strings execute JS in UI or hijack local LLM output. | Safe DOM text binding (no unsafe HTML injection), strict CSP (`script-src 'self' 'wasm-unsafe-eval'`), quoted-data prompt framing, anti-loop/hallucination guard. | `web/index.html`, `web/vite.config.ts`, `web/src/ai/runtime/` |
| T-10 | TB-5 | Info Disclosure / SSRF | Silent telemetry egress, compromised third-party CDN script, or SSRF against metadata/LAN services via custom local LLM URL. | Zero-upload architecture, self-hosted `/onnx/` assets, scoped `connect-src` allowlist (currently includes `https://*.hf.co` subdomain wildcard; zero-host-wildcard hardening open under `SR-003`), normative loopback-only SSRF fence (`127.0.0.1` / `[::1]` only, `redirect: "error"`, pinned IP, timeout/size caps). | `web/vite.config.ts`, `web/src/csp.test.ts` ([SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)) |
| T-11 | TB-4 | Repudiation / Mislead | Fabricated error metadata (`offset: 0`, `first_byte: 0`) hides real offending packet bytes during triage. | Preserve real offending byte, offset, and frame type in structured error variants; explicit `truncated` flags on caps. | `src/tls/quic.blood`, `src/dissect/pipeline/` |

---

## 5. Key Abuse Cases & Regression Anchors

1. **Nested `not` Unknown Filter Attack:** Analyst pastes `not tcp.prot == 443` from an untrusted playbook. Fail-closed parser rejects `tcp.prot` before evaluation rather than returning `false` and inverting to match every packet.
2. **Oversized `if_tsresol` or Year-2600 Packet Timestamp:** Capture contains `ts_sec = u64::MAX` or binary `if_tsresol = 2^63`. Exact split 128-bit identity and saturating `PacketMeta.timestamp_ns()` prevent panic/wraparound.
3. **DNS Compression Cycle:** Malicious DNS response points a label back to itself or forward-jumps past payload bounds. `MAX_POINTER_HOPS = 16` and strict offset checks terminate safely.
4. **Encoded Loopback / Metadata SSRF URL (Planned Connector):** Attacker lures user into configuring `http://2130706433/`, `http://[::ffff:169.254.169.254]/`, or a `302` redirector as a local LLM URL. Normative SSRF fence rejects non-canonical hosts, IPv4-mapped IPv6, credentials-in-URL, and all `3xx` redirects.
5. **Keylog Bomb:** User drops a 500 MiB or 100k-line `SSLKEYLOGFILE`. Parser stops at `MAX_KEYLOG_BYTES = 16 MiB` / `MAX_KEYLOG_ENTRIES = 65_536` and wipes rejected entries in place.

---

## 6. Residual Risks & Monitoring

| Risk | Severity | Rationale & Compensating Control |
| --- | --- | --- |
| Unaudited pre-1.0 Blood crypto primitives | Low–Medium | Used strictly for offline forensic decryption and SipHash keying, never live protocol authentication; validated with hardcoded RFC 8448/5246 KAT vectors. |
| Browser JS heap retention of plaintext / metadata | Medium | JS garbage collection does not guarantee deterministic memory zeroization; mitigate by keeping sensitive buffers in WASM linear memory with explicit Blood `wipe()` calls and recommending isolated browser profiles for sensitive captures. |
| CSP subdomain wildcard (`https://*.hf.co`) | Low | Shipped `connect-src` in `web/index.html` and `web/vite.config.ts` retains `https://*.hf.co` for `@huggingface/transformers` downloads, so `SR-003` is `Partial`; mitigate via opt-in downloads and strict `script-src`, and track replacement with exact hostnames. |
| Small local LLM hallucinations | Low | Mitigated via `repetition_penalty`, anti-loop guards, metadata-only grounding, and explicit compact capsule labeling distinguishing heuristic/AI hints from raw packet evidence. |
| Single-threaded worker saturation on >512 MiB files | Low | Enforced `512 MiB` default intake cap keeps main UI thread responsive while parsing runs in a dedicated Web Worker. |

---

## 7. Security Governance

- **Disclosure:** Report suspected vulnerabilities privately per [SECURITY.md](../SECURITY.md).
- **Review Trigger:** Re-evaluate this threat model whenever adding a new protocol dissector, enabling a new C ABI symbol in `package.blood`, widening CSP `connect-src`, or shipping any loopback LLM connector.
