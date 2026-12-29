# Wireglass Threat Model

**Product:** Wireglass (`bordersquirrel_wireglass`)
**Toolchain:** Blood `0.0.26` (`caps: []` in core and UI)
**Methodology:** STRIDE per trust boundary, grounded in repository controls
**Related Records:** [SDR Index](sdr/INDEX.md) · [ADR Index](adr/INDEX.md) · [SDR-001](sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md) · [SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md) · [SECURITY.md](../SECURITY.md)

---

## 1. Scope & Security Objectives

Wireglass analyses **hostile, untrusted network packet captures** (`.pcap`, `.pcapng`) captured from live or compromised environments while optionally decrypting TLS sessions with user-supplied `SSLKEYLOGFILE` secrets and offering an opt-in, loopback-only local AI client and compact capsule drawer.

The legacy npm/Vite/TypeScript/Three.js/SmolLM2-135M `web/` shell and third-party ONNX/Hugging Face download paths have been retired completely. Both the dissector core (`bordersquirrel_wireglass` in [`package.blood`](../package.blood)) and the isolated UI package (`bordersquirrel_wireglass_ui` in [`ui/package.blood`](../ui/package.blood)) are pure Blood `0.0.26` packages declaring `caps: []`.

Security objectives:

1. **Confidentiality:** Capture bytes, `SSLKEYLOGFILE` secrets, cookie values, and decrypted TLS/HTTP/2 plaintexts never leave the user's device and never enter AI prompts or diagnostic logs.
2. **Integrity:** Malicious packets cannot corrupt parser state, spoof ABI status/bounds, invert filter allowlist logic, inject control/bidi characters into AI prompts, or widen SSRF/redirect targets.
3. **Availability:** Crafted captures, HashDoS 5-tuples, decompression loops, or deep ASN.1/TLS nesting cannot cause panics, integer overflow traps, unbounded memory growth, or runaway AI requests.

### Out of Scope

- Compromise of the user's OS, host browser engine, or hosting reverse proxy serving `dist/wireglass.wasm`.
- Physical/microarchitectural side channels beyond constant-time `client_random` matching (`std.crypto.ct_eq`).
- Production cryptographic assurance of pre-1.0 unaudited Blood `std.crypto` primitives (used strictly for local forensic decryption and SipHash keying, not key agreement or authentication of live traffic).
- Runtime GUI windowing security for a native desktop shell (the native desktop entrypoint is not yet implemented in `ui/`).

---

## 2. Protected Assets

| Asset ID | Asset | Sensitivity | Storage Location |
| --- | --- | --- | --- |
| A-1 | Raw `.pcap` / `.pcapng` capture bytes | High (may hold PII, credentials, topology) | WASM32 linear memory / caller-supplied buffer |
| A-2 | Dissected packet, flow, fingerprint, and threat metadata | Medium–High | Pure-Blood core structures / ABI JSON output / `ui/` state |
| A-3 | `SSLKEYLOGFILE` traffic/master secrets | Critical | Linear `std.crypto.Secret<T>` inside `src/tls/` |
| A-4 | Decrypted TLS / HTTP/2 payload plaintext | Critical | `DecryptedTlsRecord` / `DecryptedStream` (local-only, wiped on drop) |
| A-5 | Deployed web origin hosting `dist/wireglass.wasm` | High | Same-origin CSP-isolated host document (`wireglass.bordersquirrel.io`) |
| A-6 | Local host & loopback services | High | Host OS loopback (reachable only via opt-in `src/ai/` client) |

---

## 3. Trust Boundaries & Data Flow

```mermaid
flowchart LR
    U["Untrusted Capture\n(.pcap/.pcapng, L2-L7)"] -->|"TB-1 (Bounds Checks)"| W["Blood WASM32 Core\n(src/, caps: [])"]
    W <-->|"TB-2 (C ABI Shim)"| H["Host Caller / Web Worker\n(dist/wireglass.wasm)"]
    K["User SSLKEYLOGFILE\n(<=16 MiB)"] -->|"TB-3 (Linear Secret)"| W
    W -->|"TB-2 (16B+36B LE / JSON)"| UI["Pure-Blood Cockpit\n(ui/, BDS, caps: [])"]
    W -.->|"BLOCKED: NonExportableToAi"| AI["Opt-In AI Capsule & Client\n(src/ai/, ui/src/ai_drawer.blood)"]
    UI -->|"Sanitised Metadata Only"| AI
    AI -->|"TB-5 (Loopback SSRF Fence)"| L["Local OpenAI-Compatible Endpoint\n(127.0.0.1 / [::1] default)"]
```

- **TB-1 (Capture → Dissector Core):** Completely untrusted binary input from external networks or incident-response artefacts.
- **TB-2 (WASM32 Linear Memory ↔ Host Caller & C Shim):** Numeric offsets, pointers, packet counts, and JSON strings cross the freestanding `src/wasm_abi_state.c` ABI boundary.
- **TB-3 (User Keylog File → Decryption Engine):** Textual secret material that must be strictly validated, isolated, and wiped.
- **TB-4 (Dissector / Decryptor / Fingerprinter → AI Capsule & Prompt):** Packet payloads contain attacker-controlled strings (SNI, DNS labels, HTTP headers, URIs, cookies) and potentially decrypted secrets.
- **TB-5 (AI Client → Loopback / Opt-In Endpoint):** Outbound HTTP requests constructed by `src/ai/openai_client.blood` and gated by `src/ai/endpoint.blood`.

---

## 4. STRIDE Threat Register

| ID | Boundary | Category | Threat Description | Primary Mitigation | Control / Module |
| --- | --- | --- | --- | --- | --- |
| T-01 | TB-1 | Tampering / DoS | Integer overflow in `ts_sec * 1e9`, `data_offset + cap_len`, or `count * 36` causing trap or OOB slice. | Saturating `timestamp_ns()`, subtraction-based bounds checks (`cap_len <= len - offset`), `data_offset <= std.u32.MAX`, `MAX_PACKETS`, `MAX_SERIALISED_PACKETS`. | `src/types.blood`, `src/pcap.blood`, `src/pcapng.blood`, `src/wasm_abi.blood` ([SDR-001](sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md)) |
| T-02 | TB-1 | DoS | Packet/flow flood or crafted 5-tuples triggering hash-collision quadratic slowdown (HashDoS). | `std.SecureMap` + `std.SipHash` (`std.crypto.SipKey`), `MAX_FLOWS = 128_000`; host callers supply capture size ceilings and randomised keys (see residual risk below for deterministic ABI key). | `src/dissect/session/tracker.blood`, `src/wasm_abi.blood` |
| T-03 | TB-1 | DoS | Decompression/nesting bombs in DNS pointers, VLAN stacks, IPv6 ext headers, TLS records, ASN.1 DER, X.509 RDNs, or QUIC frames. | Hard bounds at every parser loop (`MAX_POINTER_HOPS = 16`, `MAX_VLAN_TAGS = 8`, `MAX_IPV6_EXT_HEADERS = 16`, `MAX_ASN1_DEPTH = 32`, `MAX_RDN_ATTRS = 64`, `MAX_CERT_CHAIN_LEN = 32`, `MAX_TLS_RECORDS = 1024`, `MAX_QUIC_FRAMES = 1024`). | `src/dissect/**`, `src/tls/{asn1,x509,record,handshake,quic}.blood` |
| T-04 | TB-1 | DoS | TCP out-of-order segment flood exhausting heap during stream reassembly. | Charge OOO buffered bytes against aggregate `MAX_STREAM_BYTES = 16 MiB`; cap `MAX_OOO_SEGMENTS = 256` and `MAX_PENDING_ACKS = 128`; drop and set `diag.truncated = true`. | `src/stream/tcp_reassemble.blood` |
| T-05 | TB-1 | Elevation / Spoofing | Filter logic bypass via negated unknown field (`not tcp.prot == 443`) or UDP packets matching `tcp.dstport == 443`. | Fail-closed field allowlist at parse/eval time; gate `tcp.*` on `has_tcp` and `udp.*` on `has_udp`. | `src/filter/{parser,eval}.blood` |
| T-06 | TB-2 | Tampering / Info Disc | Malformed pointer/length passed to C ABI shim causing OOB read/write or stale result aliasing. | `valid_span(ptr, len)` overflow-safe check; clear `g_result_ptr`/`g_result_len` before free/republish; `caps: []`; WASM32 linear-memory sandbox; no libc I/O in `wasm32` builds. | `src/wasm_abi_state.c`, `src/wasm_abi.blood`, `package.blood` |
| T-07 | TB-3 | Info Disclosure | `SSLKEYLOGFILE` secrets or HTTP credentials leaked via cloning, debug formatting, JSON export, or error paths. | `linear struct` + `std.crypto.Secret<T>`, no `Copy`/`Show`/`std.Json`, `buf.zeroize()` on hex parse error, wipe on `push_with_limit` overflow and table drop, `ct_eq` matching; `HttpHeader` redacts sensitive auth/cookie headers in `Show`. | `src/tls/keylog.blood`, `src/tls/decrypt.blood`, `src/tls/quic_aead.blood`, `src/ai/openai_client.blood` ([SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)) |
| T-08 | TB-4 | Info Disclosure | Decrypted TLS/HTTP/2 plaintext, cookies, or raw payloads leaked into AI prompts or logs. | `ExportPolicy.NonExportableToAi`, `is_ai_exportable()` returns `false`, omitted `std.Json` derives; `Ja4hFingerprint` omits cookie values from `Show`/`std.Json`; `PacketEvent` omits raw payloads; `ui/src/ai_drawer.blood` enforces `zero_payload: true`. | `src/tls/decrypt.blood`, `src/security/ja4.blood`, `src/security/threats.blood`, `ui/src/ai_drawer.blood` |
| T-09 | TB-4 | Tampering (Prompt Inj. / Persisted Opt-In) | Attacker-controlled DNS/SNI/HTTP strings hijack LLM output via control/bidi chars or spoof persisted AI opt-in. | `sanitise_control_chars` strips C0/C1/DEL/bidi/zero-width chars; `truncate_utf8` bounds input; `strip_query_values` redacts query values/fragments; `WireglassApp.apply_state_json` never restores `ai_opted_in` (fail-closed per session). | `src/ai/explain_scrub.blood`, `src/ai/explain_prompt.blood`, `ui/src/app.blood` |
| T-10 | TB-5 | Info Disclosure / SSRF | Silent telemetry egress, compromised third-party CDN script, or SSRF against metadata/LAN services via custom local LLM URL. | Legacy `web/` and remote ONNX/Hugging Face downloads retired; deployed CSP baseline allows `connect-src 'self'` with zero host wildcards; `EndpointPolicy.loopback_only()` default blocks metadata/link-local/multicast/unspecified/broadcast/reserved/non-canonical IPs, userinfo, query, fragment, backslash, and control chars; `MAX_REDIRECTS = 0`; finite timeout (`DEFAULT_TIMEOUT_MS = 30_000`, `MAX_TIMEOUT_MS = 120_000`) and response size caps (`MAX_RESPONSE_BYTES = 256 KiB`). | `src/ai/endpoint.blood`, `src/ai/openai_client.blood`, [SECURITY.md](../SECURITY.md) ([SDR-002](sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)) |
| T-11 | TB-4 | Repudiation / Mislead | Fabricated error metadata (`offset: 0`, `first_byte: 0`) hides real offending packet bytes during triage. | Preserve real offending byte, offset, and frame type in structured error variants; explicit `truncated` flags on caps. | `src/tls/quic.blood`, `src/dissect/pipeline/` |

---

## 5. Key Abuse Cases & Regression Anchors

1. **Nested `not` Unknown Filter Attack:** Analyst pastes `not tcp.prot == 443` from an untrusted playbook. Fail-closed parser rejects `tcp.prot` before evaluation rather than returning `false` and inverting to match every packet.
2. **Oversized `if_tsresol` or Year-2600 Packet Timestamp:** Capture contains `ts_sec = std.u64.MAX` or binary `if_tsresol = 2^63`. Exact split 128-bit identity and saturating `PacketMeta.timestamp_ns()` prevent panic/wraparound.
3. **DNS Compression Cycle:** Malicious DNS response points a label back to itself or forward-jumps past payload bounds. `MAX_POINTER_HOPS = 16` and strict offset checks terminate safely.
4. **Encoded Loopback / Metadata SSRF URL:** Caller configures `http://2130706433/`, `http://[::ffff:169.254.169.254]/`, `http://user:pass@127.0.0.1/`, or a `302` redirector. `src/ai/endpoint.blood` rejects non-canonical hosts, credentials-in-URL, metadata/link-local targets, and `src/ai/openai_client.blood` refuses redirects (`MAX_REDIRECTS = 0`).
5. **Forged Persisted AI Opt-In:** An attacker or corrupted local state file sets `"ai_opted_in": true`. `WireglassApp.apply_state_json` fails closed, resetting `opted_in = false`, `status = .Idle`, and `download_progress = 0.0` (verified in `ui/src/app_tests.blood`).
6. **Keylog Bomb:** User supplies a 500 MiB or 100k-line `SSLKEYLOGFILE`. Parser stops at `MAX_KEYLOG_BYTES = 16 MiB` / `MAX_KEYLOG_ENTRIES = 65_536` and wipes rejected entries in place.

---

## 6. Residual Risks & Monitoring

| Risk | Severity | Rationale & Compensating Control |
| --- | --- | --- |
| Unaudited pre-1.0 Blood crypto primitives | Low–Medium | Used strictly for offline forensic decryption and SipHash keying, never live protocol authentication; validated with hardcoded RFC 8448/5246 KAT vectors. |
| Deterministic SipHash key in `dissect_capture_impl` | Low–Medium | Because `package.blood` declares `caps: []` with no CSPRNG import, `src/wasm_abi.blood` uses a fixed 16-byte `SipKey` (`WIREGLASS0000001`) for reproducible WASM32 output. Direct Blood callers requiring HashDoS entropy against adaptive adversaries should pass an OS-randomised key via `SessionTracker.with_key`. |
| Deployment CSP enforcement outside repo | Low | The retired `web/` stack removed the old `https://*.hf.co` wildcard from repository code; hosted deployments of `dist/wireglass.wasm` must still configure and verify the `SECURITY.md` CSP headers (`connect-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`). |
| Native desktop shell not yet implemented | Informational | `ui/` currently provides pure-Blood library modules and headless `ui.Scene` tests only; platform windowing/IPC/keychain risks must be re-evaluated before shipping a native desktop binary. |
| Transport-level DNS rebinding when wiring HTTP client | Low–Medium | `src/ai/endpoint.blood` validates URLs and IP classes statically; any future concrete `http.Client` implementation wired to `src/ai/openai_client.blood` must pin the validated resolved IP to avoid TOCTOU rebinding and enforce strict redirect refusal. |

---

## 7. Security Governance

- **Disclosure:** Report suspected vulnerabilities privately per [SECURITY.md](../SECURITY.md).
- **Review Trigger:** Re-evaluate this threat model whenever adding a new protocol dissector, enabling a new C ABI symbol in `package.blood`, wiring a concrete HTTP transport into `src/ai/openai_client.blood`, adding a native desktop entrypoint under `ui/`, or changing hosting CSP headers.
