# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities responsibly through **GitHub Security Advisories / Private Vulnerability Reporting** on `gofastercloud/wireglass`:

- **Report privately:** <https://github.com/gofastercloud/wireglass/security/advisories/new>
- **Project site:** <https://wireglass.bordersquirrel.io>
- **License:** [MIT License](LICENSE) (MIT Open Source)

Please **do not** open public GitHub issues for suspected security vulnerabilities, parser crashes with security impact, secret-handling flaws, SSRF bypasses, or CSP bypasses.

When reporting, include as much of the following as possible:

- A description of the vulnerability and its potential impact.
- Minimal reproduction steps or a proof-of-concept `.pcap`/`.pcapng` capture, keylog sample, or test case.
- Affected OS, Blood toolchain version, browser (if applicable), or commit hash.

## Supported Versions

Security fixes are applied to the `main` branch and included in subsequent releases.

| Version / Branch | Supported |
| --- | --- |
| `main` | Yes |
| Older commits / unmaintained branches | No |

## Wireglass Security Model

Wireglass is a zero-upload, **zero-npm**, 100% pure-Blood `0.0.25` packet capture analyser designed for inspecting untrusted network captures with minimal attack surface. The legacy npm/Vite/TypeScript/Three.js/SmolLM2-135M browser shell and third-party ONNX/Hugging Face download paths have been retired completely.

### 1. Zero Ambient Capabilities & Supply-Chain Elimination

- **Zero npm dependencies:** There is no `package.json`, `node_modules`, JavaScript bundler, Three.js runtime, or remote SmolLM2-135M/ONNX weight download anywhere in the repository.
- **Zero ambient capabilities (`caps: []`):** Both the core package (`bordersquirrel_wireglass` in [`package.blood`](package.blood)) and the isolated UI package (`bordersquirrel_wireglass_ui` in [`ui/package.blood`](ui/package.blood)) declare `caps: []`, eliminating ambient filesystem, network, clock, and process authority from the dissector core.
- **Minimal freestanding C ABI shim:** `src/wasm_abi_state.c` is restricted strictly to declared `ffi.symbols` (`alloc`, `dealloc`, `parse_capture`, `dissect_capture`, `result_ptr`, `result_len`, `wireglass_rt_*`) and enforces overflow-safe linear-memory span checks (`valid_span`). No libc I/O or OS syscalls are linked into `dist/wireglass.wasm`.

### 2. Untrusted `.pcap` / `.pcapng` Parser Hardening

All capture files are treated as attacker-crafted binary inputs ([`docs/sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md`](docs/sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md)):

- **Bounded linear-memory parsing:** Subtraction-based cursor checks (`need <= data.len() - offset`), `MAX_PACKETS = 119_304_646`, `MAX_SERIALISED_PACKETS = 119_304_646`, and `data_offset <= std.u32.MAX` prevent wraparound and truncation bugs.
- **Saturating timestamp arithmetic:** `PacketMeta.timestamp_ns()` uses `std.u64.saturating_mul` and `std.u64.saturating_add`; PCAPNG `if_tsresol` enforces `exp <= 19` (decimal) and `exp <= 63` (binary) with overflow-free exact scaling.
- **HashDoS resistance:** Bidirectional 5-tuple session tracking (`src/dissect/session/tracker.blood`) uses `std.SecureMap` + `std.SipHash` (`std.crypto.SipKey`) capped at `MAX_FLOWS = 128_000`.
- **Protocol nesting & allocation caps:** Hard ceilings bound VLAN stacks, IPv6 extension headers, DNS compression pointer hops, HTTP headers, QUIC frames/ACK ranges, TLS records/handshakes/extensions, ASN.1 DER nesting, and X.509 certificate chains/SANs/RDNs.
- **Stream reassembly cap:** Bidirectional TCP reassembly (`src/stream/tcp_reassemble.blood`) enforces an aggregate `MAX_STREAM_BYTES = 16 MiB` ceiling charging both in-order and out-of-order buffered bytes.
- **Fail-closed display filter:** `src/filter/parser.blood` and `src/filter/eval.blood` reject unrecognised field names (preventing `not <unknown>` inversion) and gate `tcp.*` / `udp.*` port lookups on explicit protocol presence flags.

### 3. Linear Secret Keylog Handling & Non-Exportable Payloads

Sensitive decryption material is protected by Blood linear types ([`docs/sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md`](docs/sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)):

- **Keylog bounds & constant-time matching:** `src/tls/keylog.blood` caps input at `16 MiB` / `65_536` entries, restricts labels to an explicit allowlist, matches `client_random` using `std.crypto.ct_eq`, and zeroises staging buffers on parse errors or overflow.
- **No accidental copy/serialisation:** `KeylogEntry`, `KeylogTable`, `TrafficKeys`, and QUIC Initial AEAD materials use `linear struct` with private `std.crypto.Secret<T>` fields and omit `Copy`, `Show`, and `std.Json` derives.
- **Non-exportable decrypted plaintexts:** `DecryptedTlsRecord`, `DecryptedStream`, `DecryptedHttp2Frame`, and `DecryptedHttp2Stream` carry `ExportPolicy.NonExportableToAi` and omit `std.Json`.
- **Redacted fingerprinting & events:** `Ja4hFingerprint` (`src/security/ja4.blood`) omits raw cookie values from public `Show`/`std.Json` output, and `PacketEvent` (`src/security/threats.blood`) omits/redacts raw payloads.
- **No secret-like literals:** Source and test files construct test fixtures dynamically and never commit credential-like literals.

> **Pre-1.0 Crypto Notice:** Blood `std.crypto` primitives are pre-1.0 and unaudited. Wireglass uses them strictly for offline forensic decryption and SipHash keying, never for authenticating live network sessions.

### 4. Opt-In Loopback AI SSRF Fence & Sanitisation

- **Loopback-only default (`src/ai/endpoint.blood`):** `EndpointPolicy.loopback_only()` is the default policy. Remote endpoints require explicit opt-in; credentials-in-URL, fragments, queries, backslashes, control characters, non-canonical IP representations, metadata/link-local/multicast/unspecified/broadcast/reserved ranges, and plain HTTP with credentials are rejected.
- **Hardened client (`src/ai/openai_client.blood`):** Enforces finite timeouts (`DEFAULT_TIMEOUT_MS = 30_000`, `MAX_TIMEOUT_MS = 120_000`), bounded response sizes (`DEFAULT_MAX_RESPONSE_BYTES = 64 KiB`, `MAX_RESPONSE_BYTES = 256 KiB`), zero redirects (`MAX_REDIRECTS = 0`), and header redaction (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`).
- **Prompt & metadata sanitisation (`src/ai/explain_scrub.blood`):** Strips C0/C1/DEL, bidi-override, and zero-width control characters, truncates safely on UTF-8 boundaries, and redacts query parameter values and fragments. Raw and decrypted payloads are excluded.

### 5. Web Deployment CSP Baseline (`wireglass.bordersquirrel.io`)

With the legacy browser AI/CDN stack retired, hosted web deployments of `dist/wireglass.wasm` at `wireglass.bordersquirrel.io` require **zero external origins and zero host wildcards**:

| Directive | Recommended Value | Purpose |
| --- | --- | --- |
| `default-src` | `'self'` | Restrict all resource loading to same-origin by default |
| `script-src` | `'self' 'wasm-unsafe-eval'` | Allow same-origin scripts and WebAssembly compilation (no `'unsafe-inline'` or `'unsafe-eval'`) |
| `worker-src` | `'self'` | Restrict workers to same-origin |
| `connect-src` | `'self'` | Disallow outbound network requests (no third-party model CDNs or wildcards) |
| `img-src` | `'self' data:` | Allow same-origin images and inline data URLs |
| `style-src` | `'self'` | Allow only same-origin stylesheets |
| `object-src` | `'none'` | Block legacy plugins (`<object>`, `<embed>`) |
| `base-uri` | `'none'` | Prevent `<base>` tag injection |
| `form-action` | `'none'` | Disallow form submissions |

For full threat analysis, see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
