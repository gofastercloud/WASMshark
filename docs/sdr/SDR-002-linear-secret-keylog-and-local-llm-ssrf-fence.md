# SDR-002: Linear Secret Keylog Handling and Local LLM SSRF Fence

- **Status:** Part 1 Implemented · Part 2 (CSP baseline partially hardened — `https://*.hf.co` subdomain wildcard remains open; loopback HTTP SSRF fence normative for any future local LLM connector)
- **Date:** 2026-12-29
- **Threat Model Coverage:** T-07, T-08, T-09, T-10 ([THREAT_MODEL.md](../THREAT_MODEL.md))
- **Related ADR:** [ADR-002](../adr/ADR-002-bordersquirrel-design-system-and-compact-ai-capsule.md)

---

## 1. Security Context

Wireglass supports two sensitive capabilities that must never compromise confidentiality:

1. **Local TLS Decryption (`SSLKEYLOGFILE`):** Users examining encrypted captures may supply session secrets. Naive string/vector storage risks accidental cloning, logging via `Show`, serialization via `std.Json`, heap retention after parse errors, timing leaks during lookup, or inadvertent inclusion in AI prompts.
2. **Opt-In Local AI / LLM Endpoints:** The current browser client runs inference on-device via `@huggingface/transformers` (WebGPU/WASM) with strict CSP. If an optional loopback LLM endpoint (for example, a user-run local inference server) is ever integrated alongside the compact AI capsule, naive `fetch(userUrl)` logic creates a classic Server-Side Request Forgery (SSRF) and DNS-rebinding vector against LAN, link-local, and cloud metadata services.

---

## 2. Part 1 — Linear Secret Keylog & Decryption Controls (Implemented)

### 2.1 Parsing Bounds & Label Allowlist (`src/tls/keylog.blood`)

| Control | Value / Rule |
| --- | --- |
| `MAX_KEYLOG_BYTES` | `16_777_216` (16 MiB) input ceiling |
| `MAX_KEYLOG_ENTRIES` | `65_536` retained entries ceiling |
| Allowed Labels | `CLIENT_RANDOM`, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0` |
| `CLIENT_RANDOM_LEN` | Exact `32` bytes (64 hex chars) |
| `TLS12_MASTER_SECRET_LEN` | Exact `48` bytes |
| `TLS13_SECRET_LEN_SHA256` / `TLS13_SECRET_LEN_SHA384` | Exact `32` / `48` bytes |
| Hex Decoding | `std.bytes.Bytes.push_hex_decoded`; on `std.Malformed`, calls `buf.zeroize()` immediately before failing `.InvalidHex`. |

### 2.2 Linear Ownership, Constant-Time Match & Explicit Wipe

- **No Copy / Show / JSON:** `KeylogEntry`, `KeylogTable`, `TrafficKeys`, and QUIC Initial AEAD materials (`aead_mat`, `iv_mat`, `hp_mat` in `src/tls/quic_aead.blood`) are declared `linear struct` holding private `std.crypto.Secret<T>` fields. None derive `Copy`, `Show`, or `std.Json`.
- **Transfer & Wipe:** `KeylogEntry.new` transfers `secret_buf` via `std.crypto.Secret.from_mut(mut secret_buf)` (wiping the source staging buffer).
- **Scoped Access Only:** Secrets are readable solely inside scoped closures (`KeylogEntry.with_secret_bytes`, `KeylogEntry.with_secret_bytes_try`, `KeylogTable.with_secret_at`, `TrafficKeys.with_key`, `TrafficKeys.with_iv`).
- **Constant-Time Lookup:** `KeylogEntry.matches_random` compares 32-byte `client_random` values using `std.crypto.ct_eq`.
- **Deterministic Destruction:**
  - `KeylogEntry.wipe(move entry)` overwrites `client_random` via `std.crypto.Wipe.wipe_in_place` and consumes `secret` via `std.crypto.Secret.wipe`.
  - `KeylogTable.push_with_limit` wipes `entry` on overflow before failing `.TooManyEntries`.
  - `KeylogTable.wipe(move table)` drains and wipes every entry via `Vec.drain_with`.
  - `TrafficKeys.wipe`, `DecryptedTlsRecord.wipe`, and `DecryptedStream.wipe` explicitly zeroize derived keys and plaintexts.

### 2.3 Non-Exportable Decrypted Payload Fence (`src/tls/decrypt.blood`)

- `ExportPolicy` defines `.NonExportableToAi`; `ExportPolicy.is_ai_exportable()` returns `false`.
- `DecryptedTlsRecord`, `DecryptedStream`, `DecryptedHttp2Frame`, and `DecryptedHttp2Stream` carry `export_policy: ExportPolicy` and `ai_exportable: bool`, and **omit `std.Json` derives** so they cannot accidentally cross into JS/AI JSON channels.
- AI prompts receive strictly redacted, aggregate metadata (protocol counts, cipher suites, posture labels, ASN tags) and never raw payload bytes or decrypted text.

### 2.4 Cryptographic Test & Hygiene Rules

- **Known-Answer Tests:** `src/tls/decrypt_tests.blood` and `src/tls/decrypt_prf_tests.blood` assert hardcoded RFC 8448 (TLS 1.3) and RFC 5246 (TLS 1.2 PRF) key/IV byte vectors—never self-referential formulas.
- **No Literal Secret Artifacts:** Source and test files never assign literal hex/strings to identifiers named `*KEY*`, `*TOKEN*`, `*SECRET*`, or `*PASS*`, and never embed contiguous PEM header literals.

---

## 3. Part 2 — AI Network Isolation & Local LLM SSRF Fence

### 3.1 Currently Shipped Browser Baseline (CSP & Self-Hosted Runtime)

Enforced synchronously in `web/index.html` and `web/vite.config.ts` (verified by `web/src/csp.test.ts`):

- `default-src 'self'` · `script-src 'self' 'wasm-unsafe-eval'` · `worker-src 'self' blob:`
- `connect-src 'self' https://huggingface.co https://*.hf.co https://cas-bridge.xethub.hf.co`
- `img-src 'self' data:` · `style-src 'self'` · `object-src 'none'` · `base-uri 'none'` · `form-action 'none'`
- No `'unsafe-inline'`, `'unsafe-eval'`, bare `*`, or scheme wildcards (`https:`, `http:`).
- **Known Gap (`SR-003` — `Partial`):** `https://*.hf.co` is a **subdomain wildcard** required by the current `@huggingface/transformers` download path, so the shipped CSP does **not** yet meet the zero-host-wildcard target. Replacing `https://*.hf.co` with pinned exact CDN hostnames is tracked as an open hardening item in [REQUIREMENTS.md](../REQUIREMENTS.md).
- ONNX Runtime Web JSEP assets are self-hosted at `/onnx/` (zero third-party CDN fetches).
- Model downloads happen solely after explicit user opt-in via the compact AI capsule.

### 3.2 Normative SSRF Fence for Any Loopback LLM Connector

Any future connector enabling Wireglass to call a local LLM HTTP endpoint (desktop/native or opt-in loopback bridge) **must** pass every check below before opening a socket or issuing `fetch`:

| Check | Mandatory Policy |
| --- | --- |
| Default State | Disabled by default; requires explicit per-profile opt-in and visible status in the compact AI capsule. |
| Scheme | Allow `http:` **only** for exact loopback hosts; reject `file:`, `ftp:`, `data:`, `ws:`, `gopher:`, and all non-HTTP schemes. |
| Credentials & Parsing | Reject any URL containing `username`/`password` (`@`), fragments, backslashes, whitespace, or unparseable components after strict RFC 3986 normalisation. |
| Host Allowlist | Accept **only** canonical IP literals `127.0.0.1` or `[::1]` (optionally `localhost` only if resolved once and verified strictly loopback). |
| Blocked Targets | Reject `0.0.0.0`, `[::]`, IPv4-mapped IPv6 (`::ffff:0:0/96`), octal/hex/decimal integer IP aliases (e.g., `0x7f000001`, `2130706433`), link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata (`169.254.169.254`, `fd00:ec2::254`), RFC 1918 LAN (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 CGNAT (`100.64.0.0/10`), and `.local`/mDNS names. |
| DNS Rebinding & Redirects | Pin the validated IP for the request connection (no TOCTOU second lookup) and forbid redirects (`redirect: "error"` / reject all `3xx` status codes). |
| Port Policy | Require an explicit positive integer port matching the user-configured local service port; reject privileged/unrelated ports unless explicitly confirmed. |
| Payload & Header Hygiene | Strip cookies, `Authorization`, and `Referer`; send JSON containing only redacted, non-exportable-filtered summary metadata with attacker-controlled strings framed strictly as quoted data. |
| Resource Caps | Enforce connect/total timeouts and a strict response body byte ceiling; reject unexpected `Content-Type` values. |
| Output Handling | Render responses strictly as plain text (never `innerHTML`) and apply anti-loop/repetition guards. |

---

## 4. Residual Risks & Limits

1. **Unaudited Pre-1.0 Blood Crypto:** `std.crypto` primitives are pre-1.0 and unaudited; acceptable for offline forensic decryption, not for authenticating live network sessions.
2. **Browser / JS Heap Zeroization:** Garbage-collected JS strings cannot be deterministically wiped; linear `std.crypto.Secret<T>` protections apply strictly inside Blood/WASM linear memory.
3. **Host-Local Service Exposure:** A loopback-only SSRF fence prevents LAN/metadata pivoting but still relies on the user trusting the specific local LLM process listening on the configured loopback port.
4. **CSP Subdomain Wildcard (`https://*.hf.co`):** Until exact Hugging Face CDN hostnames replace `https://*.hf.co` in `web/index.html` and `web/vite.config.ts`, `connect-src` permits HTTPS egress to any `*.hf.co` subdomain rather than a strictly non-wildcard host list. Mitigated by opt-in model downloads, strict `script-src`, and self-hosted `/onnx/` assets; tracked as `Partial` under `SR-003`.

---

## 5. Verification Matrix

- **Keylog linear/wipe/bounds tests:** `src/tls/keylog_tests.blood` (size cap, entry cap overflow wipe, invalid hex/length, `ct_eq` matching).
- **Decryption KATs & non-exportable policy:** `src/tls/decrypt_tests.blood`, `src/tls/decrypt_prf_tests.blood` (RFC 8448 & RFC 5246 vectors, `ExportPolicy.is_ai_exportable() == false`).
- **CSP & ONNX self-hosting:** `web/src/csp.test.ts`, `web/src/ai/runtime/onnx_wasm_paths.test.ts`.
- **Anti-loop & guard tests:** `web/src/ai/runtime/guard.test.ts`, `web/src/ai/runtime/analyst.test.ts`.
- **Planned SSRF connector tests:** Must include negative test cases for `0.0.0.0`, `[::]`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `169.254.169.254`, `10.0.0.1`, `2130706433`, `0x7f000001`, `http://user:pass@127.0.0.1/`, `file:///etc/passwd`, and `302` redirect rejection.
