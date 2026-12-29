# SDR-001: Untrusted Capture DoS Bounds and Saturating Time Arithmetic

- **Status:** Accepted & Enforced
- **Date:** 2026-12-29
- **Threat Model Coverage:** T-01, T-02, T-03, T-04, T-05, T-06, T-11 ([THREAT_MODEL.md](../THREAT_MODEL.md))
- **Related ADR:** [ADR-001](../adr/ADR-001-pure-blood-zero-caps-core-and-direct-ui-linkage.md)

---

## 1. Security Context

Every `.pcap` or `.pcapng` file loaded into Wireglass must be treated as attacker-crafted binary input. Classic packet-parser vulnerabilities include:

- **Integer overflow/underflow traps:** Multiplying untrusted `ts_sec` by `1_000_000_000` in `u64`, or adding `data_offset + cap_len` / `count * RECORD_LEN` without overflow checks.
- **Unbounded allocation & packet bombs:** Declaring huge lengths, millions of empty packets, or unlimited flow/stream state from a compact capture.
- **HashDoS:** Crafting 5-tuple IP/port sequences to collide inside an unseeded hash map, degrading session lookup from `O(1)` to `O(n^2)`.
- **Algorithmic & nesting bombs:** DNS compression pointer cycles, stacked VLAN tags, chained IPv6 extension headers, deep ASN.1 DER nesting, oversized X.509 RDN/SAN lists, or unbounded QUIC/TLS frame counts.
- **Filter logic inversion:** Returning `false` on unrecognised field names allows `not <typo>` to match every packet in a capture.

---

## 2. Normative Bounds & Constants

All bounds below are enforced directly in the repository source code:

### 2.1 Capture Intake, ABI & Session Bounds

| Constant / Mechanism | Value | Module | Security Rationale |
| --- | --- | --- | --- |
| `DEFAULT_MAX_CAPTURE_BYTES` | `512 MiB` | `web/src/intake/validate.ts` | Prevents browser tab OOM before entering WASM32 worker. |
| `MAX_PACKETS` | `119_304_646` | `src/types.blood` | Matches `512 MiB` / 36B record `u32` ABI bound; supports 250+ MiB small-frame captures safely. |
| `MAX_SERIALISED_PACKETS` | `119_304_646` | `src/wasm_abi.blood` | Prevents overflow when computing `16 + count * 36` binary output buffer length. |
| `data_offset` bound | `<= std.u32.MAX_U64` (`4_294_967_295` / `0xFFFF_FFFF`; `std.u32.MAX` as `u64`, defined as `std.u64.MAX >> 32` in Blood `std/num.blood`) | `src/pcap.blood`, `src/pcapng.blood` | Rejects `u64` offsets above `u32::MAX` (not `u64::MAX`) that would truncate inside `PacketMeta.data_offset: u32`. |
| `valid_span(ptr, len)` | `len <= limit - ptr` | `src/wasm_abi_state.c` | Overflow-safe linear-memory span check before reads/copies. |
| `MAX_FLOWS` | `128_000` | `src/dissect/session/tracker.blood` | Caps session table memory; existing flows keep updating while new flows increment `dropped_flows`. |
| `SessionTracker` map | `std.SecureMap` + `std.SipHash` | `src/dissect/session/tracker.blood` | OS-randomized `std.crypto.SipKey` eliminates HashDoS collision attacks on untrusted 5-tuples. |

### 2.2 Protocol Parser Bounds

| Layer | Constant | Value | Module |
| --- | --- | --- | --- |
| L2 Link | `MAX_VLAN_TAGS` | `8` | `src/dissect/l2l3/link.blood` |
| L3 IPv6 | `MAX_IPV6_EXT_HEADERS` | `16` | `src/dissect/l2l3/network.blood` |
| L7 DNS | `MAX_DNS_NAME_LEN` / `MAX_LABEL_LEN` | `255` / `63` | `src/dissect/dns/dns.blood` |
| L7 DNS | `MAX_POINTER_HOPS` | `16` | `src/dissect/dns/dns.blood` |
| L7 DNS | `MAX_DNS_QUESTIONS` / `MAX_DNS_ANSWERS` | `64` / `128` | `src/dissect/dns/dns.blood` |
| L7 HTTP | `MAX_HTTP_LINE_LEN` / `MAX_HTTP_HEADERS` | `8192` / `64` | `src/dissect/http/http.blood` |
| L7 QUIC | `MAX_CID_LEN` / `MAX_VARINT` | `20` / `0x3FFF_FFFF_FFFF_FFFF` | `src/dissect/quic/quic.blood` |
| L7 QUIC | `MAX_QUIC_FRAMES` / `MAX_ACK_RANGES` | `1024` / `1024` | `src/dissect/quic/quic.blood` |
| L7 QUIC TLS | `MAX_CRYPTO_BUFFER_SIZE` | `65536` | `src/tls/quic.blood` |
| TLS Record | `MAX_TLS_RECORD_LEN` / `MAX_TLS_RECORDS` | `18432` / `1024` | `src/tls/types.blood` |
| TLS Handshake | `MAX_TLS_HANDSHAKES` / `MAX_TLS_EXTENSIONS` | `256` / `256` | `src/tls/types.blood` |
| ASN.1 / X.509 | `MAX_ASN1_DEPTH` | `32` | `src/tls/asn1.blood` |
| ASN.1 / X.509 | `MAX_CERT_CHAIN_LEN` / `MAX_SAN_ENTRIES` / `MAX_RDN_ATTRS` | `32` / `128` / `64` | `src/tls/x509.blood`, `src/wasm_abi_convert.blood` |

### 2.3 Stream Reassembly & Display Filter Bounds

| Subsystem | Constant | Value | Enforcement Rule |
| --- | --- | --- | --- |
| Stream Reassembly | `MAX_STREAM_BYTES` | `16_777_216` (16 MiB) | Aggregate cap charging **both** in-order and out-of-order buffered segment bytes (`src/stream/tcp_reassemble.blood`). Exceeding sets `diag.truncated = true` and drops the segment. |
| Stream Reassembly | `MAX_OOO_SEGMENTS` | `256` | Caps out-of-order segment count per direction. |
| Stream Reassembly | `MAX_PENDING_ACKS` | `128` | Caps pending RTT tracking entries per direction. |
| Display Filter | `MAX_FILTER_LENGTH` | `8192` | Rejects oversized filter expressions before lexing (`src/filter/lexer.blood`). |
| Display Filter | `MAX_FILTER_TOKENS` | `1024` | Caps token allocation. |
| Display Filter | `MAX_PARSER_DEPTH` | `64` | Prevents recursive stack exhaustion on nested parentheses/`not` chains. |

---

## 3. Saturating Time Arithmetic & Exact `if_tsresol` Scaling

### 3.1 `PacketMeta.timestamp_ns()` (`src/types.blood`)

Untrusted packet headers can specify `ts_sec` values near `u64::MAX`. All nanosecond conversion routes through a single helper:

```blood
pub fn PacketMeta.timestamp_ns(m: PacketMeta) -> u64 {
    let sec_ns = std.u64.saturating_mul(m.ts_sec, 1_000_000_000)
    std.u64.saturating_add(sec_ns, m.ts_nsec.to_u64())
}
```

- Classic `.pcap` subseconds clamp microseconds to `<= 999_999` (multiplied by `1000`) and nanoseconds to `<= 999_999_999`.
- Any downstream timestamp comparison or delta computation therefore never traps on `u64` overflow.

### 3.2 PCAPNG `if_tsresol` Decoding (`src/pcapng.blood`)

- Decimal resolution rejects `exp > MAX_DECIMAL_EXP` (`19`) with `ParseError.InvalidTimestamp`.
- Binary resolution rejects `exp > MAX_BINARY_EXP` (`63`) with `ParseError.InvalidTimestamp`.
- For binary exponents `exp > 34`, subsecond scaling uses an exact 128-bit split identity so intermediate multiplication cannot overflow `u64`:
  `floor((rem * 10^9) / 2^exp) == ((hi * 10^9 + ((lo * 10^9) >> k)) >> 32)` where `k = exp - 32`.
- Output nanoseconds are clamped to `<= 999_999_999`.

---

## 4. Fail-Closed Parser & Filter Semantics

1. **Subtraction-Based Bounds Checks:** Every cursor and container check compares `need <= data.len() - offset` (never `offset + need <= data.len()`), eliminating addition wraparound.
2. **Real Error Payloads:** Protocol errors preserve the actual offending byte, offset, or frame type from the slice (never fabricating synthetic zeros).
3. **Graceful Truncation:** Reaching EOF mid-record or hitting `MAX_PACKETS` / `MAX_STREAM_BYTES` sets `truncated = true` and returns partial forensic state rather than aborting or throwing.
4. **Filter Allowlist & Protocol Gating:** `src/filter/parser.blood` and `src/filter/eval.blood` reject unrecognised field names (fail closed, preventing `not <unknown>` inversion) and gate `tcp.srcport`/`tcp.dstport` on `has_tcp` and `udp.srcport`/`udp.dstport` on `has_udp`.
5. **Zero Unseeded Untrusted Maps:** Unseeded `Map`/`Set` are prohibited for untrusted packet-derived keys.

---

## 5. Verification Matrix

| Control | Test / Verification |
| --- | --- |
| `ts_sec` overflow saturation | `PacketMeta.timestamp_ns` unit test with `u64::MAX` / large epoch values |
| PCAPNG `if_tsresol` bounds & precision | `src/pcapng_tests.blood` (`exp = 0, 6, 9, 19`, binary `exp = 34, 63`, invalid `>19`/`>63`) |
| `MAX_PACKETS` / `MAX_SERIALISED_PACKETS` | `src/wasm_abi_tests.blood` boundary tests |
| `MAX_FLOWS` & HashDoS map | `src/dissect/session/tracker_tests.blood` (`MAX_FLOWS == 128_000`, existing flows still update) |
| `MAX_STREAM_BYTES` incl. OOO | `src/stream/reassemble_tests.blood` aggregate OOO truncation boundary test |
| `MAX_CERT_CHAIN_LEN` & `MAX_RDN_ATTRS` | `src/tls/x509_tests.blood` and `src/wasm_abi_tests.blood` |
| DNS pointer loops & RDATA bounds | `src/dissect/dns/dns_tests.blood` |
| Filter allowlist & UDP/TCP port gating | `src/filter/expr_tests.blood` (negative `not` unknown-field test & UDP/443 regression) |
| Complexity & zero-caps guardrails | `bandage.toml` (`max = 25`), `package.blood` (`caps: []`), `blood check && blood test` |
