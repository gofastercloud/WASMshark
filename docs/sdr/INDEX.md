# Security Decision Records (SDR) Index

This index tracks Security Decision Records for **Wireglass** (`bordersquirrel_wireglass`).

| ID | Title | Date | Threat Coverage | Current Repository Reality |
| --- | --- | --- | --- | --- |
| [SDR-001](SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md) | Untrusted Capture DoS Bounds and Saturating Time Arithmetic | 2026-12-29 | T-01, T-02, T-03, T-04, T-05, T-06, T-11 | **Enforced** across `src/` (`caps: []`). Subtraction-based bounds checks, `MAX_PACKETS` / `MAX_SERIALISED_PACKETS`, `MAX_FLOWS = 128_000`, `std.SecureMap` + `std.SipHash`, `MAX_STREAM_BYTES = 16 MiB` (incl. OOO bytes), per-protocol nesting caps, fail-closed filter allowlist, and saturating `timestamp_ns()` are active. Note: `DEFAULT_MAX_CAPTURE_BYTES` in the original record cited retired `web/src/intake/validate.ts`; host callers remain responsible for enforcing intake size limits before calling `dist/wireglass.wasm`. |
| [SDR-002](SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md) | Linear Secret Keylog Handling and Local LLM SSRF Fence | 2026-12-29 | T-07, T-08, T-09, T-10 | **Part 1 enforced** (`src/tls/keylog.blood`, `src/tls/decrypt.blood`, `src/tls/quic_aead.blood` linear `std.crypto.Secret<T>`, `ct_eq`, explicit wipes, `ExportPolicy.NonExportableToAi`). **Part 2 updated:** the legacy `web/` shell and its `https://*.hf.co` CSP wildcard were retired in commit `12ea7c1`; the loopback-only SSRF validator, OpenAI-compatible client policy, and prompt scrubber are now implemented in `src/ai/{endpoint,openai_client,explain_scrub,explain_prompt}.blood`. Concrete HTTP transport wiring (with pinned resolved IP) and hosting CSP verification remain external integration obligations. |

## Related Documentation

- [docs/THREAT_MODEL.md](../THREAT_MODEL.md) — current STRIDE threat model and residual risks
- [SECURITY.md](../../SECURITY.md) — vulnerability reporting, pure-Blood security model, and deployment CSP baseline
- [docs/adr/INDEX.md](../adr/INDEX.md) — Architecture Decision Records index
- [docs/REQUIREMENTS.md](../REQUIREMENTS.md) — security requirement IDs (`SR-001`–`SR-012`)

## Governance Notes

- New or superseding SDRs use sequential numbering (`SDR-003-...`) and are added to the table above in the same change.
- Update [docs/THREAT_MODEL.md](../THREAT_MODEL.md) whenever a threat mitigation, C ABI symbol, CSP baseline, or AI transport boundary changes.
- All records use Wireglass / `bordersquirrel_wireglass` / `bordersquirrel_design` (BDS) naming and Australian spelling.
