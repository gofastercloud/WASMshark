# Architecture Decision Records (ADR) Index

This index tracks Architecture Decision Records for **Wireglass** (`bordersquirrel_wireglass`).

| ID | Title | Date | Record Status | Current Repository Reality |
| --- | --- | --- | --- | --- |
| [ADR-001](ADR-001-pure-blood-zero-caps-core-and-direct-ui-linkage.md) | Pure Blood Zero-Caps Core and Direct UI Linkage | 2026-12-29 | Accepted (cutover phase 2 noted as pending in original text) | Core and UI packages are now on Blood `0.0.26` with `caps: []` ([`package.blood`](../../package.blood), [`ui/package.blood`](../../ui/package.blood)). Phase 2 namespace/ABI cutover (`wireglass.*`, `wireglass_rt_*`, `bordersquirrel_wireglass_ui`, `dist/wireglass.wasm`) completed in commit `c4973c5`. Third-party BloodHeroUI was retired in commit `863675c` in favour of first-party `pkg/color`, `pkg/ui`, `pkg/ui.tokens`, and `pkg/ui.web`. The legacy `web/` stack was retired in commit `12ea7c1`. **Note:** A native desktop entrypoint is not yet implemented in `ui/`. |
| [ADR-002](ADR-002-bordersquirrel-design-system-and-compact-ai-capsule.md) | `bordersquirrel_design` (BDS) Design System and Compact AI Capsule | 2026-12-29 | Accepted | BDS palette, accessibility preferences, and visualisations are implemented in pure Blood under `ui/src/`. The collapsed, fail-closed compact AI capsule drawer is implemented in `ui/src/ai_drawer.blood` and tested via headless `ui.Scene` tests in `ui/src/app_tests.blood`. Legacy `web/src/styles.css` and ONNX `/onnx/` runtime references in the original ADR are historical (retired in commit `12ea7c1`). |

## Related Documentation

- [ARCHITECTURE.md](../../ARCHITECTURE.md) — system topology and module map
- [docs/REQUIREMENTS.md](../REQUIREMENTS.md) — functional, security, UI, and non-functional requirements
- [docs/THREAT_MODEL.md](../THREAT_MODEL.md) — current STRIDE threat model
- [docs/sdr/INDEX.md](../sdr/INDEX.md) — Security Decision Records index
- [benchmarks/RESULTS.md](../../benchmarks/RESULTS.md) — honest smoke verification and benchmark status

## Governance Notes

- New or superseding ADRs use sequential numbering (`ADR-003-...`) and are added to the table above in the same change.
- Original ADR files are preserved as point-in-time decision records; this index reflects the current implementation state alongside each record.
- All records use Wireglass / `bordersquirrel_wireglass` / `bordersquirrel_design` (BDS) naming and Australian spelling.
