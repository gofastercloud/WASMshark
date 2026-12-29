# ADR-002: `bordersquirrel_design` (BDS) Design System and Compact AI Capsule

- **Status:** Accepted (BDS palette/primitives implemented in `ui/src/theme.blood`; compact AI capsule layout normative target)
- **Date:** 2026-12-29
- **Decision Makers:** Wireglass Product, UI & Security Engineering
- **Related:** [ARCHITECTURE.md](../../ARCHITECTURE.md) · [ADR-001](ADR-001-pure-blood-zero-caps-core-and-direct-ui-linkage.md) · [SDR-002](../sdr/SDR-002-linear-secret-keylog-and-local-llm-ssrf-fence.md)

---

## 1. Context

Wireglass presents dense, multi-pane forensic telemetry: virtualised packet tables, protocol dissection trees, hex/ASCII dumps, PQC/HNDL posture audits, and WebGL2 3D Constellation/Waterfall visualisations—often on narrow (`390×844`) or split-screen viewports.

Two UX and consistency issues required formal decisions:

1. **Cross-Product Visual & Accessibility Parity:** Wireglass shares the BorderSquirrel ecosystem alongside Playground, Jugular, and Pacemaker. Ad-hoc per-app hex palettes cause inconsistent contrast, muddy gray tints when interpolated in polar color space, and duplicated accessibility logic.
2. **AI Panel Viewport Creep:** Expanded inline AI chat panes steal significant screen area from raw packet evidence, encourage ungrounded over-reliance on small local models, and risk accidental network egress if not strictly opt-in.

---

## 2. Decision

### 2.1 Adopt `bordersquirrel_design` (BDS)

Wireglass standardises on **`bordersquirrel_design` (BDS)** across both the pure-Blood cockpit theme (`ui/src/theme.blood`, built on BloodHeroUI `v0.2.0`) and the browser stylesheet (`web/src/styles.css`):

| Dimension | Canonical Specification |
| --- | --- |
| Color Space | D65 perceptual `oklch()` palette (Obsidian Noir / Cherenkov Cyan / Arterial Crimson) with neutral semantic naming (`swatch`, `palette`, `color`, `style`, `var`). |
| Core Surfaces | `obsidian_void` (`0.135, 0.007, 269.0`), `obsidian_base` (`0.159, 0.011, 268.0`), `obsidian_surface` (`0.192, 0.017, 268.7`), `obsidian_elevated` (`0.223, 0.022, 269.0`), `obsidian_overlay` (`0.258, 0.027, 269.2`). |
| Signal Accents | Arterial Crimson (`0.586, 0.222, 17.6` core; `0.645, 0.215, 16.4` UI) for anomalies/legacy TLS; Cherenkov Cyan (`0.797, 0.134, 211.5` core; `0.865, 0.115, 207.1` bright) for selection/focus; Pacing Emerald (`0.773, 0.153, 163.2`) for PQC-protected flows; Arrhythmia Amber (`0.837, 0.164, 84.4`) for warnings/UDP; Diastolic Indigo (`0.785, 0.104, 274.7`) for TCP. |
| Color Mixing Rule | Use **Cartesian `color-mix(in oklab, ...)` exclusively**. Polar `color-mix(in oklch, ...)` is prohibited on low-chroma neutrals to prevent hue-rotation artifacts. |
| Typography Scale | `12 / 14 / 16 / 20 / 30 / 36 pt` (`line-height 1.5`), fluid `clamp()` headings, and `font-variant-numeric: tabular-nums` on indices, timestamps, byte lengths, hex offsets, and counters. |
| Brand Motifs | Minimalist 24×24 geometric squirrel monogram, single-curve tail divider, and 4% opacity obsidian watermark tile (watermark suppressed when `high_contrast` is active). |
| Contrast & A11y | Default theme enforces `>= 7.0:1` primary text and `>= 4.5:1` muted/border/focus. High-contrast mode (`CockpitPrefs.high_contrast`) switches to pure `#000000` / `#FFFFFF` extremes and enforces `>= 7.0:1` (WCAG AAA) across foreground, muted, border, and focus. |
| Motion & Forced Colors | All CSS transitions/View Transitions are gated inside `@media (prefers-reduced-motion: no-preference)`; `CockpitPrefs.reduced_motion` maps to `ui.MotionPref.Reduced` and disables monogram tail-flick and sparkline animation. `@media (forced-colors: active)` strips gradients/blur and uses system keywords (`Canvas`, `CanvasText`, `Highlight`). |
| CSS Cascade & CSP | Five layers: `@layer tokens, base, layout, components, utilities`. Zero `!important` outside `[hidden]`. Pure-CSS grid/radar textures; zero external fonts, icons, or CDN stylesheets. |
| GPU Palette Sync | `gpu_palette(prefs)` supplies synchronized linear RGBA colors to 3D Constellation and Waterfall shaders so anomalies, selection, and PQC flows match the 2D cockpit under both default and high-contrast modes. |
| Responsive Header | Sticky smoked-glass cockpit bar (`<= 64px` desktop, `z-index: 30`) wraps to two clean rows at `<= 1080px` with ellipsis pills and `>= 44px` minimum touch targets at `390×844`. `.viz3d-stage-host` isolates WebGL (`isolation: isolate; z-index: 0`). |

### 2.2 Compact AI Capsule

Local AI assistance is refactored into a **compact AI capsule** rather than a permanently docked side pane:

1. **Collapsed & Opt-In by Default:** On initial load and capture open, the AI surface appears solely as a single compact capsule control (`min-height: 44px` on touch viewports) inside the cockpit header or inspector edge—consuming near-zero layout space and triggering zero network activity.
2. **Bounded Expandable Overlay:** Clicking the capsule opens a focused, dismissible `[popover]` / `<dialog>` (or retained `ui` overlay) displaying:
   - Explicit opt-in toggle and model-download byte progress bar (gated on CSP `connect-src` allowlist and self-hosted `/onnx/` JSEP runtime).
   - Concise grounded session summary and `Ask AI` input framed against redacted session metadata only.
   - Clear provenance indicator: `On-Device · Raw/Decrypted Payloads Excluded` alongside anti-loop/hallucination status.
3. **Evidence-First Hierarchy:** Packet tables, protocol trees, hex dumps, and 3D views remain primary and unobstructed; dismissing the capsule via `Esc` or outside click returns full focus cleanly to the selected packet.
4. **Reduced-Motion & High-Contrast Parity:** Capsule entry/shimmer animations run only under `prefers-reduced-motion: no-preference`, and borders/focus outlines follow BDS high-contrast (`>= 7:1`) and `forced-colors` rules.

---

## 3. Consequences

### Positive

- **Unified Portfolio Identity:** Wireglass stays visually and structurally aligned with BorderSquirrel siblings using shared OKLCH math and BloodHeroUI `v0.2.0` components.
- **Maximised Forensic Real Estate:** Collapsing AI to a compact capsule restores full height/width to packet tables, hex dumps, and 3D canvases, especially on laptops and `390px` mobile screens.
- **Predictable Accessibility:** Programmatic WCAG checks (`contrast_ok` / `high_contrast_ok`) catch contrast regressions during unit testing.
- **Clear Trust Signaling:** Opt-in capsule UX reinforces zero-upload privacy—users explicitly choose before downloading weights or generating summaries.

### Trade-offs & Mitigations

- **Dual Theme Surface During Transition:** Both `ui/src/theme.blood` and `web/src/styles.css` carry matching OKLCH tokens until the web shell migrates onto pure-Blood `ui.web` islands. Mitigated by parity tests (`ui/src/*_tests.blood` and `web/src/styles.test.ts`).
- **One Extra Click for AI Analysts:** Users seeking AI summaries must open the capsule first. Mitigated by crisp status badging inside the capsule (idle / downloading / inferring / ready) and keyboard accessibility.

---

## 4. Alternatives Considered

| Alternative | Why Rejected |
| --- | --- |
| Always-visible right-hand AI chat sidebar | Consumes 25–35% of horizontal width on desktop and crowds out packet/hex columns; implies AI is always active. |
| Auto-downloading local model weights on page load | Violates opt-in privacy posture, wastes bandwidth on metered connections, and surprises users examining sensitive captures. |
| Polar `color-mix(in oklch, ...)` for hover/surface states | Produces hue drift and muddy tint artifacts when mixing low-chroma obsidian neutrals. |
| Third-party icon/font CDN and utility CSS runtime | Breaks strict Wireglass CSP (`style-src 'self'`, `default-src 'self'`) and leaks user visit metadata. |

---

## 5. Verification

- Blood theme parity and WCAG AA/AAA contrast unit tests under `ui/src/`.
- CSS cascade, `oklab`-only mixing, and `!important` invariants verified by `web/src/styles.test.ts`.
- CSP header/meta synchronisation verified by `web/src/csp.test.ts`.
- Visual/layout check at desktop (`1440×900`) and mobile (`390×844`) viewports confirming collapsed capsule footprint, zero header overlap, and `44px` touch targets.
