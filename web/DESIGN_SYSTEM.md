# WASMshark Blood-Sonar Obsidian Design System

## 1. Physical Artifact Metaphor

WASMshark is styled as a **Blood-Sonar Obsidian** tactical instrument: a matte obsidian-abyssal chassis housing smoked-glass telemetry bezels, recessed packet data wells, and high-precision optical signal accents.

- **Obsidian-Abyssal Canvas**: Deep, low-luminance obsidian void (`--bg-abyssal`) with a subtle pure-CSS `radial-gradient` instrument grid texture.
- **Smoked-Glass Surfaces**: Elevated panels (`--surface-glass`, `--surface-elevated`) use translucent dark-room fills, `backdrop-filter` blur where supported, and **1px hairline top-edge specular highlights** (`--highlight-hairline`) to catch ambient light without heavy drop shadows.
- **Recessed Data Wells**: High-density inspection surfaces (`PacketTable`, `DissectionTree`, `HexViewer`) sit *into* the chassis (`--bg-well`) with crisp 1px borders and subtle inner depth, keeping long-session reading fatigue low.
- **Tactical Signal Accents**:
  - **Blood Crimson** (`--accent-crimson`): Primary brand/anomaly/alert signal, legacy TLS warnings, and critical action emphasis.
  - **Electric Sonar Cyan** (`--accent-cyan`): Active selection, focus rings, interactive hover borders, and live telemetry highlights.
  - **PQC Phosphor Emerald** (`--accent-emerald`): Post-quantum cryptographic posture, verified filter state, and TLS/server-to-client confirmation.

---

## 2. OKLCH Token Palette & `oklab` Mixing

All color tokens are defined in `@layer tokens` on `:root` using perceptual `oklch()` values:

| Token | Value | Role |
| --- | --- | --- |
| `--bg-abyssal` | `oklch(0.115 0.014 258)` | Obsidian-abyssal page canvas |
| `--bg-well` | `oklch(0.092 0.012 258)` | Recessed data well background |
| `--surface-glass` | `oklch(0.165 0.018 258)` | Primary smoked-glass panel surface |
| `--surface-elevated` | `oklch(0.205 0.022 258)` | Hover / raised interactive surface |
| `--border-hairline` | `oklch(0.305 0.024 258)` | Structural 1px panel/control boundary |
| `--text-primary` | `oklch(0.955 0.008 250)` | Primary body & readout text |
| `--text-muted` | `oklch(0.715 0.018 252)` | Secondary labels, metadata, captions |
| `--accent-crimson` | `oklch(0.605 0.235 22)` | Blood Crimson anomaly/alert/brand accent |
| `--accent-crimson-text` | `oklch(0.845 0.115 20)` | High-contrast crimson text on dark wells |
| `--accent-cyan` | `oklch(0.805 0.135 205)` | Electric Sonar Cyan selection & focus |
| `--accent-emerald` | `oklch(0.765 0.165 162)` | PQC Phosphor Emerald posture & valid state |
| `--accent-amber` | `oklch(0.795 0.155 78)` | Classical TLS, UDP, control bytes |
| `--accent-violet` | `oklch(0.755 0.155 295)` | DNS & L7 application layer |
| `--accent-indigo` | `oklch(0.725 0.155 265)` | TCP & L2 link layer |
| `--accent-magenta` | `oklch(0.765 0.185 328)` | QUIC protocol accent |
| `--accent-rose` | `oklch(0.725 0.195 14)` | ICMP protocol accent |
| `--accent-lime` | `oklch(0.815 0.165 128)` | ARP protocol accent |

### Mixing Rule: `color-mix(in oklab, ...)` Only

All derived tints, translucent overlays, hover states, and hairline highlights **must** use `color-mix(in oklab, ...)`. Never use `color-mix(in oklch, ...)` with neutral or near-neutral colors: interpolating in polar `oklch` space across low-chroma neutrals introduces arbitrary hue-angle rotation and muddy tint artifacts, whereas Cartesian `oklab` interpolation stays neutral and predictable.

---

## 3. WCAG 2.2 Contrast Targets

- **Text Contrast (`>= 4.5:1`)**:
  - `--text-primary` (`L=0.955`) on `--bg-abyssal` (`L=0.115`) and `--surface-glass` (`L=0.165`) exceeds `12:1`.
  - `--text-muted` (`L=0.715`) on `--surface-glass` (`L=0.165`) and `--bg-well` (`L=0.092`) maintains `>= 5.5:1`.
  - Semantic text tokens (`--accent-cyan`, `--accent-emerald`, `--accent-crimson-text`, `--accent-amber`) maintain `>= 4.5:1` against dark surfaces.
  - Primary solid accent buttons (`--accent-cyan` fill) pair with `--bg-abyssal` dark ink (`>= 9:1`).
- **UI Component & Focus Boundaries (`>= 3:1`)**:
  - Interactive borders, active states, and `:focus-visible` outlines (`2px solid var(--accent-cyan)`) achieve `>= 3:1` against adjacent surfaces.

---

## 4. Cascade Architecture & CSP Invariants

`web/src/styles.css` is organized into five explicit cascade layers:

```css
@layer tokens, base, layout, components, utilities;
```

- **Zero `!important` outside `[hidden]`**: Only `[hidden] { display: none !important; }` may use `!important`.
- **Strict CSP Compliance**: Zero third-party font/CSS/JS CDNs, zero external image URLs, and zero inline `<style>` tags. All grid textures and radar rings are pure CSS (`radial-gradient`, `conic-gradient`, `linear-gradient`).
- **Fluid Typography & Numeric Alignment**:
  - Headings and key readouts scale smoothly with `clamp()`.
  - Packet indices, timestamps, byte lengths, hex offsets, and telemetry counters enforce `font-variant-numeric: tabular-nums`.

---

## 5. Layout, Cockpit Header & Mobile (`390px`) Polish

- **Sticky Cockpit Header (`<= 64px` desktop, `z-index: 30`)**: `.workspace-header` / `.cockpit-header` stays pinned (`position: sticky; top: 0; z-index: 30`) as a compact single-row smoked-glass bar (`max-height: 64px`, `94%` `--surface-glass` over `--bg-abyssal`) on viewports wider than `1080px`, with live telemetry pills, native `[popover]` panels, and a `<dialog>` keyboard shortcuts modal.
- **3D Viewport Stacking Boundary**: `.viz3d-stage-host` establishes an isolated stacking context (`isolation: isolate; z-index: 0`) so the WebGL canvas and floating 3D HUD/labels never bleed over the sticky `.cockpit-header` while scrolling.
- **Asymmetric Hero Intake**: The capture drop-zone features concentric pure-CSS radar rings, paired with a 3-card sample deck that elevates `transform: translateY(-2px)` on hover.
- **Mobile & Narrow (`<= 1080px` / `390px`) Ergonomics**:
  - At `<= 1080px`, the cockpit header switches to a 2-row wrap (`max-height: none; flex-wrap: wrap`): Row 1 keeps `.workspace-brand` (`flex: 1 1 auto; min-width: 0`) on the left and `.cockpit-actions` on the right, while Row 2 places `.telemetry-pills` (`order: 3; flex: 1 1 100%; overflow-x: auto`) below with `ellipsis` truncation on `.telemetry-pill` / `.telemetry-value` so long capture filenames never collide with the brand.
  - At `<= 540px`, `.cockpit-actions` and `.cockpit-action-btn` tighten spacing/padding and allow clean wrapping so `Intake`, `ASN Table`, `AI Settings`, and `?` remain accessible with zero off-screen clipping at `390×844`.
  - Primary interactive touch targets (`.file-picker-label`, `.sample-button`, `.viz3d-btn`, `.filter-clear-button`, `.dismiss-button`, `.cockpit-action-btn`) enforce `min-height: 44px`.
  - `PacketTable` preserves synchronized horizontal scrolling via `.inspector-packet-table` (`overflow-x: auto`) and `.packet-table-inner` (`min-width: 1094px`).

---

## 6. Compositor-Only Motion & Reduced-Motion Opt-In

All animations and transitions are strictly gated inside `@media (prefers-reduced-motion: no-preference)`:

- **Transitions**: Compositor-friendly `opacity` and `transform` transitions on buttons, sample cards, drop zones, and highlight states.
- **Tactile Press Feedback**: `transform: scale(0.98)` on `:active` buttons.
- **Discrete Top-Layer Entry**: `[popover]:popover-open` and `dialog[open]` use `@starting-style` and `transition-behavior: allow-discrete` for smooth fade/scale entry.
- **Sonar Shimmer**: Subtle pulse/shimmer on `.drop-zone--active`, `.asn-drop-area--active`, and Local AI inference states (`.ai-progress-bar`, `.ai-optin-controls[data-inferring="true"]`).
- **View Transitions**: `::view-transition-old(*)`, `::view-transition-new(*)`, and `::view-transition-group(*)` animations are gated inside `prefers-reduced-motion: no-preference`.

---

## 7. Forced-Colors (`forced-colors: active`) Fallback

Inside `@media (forced-colors: active)`:

- Decorative gradients, `radial-gradient` textures, `backdrop-filter`, and `box-shadow` glows are disabled.
- Surfaces, recessed wells, and badges use system keywords (`Canvas`, `CanvasText`, `ButtonFace`, `ButtonText`, `GrayText`) with explicit `1px solid CanvasText` / `ButtonText` borders.
- Selected packet rows, highlighted hex/ASCII bytes, active buttons, and `:focus-visible` outlines use `Highlight` and `HighlightText` so state remains unmistakable in Windows High Contrast mode.
