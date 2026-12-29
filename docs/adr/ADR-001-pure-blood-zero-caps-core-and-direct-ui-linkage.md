# ADR-001: Pure Blood Zero-Caps Core and Direct UI Linkage

- **Status:** Accepted (namespace/ABI portfolio cutover phase 2 pending)
- **Date:** 2026-12-29
- **Decision Makers:** Wireglass Architecture & Security Engineering
- **Related:** [ARCHITECTURE.md](../../ARCHITECTURE.md) · [ADR-002](ADR-002-bordersquirrel-design-system-and-compact-ai-capsule.md) · [SDR-001](../sdr/SDR-001-untrusted-pcap-dos-bounds-and-saturating-time.md)

---

## 1. Context

Wireglass processes untrusted, potentially hostile `.pcap` and `.pcapng` network captures (up to `512 MiB`) and user-supplied TLS keylogs while delivering interactive packet inspection, PQC posture auditing, and 3D visualisations.

Three architectural tensions drove this decision:

1. **Ambient Authority & Memory Safety:** Traditional packet analysers run native C dissectors with full OS filesystem/network privileges, amplifying parser vulnerabilities into host compromise.
2. **Performance Without Uploads:** Analysts inspecting sensitive incident captures require zero-upload local execution at `~60 MiB/s` inside a browser worker—without installing a local daemon or shipping captures to a cloud backend.
3. **UI Consistency Without IPC Bloat:** Wireglass shares the BorderSquirrel visual contract with sibling applications (Playground, Jugular, Pacemaker). Introducing a separate theme microservice, RPC layer, or runtime style bridge adds latency, failure modes, and duplicated token definitions.

---

## 2. Decision

1. **Pure Blood `0.0.25` Core with Zero Ambient Capabilities (`caps: []`):**
   - Root package `bordersquirrel_wireglass` pins `toolchain: "0.0.25"` and declares `caps: []` in `package.blood`.
   - All capture container parsing, L2–L7 dissection, HashDoS-safe session tracking (`std.SecureMap`), TLS/QUIC/X.509/JA4/PQC analysis, display filtering, stream reassembly, and keylog decryption live in pure Blood under `src/`.
   - The sole C source (`src/wasm_abi_state.c`) is a minimal freestanding shim restricted strictly to declared `ffi.symbols` for WASM32 linear-memory allocation and overflow-safe span validation (`valid_span`). No libc I/O or OS syscalls are linked into `wasm32` builds.

2. **Direct In-Process UI Linkage (`ui/package.blood`):**
   - The Blood UI package (`wireglass.ui` target) links directly as compile-time dependencies against `ui`, `ui.web`, `color`, and `BloodHeroUI v0.2.0` (`hero.core`, `hero.theme`, `hero`; `hero.scene` in `test_deps`) with `caps: []`.
   - The headless dissector core (`src/`) carries **zero** dependencies on `ui/` or `web/`, preserving clean layering and fast native `blood test` cycles.
   - Theme tokens, accessibility preferences (`CockpitPrefs`), GPU palettes, and brand painters are compiled directly into the UI module rather than fetched across IPC or external CDNs.

3. **Portfolio Naming Cutover (Two-Phase):**
   - Phase 1 (complete): Root `package.blood` identifier is `bordersquirrel_wireglass`.
   - Phase 2 (atomic follow-up): Align internal namespaces, C ABI symbols, UI package name, and WASM output artifact to `wireglass.*`, `wireglass_rt_*`, `wireglass.ui`, and `wireglass.wasm` once active feature branches merge.

4. **Enforced Static Guardrails:**
   - `bandage.toml`: `duplicate-function = "error"`, `new-access = "error"`, cognitive complexity `max = 25`.
   - Module size discipline: hard ceiling of `600` non-blank LOC per file (`<= 450` LOC split target for production files).

---

## 3. Consequences

### Positive

- **Minimal Blast Radius:** Even a logic bug in a protocol parser runs with `caps: []` inside WASM32 linear memory and a dedicated Web Worker—no filesystem, socket, or shell access exists to abuse.
- **Deterministic Builds & Tests:** Pure Blood modules test natively via `blood test` with zero wall-clock sleeps, zero network access, and deterministic known-answer vectors.
- **Zero-Overhead Theme Sharing:** Direct BloodHeroUI/BDS linkage guarantees compile-time type safety for OKLCH swatches, typography scales, `GpuPalette`, and WCAG contrast tests with zero runtime serialization.
- **Fast Loading:** Binary 16B header + 36B LE packet records keep WASM↔JS overhead minimal, enabling `~60 MiB/s` indexing throughput.

### Trade-offs & Mitigations

- **Freestanding C Shim Maintenance:** Blood `0.0.25` WASM32 exports require a thin allocator/result-buffer shim (`src/wasm_abi_state.c`). Mitigated by keeping it small (`~220` LOC), warning-clean, and strictly bounds-checked with `valid_span`.
- **Pre-1.0 Blood Ecosystem:** Language upgrades require periodic manifest/syntax updates (`0.0.23` → `0.0.25`). Mitigated by pinning `toolchain` explicitly and keeping strict CI gates.
- **Dual Web + Blood UI Transition:** During the transition to full pure-Blood `ui.web` islands, the existing TypeScript/Vite shell mirrors the exact BDS OKLCH palette and CSP invariants tested in CI.

---

## 4. Alternatives Considered

| Alternative | Why Rejected |
| --- | --- |
| Native C / libpcap companion daemon | Requires OS installation, widens attack surface with privileged capture/filesystem APIs, breaks zero-install browser ergonomics. |
| Pure TypeScript/JavaScript dissector | Lacks linear secret ownership (`std.crypto.Secret<T>`), deterministic bounds-checked structs, and predictable `~60 MiB/s` throughput without GC spikes. |
| Blood core with broad host `caps` | Violates least privilege; unnecessary for in-memory forensic parsing and undermines trust claims for untrusted captures. |
| Decoupled iframe / RPC theme service | Adds cross-origin messaging complexity, CSP friction, latency, and runtime drift against canonical BDS primitives. |

---

## 5. Verification

- `package.blood` asserts `toolchain: "0.0.25"` and `caps: []`.
- `ui/package.blood` asserts `caps: []` and pinned `BloodHeroUI v0.2.0` dependencies.
- `blood check`, `blood test`, `blood lint`, and `bandage` confirm complexity `<= 25`, zero duplicate functions, and zero unauthorized capability accesses.
