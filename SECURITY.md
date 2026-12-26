# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities responsibly through **GitHub Security Advisories / Private Vulnerability Reporting** on `gofastercloud/wasmshark`:

- **Report privately:** <https://github.com/gofastercloud/wasmshark/security/advisories/new>

Please **do not** open public GitHub issues for suspected security vulnerabilities, parser crashes with security impact, or CSP bypasses.

When reporting, include as much of the following as possible:

- A description of the vulnerability and its potential impact.
- Minimal reproduction steps or a proof-of-concept `.pcap`/`.pcapng` input or test case.
- Affected browser, OS, or build/commit details.

## Supported Versions

Security fixes are applied to the `main` branch and included in subsequent releases.

| Version / Branch | Supported |
| --- | --- |
| `main` | Yes |
| Older commits / unmaintained branches | No |

## WASMshark Security Model

WASMshark is designed for local, client-side packet inspection with minimal external trust surface:

### 1. Zero-Upload Client-Side Browser Sandbox

- Capture files (`.pcap` and `.pcapng`) are read, validated, and dissected entirely in the user's browser inside Web Workers and WebAssembly (`wasm32`).
- WASMshark does not upload capture files or dissected packet contents to a backend server.
- Security boundaries rely on the browser's origin isolation, Web Worker isolation, and WebAssembly linear memory sandbox.

### 2. Strict Content Security Policy (CSP)

A strict Content Security Policy is enforced in both [`web/index.html`](web/index.html) (`<meta http-equiv="Content-Security-Policy">`) and [`web/vite.config.ts`](web/vite.config.ts) (`CSP_POLICY` for `server` and `preview` headers), verified in sync by [`web/src/csp.test.ts`](web/src/csp.test.ts):

| Directive | Value | Purpose |
| --- | --- | --- |
| `default-src` | `'self'` | Restrict all resource loading to same-origin by default |
| `script-src` | `'self' 'wasm-unsafe-eval'` | Allow same-origin scripts and WebAssembly compilation (no `'unsafe-inline'` or `'unsafe-eval'`) |
| `worker-src` | `'self' blob:` | Allow dedicated Web Workers and ONNX WASM worker threads |
| `connect-src` | `'self' https://huggingface.co https://*.hf.co https://cas-bridge.xethub.hf.co` | Restrict outbound requests solely to opt-in Hugging Face model weight downloads |
| `img-src` | `'self' data:` | Allow same-origin images and inline SVG/data URLs |
| `style-src` | `'self'` | Allow only same-origin stylesheets |
| `object-src` | `'none'` | Block legacy plugins (`<object>`, `<embed>`) |
| `base-uri` | `'none'` | Prevent `<base>` tag injection |
| `form-action` | `'none'` | Disallow form submissions |

Unsafe directives (`'unsafe-inline'`, `'unsafe-eval'`) and wildcard sources (`*`, `https:`, `http:`) are disallowed. No capture telemetry or uploads occur—`.pcap`/`.pcapng` bytes never leave the browser.

### 3. Opt-In Local AI Model Weights

- Optional AI session insights powered by `@huggingface/transformers` are **opt-in**.
- Outbound network connections for model weight downloads are restricted by CSP `connect-src` to:
  - `https://huggingface.co`
  - `https://*.hf.co`
  - `https://cas-bridge.xethub.hf.co`
- ONNX Runtime Web JSEP assets (`ort-wasm-simd-threaded.jsep.mjs` and `ort-wasm-simd-threaded.jsep.wasm`) are self-hosted at `/onnx/` via `web/vite.config.ts` rather than loaded from third-party CDNs.

### 4. Untrusted `.pcap` / `.pcapng` Parser Hardening

- Client-side intake validation (`web/src/intake/validate.ts`) checks file extensions (`.pcap`, `.pcapng`), enforces a default maximum capture size (`DEFAULT_MAX_CAPTURE_BYTES = 512 MiB`), and sniffs libpcap / PCAPNG Section Header Block magic bytes before dissection.
- Packet and protocol dissection runs in Blood compiled to `wasm32` (`src/`) inside a WebAssembly linear-memory sandbox with bounds-checked cursor parsing, isolating malformed capture inputs from the host OS and browser UI thread.
