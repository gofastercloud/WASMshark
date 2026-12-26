# WASMshark

An in-browser, lightning-fast packet capture analyser and visualiser written in [Blood](https://blood-lang.org/) and compiled to WebAssembly.

## Vision

WASMshark brings high-throughput packet inspection directly to the browser with zero server uploads and zero garbage-collection pauses:

- **In-browser & private:** Parse and inspect `.pcap` / `.pcapng` captures entirely client-side inside WebAssembly.
- **Lightning fast:** Built in [Blood](https://github.com/anomalyco/blood) for native-speed parsing, compact `.wasm` binaries, and predictable memory usage.
- **Visual analysis:** Interactive packet list, protocol dissection, flow visualisations, and fast filtering.

## Status

Active development. The Blood-to-WASM32 capture parser/dissector (`src/`) and browser UI (`web/`) are implemented; see [CONTRIBUTING.md](CONTRIBUTING.md) for local build and test instructions.

## Contributing & Governance

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites, local development workflow, coding standards, and pre-push verification.
- **Security:** See [SECURITY.md](SECURITY.md) for our zero-upload browser security model and how to report vulnerabilities privately.
- **Code of Conduct:** Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
