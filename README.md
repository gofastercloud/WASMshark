# WASMshark

An in-browser, lightning-fast packet capture analyser and visualiser written in [Blood](https://blood-lang.org/) and compiled to WebAssembly.

## Vision

WASMshark brings high-throughput packet inspection directly to the browser with zero server uploads and zero garbage-collection pauses:

- **In-browser & private:** Parse and inspect `.pcap` / `.pcapng` captures entirely client-side inside WebAssembly.
- **Lightning fast:** Built in [Blood](https://github.com/anomalyco/blood) for native-speed parsing, compact `.wasm` binaries, and predictable memory usage.
- **Visual analysis:** Interactive packet list, protocol dissection, flow visualisations, and fast filtering.

## Status

Early repository bootstrap. Toolchain, capture parser, dissector pipeline, and browser visualiser are not yet implemented.
