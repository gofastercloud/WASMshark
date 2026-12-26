#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

BLOOD_DB="${BLOOD_DB:-${PWD}/.blood-db}"
mkdir -p web/public/wasm

# Blood v0.0.23 rejects the BLOOD_DB env var when it points inside the checkout,
# whereas `--db` supports an in-repo hermetic store (`.blood-db/`, gitignored).
env -u BLOOD_DB blood --db "${BLOOD_DB}" build wasmshark \
  --target wasm32 \
  --emit cdylib \
  -o web/public/wasm/wasmshark.wasm
