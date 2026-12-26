## Summary

<!-- Describe what this PR changes and why. -->

Fixes #

## Verification

- [ ] `npm --prefix web run test && npm --prefix web run build` passes
- [ ] `env -u BLOOD_DB blood --db .blood-db test` passes (and `./scripts/build-wasm.sh` if Blood/WASM changed)
- [ ] CSP & privacy impact reviewed: zero capture uploads, no unapproved external origins, and `web/index.html` / `web/vite.config.ts` CSP directives remain in sync
