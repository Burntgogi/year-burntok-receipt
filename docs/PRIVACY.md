# Privacy Architecture & Publishing Guide

1. **External Workspace**: Private shards, HMAC keys (`keys/root.key`), project identity files, and `dist/private/` live in `AIYEAR_HOME` (`~/.aiyear/<year>/`, mode `0700`) outside any Git repo.
2. **Allowlist Projection**: `dist/public/` is rendered in an isolated subprocess that receives only `public_dataset.json` (`aiyear.public/1.0`, `additionalProperties: false`).
3. **Zero-Glyph Fixed Blur**: Public productions always use `PROJECT-01..10` and a constant `132px` blur bar (variance = 0). Original glyphs never enter the DOM or PNG.
4. **Triple Verification Gate**:
   - Positive Token Verification against synthetic template baseline + closed registry.
   - Non-Interference Test verifying mutated project names produce byte-identical public output.
   - Canary (`AIYEAR-PRIVATE-*`), path, IPv4/compressed IPv6, email, Korean particle-attached denylist, and PNG metadata chunk stripping (`tEXt`/`zTXt`/`iTXt`/`eXIf`).
5. **Publishing**: Publish **only** `AIYEAR_HOME/dist/public/` after verifying `VERIFIED.json` reports `"result": "PASS"`. Never commit `AIYEAR_HOME` or `*.PRIVATE.*` files.
