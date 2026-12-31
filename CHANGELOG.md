# Changelog

All notable changes to `year-burntok-receipt` (`aiyear` / `burntok`) are documented here.

## [0.1.3] - 2027-01-01

### Over-Measurement & Accuracy Hardening
- **Codex (`adapter_ver = 2.1.0`)**:
  - Preserved independent subagent session-scoped event keys (`sess|<sid>|g:<gen>|<sig>`) while keeping copied/inherited prefix rows root-scoped, eliminating false deduplication across distinct subagents with identical usage tuples.
  - Fixed mixed `total_token_usage` + `last_token_usage`-only stream double-counting by reconciling pending `last-only` usage against the next cumulative delta.
  - Included `reset_gen` on root/prefix event keys so post-reset identical usage tuples are never silently dropped.
  - Quarantined ambiguous distinct-subagent initial cumulative baselines lacking `last_token_usage` (`codex_ambiguous_initial_total` warning) so parent tokens are never re-added, and reconciled `pending_last` across initial, normal, reset, and copied mixed-prefix streams.
  - Hardened `.zst` streaming (`zstandard` `decompressobj().eof` + `unused_data` multi-frame loop) to read concatenated multi-frame `.zst` files accurately and detect even 1-byte truncated frames as `codex_corrupted_zst`.
  - Disambiguated same-second `last-only` Codex rows by `ordinal` / occurrence index so distinct turns never collapse while copied prefixes still deduplicate cleanly.
  - Blocked mixing incompatible Codex `2.0.x` and `2.1.x` shards in `merge.py` (`ShardIntegrityError`).
- **Inclusion-aware order-independent conflict resolution (`merge.py`)**: Duplicate usage event keys with differing counts or inclusion flags (`cache_in_input`, `reason_in_output`) resolve deterministically by inclusion-aware effective total and record `usage_payload_conflicts`; `weak` fallback keys are tracked in `weak_usage_events`.
- **Gemini CLI & Cursor**: Reconciled all provider `total`/`totalTokens` combinations (including string values and `1e999` overflow protection) with mismatch warnings and safe numeric coercion; marked fallback IDs as `dedup="weak"`.
- **New built-in T0 adapter — `pi` (`PiAdapter`)**: Added verified JSONL v3 support (`~/.pi/agent/sessions`, `$PI_CODING_AGENT_DIR/sessions`) covering `input`, `output`, `cacheRead`, `cacheWrite`, `reasoning`, `compaction`, `1e999` overflow protection, and root-scoped fork-safe entry-ID deduplication.
- **Improved `antigravity` adapter (`adapter_ver = 1.1.0`)**: Added in-memory WAL-safe SQLite Online Backup (`<= 32 MB`, blocking write PRAGMAs) inspection of verified `conversations/*.db` deduplicated with `brain/*` by `cascade_id`, internal step timestamps, and `antigravity_mtime_fallback` warnings. Undocumented protobuf token blobs remain honestly excluded (`tokens=False`).

### Privacy, Safety & External Warning Hardening
- **Closed self-approval & schema loopholes in `verify.py`**: Enforced closed `additionalProperties=false`, strict scalar type checks, and dict-key token scanning across the public JSON DTO, strict 2-digit ordinal aliases (`PROJECT-NN`, `SKILL-NN`, `OTHER-MODEL-NN`, `OTHER-HARNESS-NN`) blocking 12-digit ID smuggling, exact `(harness, label)` registry validation, and default `SKILL-NN` redaction unless explicitly allowlisted via `[public] allow_skills`.
- **Tightened `public_registry.toml`**: Removed non-public/unverified harness entries and locked byte-for-byte parity between `contracts/public_registry.toml` and `src/aiyear/data/public_registry.toml`.
- **Expanded forbidden path & inspect guards**: Blocked Linux/macOS/Windows browser profiles (including Beta/Canary variants), intermediate `.env.*` segments, symlinked ancestor components (checked before `resolve()`), and file symlinks across `discover.py`, all built-in adapters, and `aiyear inspect --shape-only` (closed schema-key allowlist, zero filenames/dynamic identifiers, clean JSON error output).
- **Actionable `PARTIAL` & `BLOCKED` warnings without path leaks**: Cleared stale identity files on `--no-identity` re-exports, pruned removed-harness shards on same-machine (`--machine-id`) re-imports, preserved offline `probe` warnings (`probe_meta.json`) across `aiyear import`, preserved collection warnings in 0-record `BLOCKED (30)` output, and sanitized/propagated `opencode_snapshot_error`.

### Verification
- Expanded automated regression test suite from 33 to **62 tests** in `tests/test_pitfalls.py`.

## [0.1.2] - 2026-12-31
- Added `~/.codex-*` multi-account sibling profile discovery (`--no-sibling-profiles`), `$CLAUDE_CONFIG_DIR` discovery, repeatable `--extra-root` on `discover`/`run`/`probe`, unsafe root guards, coverage diagnostics, and permanent scope footnotes (33 regression tests).

## [0.1.1] - 2026-12-16
- Fixed Codex cumulative counter 41x subagent inflation, `.zst` & `archived_sessions` support, year-boundary delta isolation, and provider-scoped model registry hardening.

## [0.1.0] - 2026-12-15
- Initial public release of `year-burntok-receipt` (`aiyear` / `burntok`).
