<h1 align="center">year-burntok-receipt:<br>Compile your burned AI tokens<br>into an annual web app and poster.</h1>

<p align="center">
  Collect coding-agent logs across local folders and multiple machines to build<br>
  both an unredacted Private Edition and a leak-checked Public Edition.
</p>

<p align="center">
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-315BFF" alt="Python 3.11+"></a>
  <a href="#supported-harnesses-and-principles"><img src="https://img.shields.io/badge/harnesses-7_built--in-2f80ed" alt="7 built-in harnesses"></a>
  <a href="#sample-output"><img src="https://img.shields.io/badge/output-web_%2B_poster-0d9488" alt="Interactive web app + 4:5 poster"></a>
  <a href="#privacy-and-verification"><img src="https://img.shields.io/badge/privacy-triple_gate-8a78d6" alt="Triple public verification gate"></a>
  <a href="#verified-scope"><img src="https://img.shields.io/badge/tests-62_passed-3aa675" alt="62 regression tests passed"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-SE--PL--P--1.2-blue" alt="License: SE-PL-P-1.2"></a>
</p>

<p align="center">
  <a href="README.md">한국어</a> · <strong>English</strong> ·
  <a href="#sample-output">Sample</a> · <a href="#handing-off-to-your-agent">Agent Prompt</a> ·
  <a href="#manual-cli-and-config">Manual CLI</a> · <a href="#verified-scope">Verified Scope</a>
</p>

Works without a pre-built central session index. `aiyear` reads logs from Claude Code, Codex, OpenCode, Gemini CLI, Cursor, Antigravity, and Pi in read-only mode to produce a single-file interactive HTML web app and a 1600×2000 poster PNG. Deterministic Python handles parsing, deduplication, allowlist projection, and leak scanning while your coding agent orchestrates discovery and confirmation.

Clone the repository and paste this prompt to your coding agent:

```text
Follow AGENTS.md in this repository to build my 2026 AI annual interactive web app and poster PNG (both private and web-safe public editions).
Start with `aiyear doctor --json` and `aiyear discover --year 2026 --json`, show discovered harnesses and remote candidates, and ask whether I use any additional harnesses. Even if I list none, check allowlisted AI tool trace locations in read-only metadata mode (use `aiyear inspect --shape-only` for unknown formats), and never read raw session transcripts or quote private outputs.
```

## Sample Output

Public edition compiled entirely from synthetic zero-PII shards. Click the image to inspect the full 1600×2000 poster.

<p align="center">
  <a href="examples/demo/poster.png"><img src="examples/demo/poster.png" alt="Synthetic public 4:5 Swiss editorial poster showing annual tokens, 365-day activity matrix, 24h rhythm, token composition ribbon, harnesses, models, skills, and 132px fixed-width blurred productions." width="720"></a>
</p>

| Artifact | Description | Sample |
| --- | --- | --- |
| Interactive Web App | Single static HTML (0 external requests), Paper/Ink theme, ko/en toggle, daily/weekly/cumulative crossfade, month brush, two-tier zoomed token ribbon, FLIP harness ranking, production accordions | [index.html](examples/demo/index.html) |
| 4:5 Poster | 1600×2000 PNG (0 metadata chunks) + standalone HTML source, uniform 132px zero-glyph blurred production bars | [poster.png](examples/demo/poster.png) · [poster.html](examples/demo/poster.html) |
| Verification Manifest | Positive token verification, non-interference check, and SHA-256 hashes | [VERIFIED.json](examples/demo/VERIFIED.json) |

## Handing Off to Your Agent

[AGENTS.md](AGENTS.md) is the single source of truth. Harness-specific entry files (`CLAUDE.md`, `GEMINI.md`, `.cursor/rules/aiyear.mdc`, `skills/aiyear/SKILL.md`) point to it without duplicating instructions.

```bash
git clone https://github.com/Burntgogi/year-burntok-receipt.git
cd year-burntok-receipt
pip install -e .
```

Both `burntok` and `aiyear` invoke the exact same CLI after install.

| Goal | Copy-paste prompt for your agent |
| --- | --- |
| Zero-config local discovery | `Follow AGENTS.md to build my 2026 AI year-in-review web app and poster (private + public). Start with aiyear doctor --json and aiyear discover --year 2026 --json, ask if I have extra harnesses, and check allowlisted AI trace folders (metadata & --shape-only only) before building.` |
| Explicit setup & official dashboard | `Follow AGENTS.md to build my 2026 AI year-in-review. My main harnesses are [Codex, Claude Code], timezone is Asia/Seoul, profile is [Name / @handle]. Save aiyear.toml outside this repo in ~/.aiyear/2026/.` |
| Multi-machine offline merge | `Follow AGENTS.md to build my 2026 AI year-in-review. First import shards from ./aiyear-export using aiyear import, then compile with my local logs.` |
| Zero-PII smoke check | `Without touching my personal logs, run aiyear demo --json and verify the web app and poster build cleanly.` |
| Review redacted models | `Run aiyear models --year 2026 --json to check any OTHER-MODEL entries, and add only the public model names I approve to ~/.aiyear/2026/aiyear.toml under [public] allow_models.` |

Agents follow the machine-readable `NEXT` JSON and exit codes (`0 PASS`, `10 CONFIRM_REQUIRED`, `12 PARTIAL`, `20 FAIL`, `30 BLOCKED`). They never read raw transcripts (blocking indirect prompt injection), hard-skip `.ssh`/`.aws`/`.gnupg`/browser profiles/`.env`, and inspect unknown log formats only via `aiyear inspect --shape-only <path>`.

## Manual CLI and Config

```bash
burntok doctor --json      # or aiyear doctor --json
burntok demo --out ./demo-out
burntok discover --year 2026
burntok run --year 2026 --yes

# Include cold-storage / moved archives (repeatable)
burntok run --year 2026 --extra-root codex=/path/to/CodexColdStorage --yes
# Exclude auto-discovered ~/.codex-* sibling profiles if needed
burntok run --year 2026 --no-sibling-profiles --yes
```

Outputs are written **outside the repository** in `AIYEAR_HOME` (default `~/.aiyear/<year>/`, mode `0700`):
- Private edition: `~/.aiyear/2026/dist/private/` (`index.PRIVATE.html`, `poster.PRIVATE.png`)
- Public edition: `~/.aiyear/2026/dist/public/` (`index.html`, `poster.html`, `poster.png`, `VERIFIED.json`)

For additional machines without copying raw logs:
```bash
# On each additional machine (zero transcripts; pass --no-identity to also omit project identity file;
# --machine-id lets re-exports from the same machine cleanly replace prior imported shards)
python -m aiyear.probe --offline --no-identity --machine-id laptop --year 2026 \
  --extra-root codex=/path/to/CodexColdStorage \
  --extra-root opencode=/path/to/opencode.db \
  --extra-root claude_code=/path/to/claude/projects \
  --out ./aiyear-export/

# On your main machine (merges local + imported shards;
# --skip-collect skips local collection and merges all shards already in AIYEAR_HOME/shards —
# use a fresh --home if you want to build strictly from imported shards only)
aiyear import ./aiyear-export/ --year 2026
aiyear run --year 2026 --yes
```

> **Scope notice & supplementing missing data**: Totals reflect **collected local and imported logs only**. Deleted/rotated logs, unlinked devices, and web/cloud runs are excluded and disclosed in output footnotes. Supplement missing records with `--extra-root` / `aiyear.toml [paths]` (cold storage), offline `probe` + `import` (other machines), or `[[official]]` (side-by-side official dashboard cross-check). Avoid importing both a multi-machine cold-storage folder and individual offline exports from those same machines together, because ephemeral offline shards cannot deduplicate across hosts.

See [aiyear.example.toml](aiyear.example.toml) for explicit harness lists, `[paths]`, `[public] allow_models`, and `[[official]]` dashboard snapshots.

## Supported Harnesses and Principles

Built-in T0 adapters: `codex` (`sessions/` + `archived_sessions/`, `$CODEX_HOME`, auto-discovered `~/.codex-*` sibling profiles with `--no-sibling-profiles` opt-out, `.jsonl` & `.zst`), `claude_code` (`~/.claude/projects` + `$CLAUDE_CONFIG_DIR/projects`), `opencode` (SQLite Online Backup API + legacy JSON), `gemini_cli`, `cursor`, `antigravity` (`conversations/*.db` via WAL Online Backup + `brain/*` `cascade_id` dedup, honest `tokens=False`), and `pi` (`~/.pi/agent/sessions` JSONL v3). Discovery also checks read-only existence traces for 9 additional harnesses (`aider`, `continue`, `windsurf`, `cline`, `roo_code`, `goose`, `amp`, `omp`, `vibe`) and reports them honestly as `detected_uncollected`.

- **Single-timezone derivation**: UTC storage, single `timezone` clipping and calendar derivation.
- **Event-level deduplication**: `--resume`/fork duplicates and WSL `/mnt/c` paths collapse by event key `k`; cumulative counters normalize in one core engine.
- **Dynamic model normalization**: No year-specific model list is hardcoded. Observed models pass through ARN/snapshot-date stripping and vendor + standard vocabulary grammar; internal deployments become `OTHER-MODEL-01..n`.

## Privacy and Verification

1. **External workspace**: Raw shards, HMAC keys, identity maps, and private outputs stay outside Git (`AIYEAR_HOME`).
2. **Isolated allowlist projection**: Public artifacts are rendered in a separate subprocess receiving only allowlisted fields (`aiyear.public/1.0`).
3. **Zero-glyph fixed blur**: Every public production bar is fixed at `132px` (zero variance) with no raw name in DOM or PNG.
4. **Triple gate + atomic promotion**: Positive token verification (zero false positives on common words like `web` or `claude`), non-interference check, and canary/path/IPv4/compressed IPv6/Korean-particle/PNG-metadata scanning must all pass before atomic rename into `dist/public/`.

Publish only `AIYEAR_HOME/dist/public/` after confirming `VERIFIED.json` reports `"result": "PASS"`.

## Verified Scope

- **62 automated regression tests** ([tests/test_pitfalls.py](tests/test_pitfalls.py)) covering all prior 33 checks plus Codex mixed `last-only`+cumulative, same-second distinct-ordinal `last-only`, initial/reset pending reconciliation, subagent inherited-baseline quarantine, copied mixed-prefix dedup, root reset keys, v2.0/v2.1 shard-mixing block, multi-frame & 1/5-byte truncated `.zst` detection, `contracts/public_registry.toml` parity, default `SKILL-NN` redaction, 12-digit alias bypass & closed scalar-type/`additionalProperties` & harness-label rejection, Linux/macOS/Windows browser-profile (including Beta) & intermediate `.env.*` & symlink-ancestor & closed-allowlist `inspect --shape-only` guards, Antigravity DB+brain `cascade_id` dedup with internal timestamps, unrelated-DB exclusion & `mtime` fallback warnings, Pi JSONL v3 (`cacheWrite`, compaction, fork & unrelated-session isolation, `1e999`/string/mismatched `totalTokens`), inclusion-aware order-independent conflict resolution, multi-ephemeral warnings, `--no-identity` stale identity cleanup, same-machine re-export shard pruning, offline warning preservation & 0-record `BLOCKED` warning preservation, Gemini 4-way/Cursor `total` reconciliation & `weak` dedup, sanitized OpenCode snapshot warning propagation, and write-PRAGMA blocking in SQLite snapshots.
- **CI & end-to-end check**: Verified on GitHub Actions (`ubuntu`/`macos`/`windows` × Python 3.11/3.13), multi-machine real Codex calibration (99.96% local file accuracy), synthetic demo 1600×2000 PNG rendering (0 metadata chunks), and Playwright across 16 viewport/theme/locale states (0 console errors, 0 external requests, 0 overflow).
- **Phase 2 / deferred scope**: Automated SSH remote push, declarative `.toml` adapters, web export ZIP import, and cross-host offline shard deduplication.

## License

[SE-PL-P-1.2 License](LICENSE)

## Documentation

[AGENTS.md](AGENTS.md) · [SECURITY.md](SECURITY.md) · [Collection Guide](docs/COLLECTION.md) · [Privacy Architecture](docs/PRIVACY.md) · [Known Pitfalls](docs/PITFALLS.md) · [Metrics Spec](contracts/metrics.md) · [Example Config](aiyear.example.toml)
