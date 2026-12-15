# Collection Guide (Local, WSL, Offline Multi-Machine, Official Snapshots)

## 1. Zero-Config Auto-Discovery
Run `aiyear discover --year 2026` to inspect local and WSL harnesses without connecting to any remote host.

For Codex, discovery automatically scans both `sessions/` and `archived_sessions/` (respecting `$CODEX_HOME` if set) and reads plain `.jsonl` as well as zstd-compressed `.jsonl.zst`/`.zst` logs. If you have moved older logs into a custom cold-storage directory, declare it explicitly under `[paths]` in `aiyear.toml` (external cold-storage manifests are never auto-followed):

```toml
[paths]
codex = ["/path/to/CodexColdStorage"]
```

## 2. Explicit Configuration (`aiyear.toml`)
Place `aiyear.toml` inside `AIYEAR_HOME` (never inside a Git repo):
- `discovery = "auto"`: discover everything locally.
- `discovery = "augment"`: keep your declared list and add discovered harnesses.
- `discovery = "only"`: strictly collect only listed harnesses/paths.

## 3. Multi-Machine Offline Collection
On each additional machine (Linux, macOS, or Windows):
```bash
python -m aiyear.probe --offline --year 2026 --out ./aiyear-export/
```
Copy `./aiyear-export/` to your primary machine and import:
```bash
aiyear import ./aiyear-export/ --year 2026
aiyear run --year 2026
```
`probe` writes zero message text or raw paths into shards. If you pass `--no-identity`, even project basenames are omitted.

## 4. Official Web Dashboard Figures
Declare rounded dashboard totals in `[[official]]` inside `aiyear.toml`. `aiyear` combines them into the headline **only** when `disjoint_from_local = true` and covered harnesses are excluded from local summation; otherwise they are displayed side-by-side.
