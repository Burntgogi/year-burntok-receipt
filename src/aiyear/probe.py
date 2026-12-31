"""Unified local & offline zero-transcript collector (`python -m aiyear.probe`) and shape-only inspector."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any

from aiyear import EXIT_FAIL, EXIT_PARTIAL, EXIT_PASS, configure_stdio
from aiyear.adapters.antigravity import AntigravityAdapter
from aiyear.adapters.base import AdapterResult, IdentityCollector, ShardWriter
from aiyear.adapters.claude_code import ClaudeCodeAdapter
from aiyear.adapters.codex import CodexAdapter
from aiyear.adapters.cursor import CursorAdapter
from aiyear.adapters.gemini_cli import GeminiCliAdapter
from aiyear.adapters.opencode import OpenCodeAdapter
from aiyear.adapters.pi import PiAdapter
from aiyear.config import AiyearConfig
from aiyear.crypto import KeyRing, ensure_private_dir
from aiyear.discover import build_collection_plan, has_symlink_ancestor, is_forbidden_discovery_path
from aiyear.snapshot import safe_sqlite_snapshot

# Closed allowlist of known generic log-schema keys/tables/columns for --shape-only inspection.
# Any dynamic/unknown identifier (project names, org names, custom tables) is replaced with <redacted_key>.
_KNOWN_SCHEMA_IDENTS = frozenset(
    {
        "type", "version", "id", "uuid", "session", "session_id", "sessionid", "parent_id", "parentid",
        "parent_thread_id", "parent_session_id", "parentsession", "forked_from_id", "timestamp", "time",
        "time_created", "time_updated", "createdat", "created_at", "updated_at", "starttime", "lastupdated",
        "role", "message", "messages", "content", "payload", "info", "usage", "tokens", "token_count",
        "total_token_usage", "last_token_usage", "input", "output", "input_tokens", "output_tokens",
        "inputtokens", "outputtokens", "cached", "cacheread", "cachewrite", "cachedtokens", "cached_input_tokens",
        "cache_read_input_tokens", "cache_creation_input_tokens", "cache_write_input_tokens", "cache", "read", "write",
        "thoughts", "reasoning", "reasoning_output_tokens", "thinking_tokens", "total", "totaltokens", "total_tokens",
        "model", "modelid", "model_id", "requestedmodel", "provider", "api", "service_tier", "speed", "cwd", "path",
        "directory", "worktree", "project_id", "projectpath", "name", "tool", "toolname", "toolcalls", "toolcallid",
        "call_id", "skill", "ordinal", "data", "metadata", "source", "subagent", "issidechain", "requestid",
        "responseid", "stopreason", "durationms", "cost", "size", "idx", "cascade_id", "record",
        "session_meta", "event_msg", "response_item", "turn_context", "user_message", "function_call",
        "custom_tool_call", "function_call_output", "model_change", "compaction", "session_info",
        "user", "assistant", "gemini", "toolresult", "tool_use", "text",
        "session_v2", "session_message", "session_part", "part", "project", "steps", "trajectory_meta",
        "gen_metadata", "conversations", "items", "val",
    }
)

ADAPTER_REGISTRY = {
    "codex": CodexAdapter,
    "claude_code": ClaudeCodeAdapter,
    "opencode": OpenCodeAdapter,
    "gemini_cli": GeminiCliAdapter,
    "cursor": CursorAdapter,
    "antigravity": AntigravityAdapter,
    "pi": PiAdapter,
}


def collect_from_plan(
    plan: dict[str, Any],
    *,
    shards_dir: Path,
    identity_dir: Path,
    keyring: KeyRing,
    hostname: str | None = None,
    include_identity: bool = True,
) -> dict[str, Any]:
    """Run built-in adapters against discovered roots, writing gzipped shards and separated identity JSON."""
    ensure_private_dir(shards_dir)
    ensure_private_dir(identity_dir)

    year = int(plan["year"])
    host = hostname or socket.gethostname() or "localhost"
    host_ref = keyring.host_ref(host)

    identity = IdentityCollector()
    seen_realpaths: set[str] = set()
    results: list[dict[str, Any]] = []

    for entry in plan.get("harnesses", []):
        h = str(entry["harness"])
        if entry.get("evidence_state") in ("excluded", "unsupported"):
            results.append(
                {
                    "harness": h,
                    "evidence_state": entry.get("evidence_state"),
                    "sessions": 0,
                    "usage_events": 0,
                    "act_events": 0,
                    "sources_bytes": 0,
                    "files_seen": 0,
                    "files_parsed": 0,
                    "parse_errors": 0,
                    "shard": None,
                }
            )
            continue

        adapter_cls = ADAPTER_REGISTRY.get(h)
        if adapter_cls is None:
            continue

        roots = [Path(r) for r in entry.get("roots", []) if Path(r).exists()]
        if not roots:
            results.append(
                {
                    "harness": h,
                    "evidence_state": entry.get("evidence_state", "installed"),
                    "sessions": 0,
                    "usage_events": 0,
                    "act_events": 0,
                    "sources_bytes": 0,
                    "files_seen": 0,
                    "files_parsed": 0,
                    "parse_errors": 0,
                    "shard": None,
                }
            )
            continue

        adapter = adapter_cls()
        shard_name = f"{host_ref}.{h}.shard.ndjson.gz"
        shard_path = shards_dir / shard_name
        writer = ShardWriter(
            shard_path,
            shard_id=f"sh_{host_ref}_{h}_{year}",
            host_ref=host_ref,
            harness=h,
            adapter_ver=adapter.adapter_ver,
            origin=adapter.origin,
            salt_scope=keyring.salt_scope,
        )
        try:
            res: AdapterResult = adapter.collect(
                roots,
                year=year,
                host_ref=host_ref,
                keyring=keyring,
                writer=writer,
                identity=identity,
                seen_realpaths=seen_realpaths,
            )
        finally:
            writer.close()

        results.append(
            {
                "harness": h,
                "evidence_state": res.evidence_state,
                "sessions": res.sessions,
                "usage_events": res.usage_events,
                "act_events": res.act_events,
                "sources_bytes": res.sources_bytes,
                "files_seen": res.files_seen,
                "files_parsed": res.files_parsed,
                "parse_errors": res.parse_errors,
                "shard": shard_name,
                "warnings": res.warnings,
            }
        )

    identity_path: Path | None = None
    if include_identity and identity.to_dict():
        identity_path = identity_dir / f"{host_ref}.identity.PRIVATE.json"
        identity.save(identity_path)

    return {
        "host_ref": host_ref,
        "salt_scope": keyring.salt_scope,
        "year": year,
        "adapters": results,
        "identity_count": len(identity.to_dict()),
        "identity_file": identity_path.name if identity_path else None,
    }


def _safe_schema_ident(name: Any) -> str:
    s = str(name or "").strip()
    if s.lower() in _KNOWN_SCHEMA_IDENTS:
        return s
    return "<redacted_key>"


def _shape_value(obj: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "..."
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in list(obj.items())[:20]:
            sk = _safe_schema_ident(k)
            if sk not in out:
                out[sk] = _shape_value(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_shape_value(obj[0], depth + 1)] if obj else []
    return type(obj).__name__


def inspect_shape_only(target: Path, max_lines: int = 50) -> dict[str, Any]:
    """Return sanitized structural schema of a JSON/JSONL/SQLite file with zero raw values, paths, or filenames."""
    raw_p = target.expanduser()
    if has_symlink_ancestor(raw_p):
        raise PermissionError("Symlink/junction targets are blocked by safety guard")
    if is_forbidden_discovery_path(raw_p):
        raise PermissionError("Target path is blocked by forbidden credential/profile safety guard")
    p = raw_p.resolve()
    if is_forbidden_discovery_path(p):
        raise PermissionError("Resolved target path is blocked by forbidden credential/profile safety guard")
    if not p.exists():
        raise FileNotFoundError("Target file not found")
    ext = p.suffix.lower()
    safe_ext = ext if ext in (".json", ".jsonl", ".db", ".sqlite", ".sqlite3", ".txt", ".log") else "<other>"
    if ext in (".db", ".sqlite", ".sqlite3"):
        tables: dict[str, list[str]] = {}
        with safe_sqlite_snapshot(p) as con:
            for (tname,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                cols = [_safe_schema_ident(r[1]) for r in con.execute(f'PRAGMA table_info("{tname}")').fetchall()]
                stname = _safe_schema_ident(tname)
                if stname not in tables:
                    tables[stname] = cols
        return {"kind": "sqlite", "ext": safe_ext, "bytes": p.stat().st_size, "tables": tables}

    if ext == ".json":
        obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return {"kind": "json", "ext": safe_ext, "bytes": p.stat().st_size, "shape": _shape_value(obj)}

    shapes: dict[str, Any] = {}
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            if i >= max_lines:
                break
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = _safe_schema_ident(rec.get("type", "record")) if isinstance(rec, dict) else type(rec).__name__
            if key not in shapes:
                shapes[key] = _shape_value(rec)
    return {"kind": "jsonl", "ext": safe_ext, "bytes": p.stat().st_size, "shapes": shapes}


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    parser = argparse.ArgumentParser(prog="aiyear-probe", description="Zero-transcript local/offline collector")
    parser.add_argument("--offline", action="store_true", help="Export shards with ephemeral salt for offline import")
    parser.add_argument("--year", type=int, default=2026)
    parser.add_argument("--timezone", type=str, default="Asia/Seoul")
    parser.add_argument("--config", type=str, default=None, help="Optional aiyear.toml path (e.g., for [paths])")
    parser.add_argument(
        "--extra-root",
        action="append",
        default=[],
        metavar="HARNESS=PATH",
        help="Additional log root (repeatable), e.g. codex=H:/ColdStorage/Codex",
    )
    parser.add_argument("--no-sibling-profiles", action="store_true", help="Do not auto-include ~/.codex-* sibling profiles")
    parser.add_argument("--no-wsl", action="store_true", help="Skip WSL filesystem discovery")
    parser.add_argument("--out", type=Path, required=True, help="Output directory for exported shards")
    parser.add_argument("--machine-id", type=str, default=None, help="Optional stable non-PII tag so re-exports replace prior imports cleanly")
    parser.add_argument("--no-identity", action="store_true", help="Do not emit project basename identity file")
    args = parser.parse_args(argv)

    try:
        cfg = AiyearConfig.load(
            Path(args.config) if args.config else None,
            year_override=args.year,
            tz_override=args.timezone,
        )
        cfg.add_extra_roots(args.extra_root)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "FAIL", "error": str(exc)}, ensure_ascii=False, indent=2))
        return EXIT_FAIL

    plan = build_collection_plan(
        cfg,
        include_wsl=not args.no_wsl,
        include_remote_enum=False,
        include_sibling_profiles=not args.no_sibling_profiles,
    )
    keyring = KeyRing.ephemeral()
    out_dir = args.out.expanduser().resolve()
    shards_out = ensure_private_dir(out_dir / "shards")
    ident_out = ensure_private_dir(out_dir / "identity")
    # Clear prior shards and identity files in --out so re-exports (including --no-identity) leave zero stale state.
    # Use iterdir() (not glob(), which swallows PermissionError in Python 3.13) so cleanup errors always fail cleanly.
    try:
        for old_shard in list(shards_out.iterdir()):
            if old_shard.name.endswith(".shard.ndjson.gz"):
                old_shard.unlink()
        for old_ident in list(ident_out.iterdir()):
            if old_ident.name.endswith(".identity.PRIVATE.json"):
                old_ident.unlink()
    except OSError:
        print(json.dumps({"status": "FAIL", "error": "Failed to clear stale export artifacts in output directory"}, ensure_ascii=False, indent=2))
        return EXIT_FAIL
    summary = collect_from_plan(
        plan,
        shards_dir=shards_out,
        identity_dir=ident_out,
        keyring=keyring,
        include_identity=not args.no_identity,
    )
    missing_extra = list(plan.get("missing_extra_paths", []))
    blocked_extra = list(plan.get("blocked_extra_roots", []))
    adapter_warnings = [w for a in summary.get("adapters", []) for w in (a.get("warnings") or [])]
    parse_errors_total = sum(int(a.get("parse_errors", 0) or 0) for a in summary.get("adapters", []))
    warnings: list[str] = list(adapter_warnings)
    if missing_extra:
        warnings.append(f"missing_extra_root: {len(missing_extra)} configured path(s) not found")
    if blocked_extra:
        warnings.append(f"blocked_extra_root: {len(blocked_extra)} configured path(s) blocked by safety guard")
    if parse_errors_total > 0 and not adapter_warnings:
        warnings.append(f"adapter_parse_errors: {parse_errors_total} file(s) had parse or read errors")
    sibling_count = sum(int(h.get("sibling_profiles_count", 0)) for h in plan.get("harnesses", []))
    if args.machine_id:
        raw_mid = re.sub(r"[^A-Za-z0-9_-]", "", args.machine_id.strip())[:24]
        machine_tag = raw_mid or hashlib.sha256(f"aiyear-export-v1:{socket.gethostname()}:{args.year}".encode()).hexdigest()[:12]
    else:
        machine_tag = hashlib.sha256(f"aiyear-export-v1:{socket.gethostname()}:{args.year}".encode()).hexdigest()[:12]
    meta_payload = {
        "schema": "aiyear.probe_meta/1.0",
        "year": args.year,
        "machine_tag": machine_tag,
        "warnings": warnings,
        "missing_extra_paths_count": len(missing_extra),
        "blocked_extra_roots_count": len(blocked_extra),
        "parse_errors_total": parse_errors_total,
    }
    (out_dir / "probe_meta.json").write_text(json.dumps(meta_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    summary["machine_tag"] = machine_tag
    summary["sibling_profiles_included"] = sibling_count
    summary["missing_extra_paths_count"] = len(missing_extra)
    summary["blocked_extra_roots_count"] = len(blocked_extra)
    summary["parse_errors_total"] = parse_errors_total
    summary["warnings"] = warnings
    code = EXIT_PARTIAL if (missing_extra or blocked_extra or adapter_warnings or parse_errors_total > 0) else EXIT_PASS
    summary["status"] = "PARTIAL" if code == EXIT_PARTIAL else "PASS"
    summary["exit_code"] = code
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
