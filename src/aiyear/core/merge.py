"""Streaming shard verification, offline import re-keying, SQLite dedup merge, and sanity invariants."""

from __future__ import annotations

import gzip
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from aiyear import SCHEMA_SHARD
from aiyear.config import AiyearConfig
from aiyear.core.counters import normalize_usage_stream
from aiyear.core.figures import reconcile_hero_tokens
from aiyear.core.projects import load_projects_overrides
from aiyear.core.timezone import derive_calendar_series, load_zoneinfo, parse_utc, to_local_dt
from aiyear.crypto import KeyRing, ensure_private_dir, write_private_file

MAX_SANE_BYTES = 5 * 1024**4  # 5 TB sanity ceiling


class ShardIntegrityError(RuntimeError):
    """Raised when a shard lacks a valid trailer or fails SHA-256 verification."""


class SanityInvariantError(RuntimeError):
    """Raised when canonical dataset arithmetic or physical invariants fail."""


def read_verified_shard(shard_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read and SHA-256 verify a gzipped aiyear.shard/1.0 NDJSON file."""
    header: dict[str, Any] | None = None
    trailer: dict[str, Any] | None = None
    body: list[dict[str, Any]] = []
    hasher = hashlib.sha256()

    with gzip.open(shard_path, mode="rt", encoding="utf-8") as fh:
        for raw_line in fh:
            if not raw_line.strip():
                continue
            rec = json.loads(raw_line)
            rtype = rec.get("type")
            if rtype == "header":
                if rec.get("schema") != SCHEMA_SHARD:
                    raise ShardIntegrityError(f"Unsupported shard schema in {shard_path.name}: {rec.get('schema')}")
                header = rec
            elif rtype == "trailer":
                trailer = rec
            else:
                hasher.update(raw_line.encode("utf-8"))
                body.append(rec)

    if header is None or trailer is None:
        raise ShardIntegrityError(f"Truncated shard (missing header or trailer): {shard_path.name}")
    if trailer.get("body_sha256") != hasher.hexdigest():
        raise ShardIntegrityError(f"Checksum mismatch in shard: {shard_path.name}")
    return header, body


def _effective_usage_total(
    tok_in: int,
    tok_out: int,
    cache_r: int,
    cache_w: int,
    reason: int,
    cache_in_input: bool,
    reason_in_output: bool,
) -> int:
    """Inclusion-aware effective token total matching core/counters.py semantics."""
    eff_in = tok_in if cache_in_input else (tok_in + cache_r + cache_w)
    eff_out = tok_out if reason_in_output else (tok_out + reason)
    return eff_in + eff_out


def import_offline_bundle(
    export_dir: Path,
    *,
    workspace: Path,
    keyring: KeyRing,
) -> dict[str, Any]:
    """Import offline shards, probe warnings, and optional identity files into workspace."""
    shards_dst = ensure_private_dir(workspace / "shards")
    ident_dst = ensure_private_dir(workspace / "identity")
    audit_dst = ensure_private_dir(workspace / "audit")

    shards_src_dir = (export_dir / "shards") if (export_dir / "shards").is_dir() else export_dir
    idents_src_dir = (export_dir / "identity") if (export_dir / "identity").is_dir() else export_dir
    src_shards = sorted(p for p in shards_src_dir.iterdir() if p.is_file() and p.name.endswith(".shard.ndjson.gz"))
    src_idents = sorted(p for p in idents_src_dir.iterdir() if p.is_file() and p.name.endswith(".identity.PRIVATE.json"))

    # Read optional sanitized offline probe metadata (stable machine_tag + warnings)
    machine_tag: str | None = None
    probe_warnings: list[str] = []
    meta_path = export_dir / "probe_meta.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                raw_tag = str(meta.get("machine_tag") or "").strip()
                if raw_tag and all(ch.isalnum() or ch in ("_", "-") for ch in raw_tag) and len(raw_tag) <= 32:
                    machine_tag = raw_tag
                probe_warnings = [str(w) for w in (meta.get("warnings") or []) if str(w).strip()]
        except (OSError, json.JSONDecodeError):
            pass

    # Verify ALL incoming shards BEFORE mutating any existing workspace shards, identities, or warnings
    verified_shards: list[tuple[Path, dict[str, Any], list[dict[str, Any]]]] = [
        (sfp, *read_verified_shard(sfp)) for sfp in src_shards
    ]

    # Build old_pkey -> (new_pkey, display_name, canonical_key) map from identity files if provided
    rekey_map: dict[str, str] = {}
    imported_identities: dict[str, dict[str, str]] = {}
    for ifp in src_idents:
        data = json.loads(ifp.read_text(encoding="utf-8"))
        for old_pk, info in data.items():
            if not isinstance(info, dict):
                continue
            cname = info.get("canonical_key")
            dname = info.get("display_name")
            new_pk = keyring.project_key(cname) if cname else old_pk
            rekey_map[old_pk] = new_pk
            if dname:
                imported_identities[new_pk] = {"display_name": dname, **({"canonical_key": cname} if cname else {})}

    # Persist sanitized offline probe warnings so merge/run preserves them into PARTIAL (12)
    warn_store_path = audit_dst / "imported_warnings.PRIVATE.json"
    existing_warn_map: dict[str, list[str]] = {}
    if warn_store_path.is_file():
        try:
            loaded = json.loads(warn_store_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_warn_map = {str(k): [str(x) for x in v] for k, v in loaded.items() if isinstance(v, list)}
        except (OSError, json.JSONDecodeError):
            pass

    imported_count = 0
    replaced_count = 0
    written_dst_paths: set[Path] = set()
    for _sfp, header, body in verified_shards:
        h_ref = str(header.get("host_ref") or "host")
        h_name = str(header.get("harness") or "unknown")
        slot_key = f"m_{machine_tag}" if machine_tag else h_ref
        dst_path = shards_dst / f"imp_{slot_key}.{h_name}.shard.ndjson.gz"
        if dst_path.exists():
            replaced_count += 1
        # Rewrite with re-keyed project_key if identity mapping existed
        hasher = hashlib.sha256()
        counts = {"source": 0, "session": 0, "usage": 0, "act": 0, "agg": 0}
        tmp = dst_path.with_suffix(".tmp")
        with gzip.open(tmp, mode="wt", encoding="utf-8", compresslevel=6) as out_fh:
            out_fh.write(json.dumps(header, ensure_ascii=False, separators=(",", ":")) + "\n")
            for rec in body:
                if rec.get("type") == "session" and rec.get("project_key") in rekey_map:
                    rec = dict(rec)
                    rec["project_key"] = rekey_map[rec["project_key"]]
                rtype = rec.get("type")
                if rtype in counts:
                    counts[rtype] += 1
                line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
                hasher.update(line.encode("utf-8"))
                out_fh.write(line)
            trailer = {"type": "trailer", "counts": counts, "body_sha256": hasher.hexdigest()}
            out_fh.write(json.dumps(trailer, ensure_ascii=False, separators=(",", ":")) + "\n")
        tmp.replace(dst_path)
        written_dst_paths.add(dst_path)
        imported_count += 1

    # Update or clear identity AFTER all shards verified and written
    id_tag = machine_tag or hashlib.sha256(str(export_dir).encode()).hexdigest()[:8]
    out_id_path = ident_dst / f"imported_{id_tag}.identity.PRIVATE.json"
    if imported_identities:
        write_private_file(out_id_path, json.dumps(imported_identities, ensure_ascii=False, indent=2).encode("utf-8"))
    elif machine_tag and written_dst_paths and out_id_path.exists():
        # Re-export with --no-identity cleanly clears stale imported identity for the same machine_tag
        try:
            out_id_path.unlink()
        except OSError as exc:
            raise ShardIntegrityError("Failed to clear stale imported identity file during --no-identity re-import") from exc

    # For machine-tagged re-exports containing shards, prune stale harness shards using iterdir() (propagates PermissionError)
    pruned_count = 0
    if machine_tag and written_dst_paths:
        prefix = f"imp_m_{machine_tag}."
        try:
            existing_entries = list(shards_dst.iterdir())
        except OSError as exc:
            raise ShardIntegrityError("Failed to inspect workspace shards directory during re-import pruning") from exc
        for existing_shard in existing_entries:
            if (
                existing_shard.name.startswith(prefix)
                and existing_shard.name.endswith(".shard.ndjson.gz")
                and existing_shard not in written_dst_paths
            ):
                try:
                    existing_shard.unlink()
                    pruned_count += 1
                except OSError as exc:
                    raise ShardIntegrityError("Failed to prune stale imported shard for re-exported machine") from exc

    bundle_key = f"m_{machine_tag}" if machine_tag else hashlib.sha256(str(export_dir).encode()).hexdigest()[:10]
    if written_dst_paths:
        if probe_warnings:
            existing_warn_map[bundle_key] = list(dict.fromkeys(probe_warnings))
            write_private_file(warn_store_path, json.dumps(existing_warn_map, ensure_ascii=False, indent=2).encode("utf-8"))
        elif bundle_key in existing_warn_map:
            # Real non-empty replacement export succeeded without warnings -> clear prior warnings
            del existing_warn_map[bundle_key]
            write_private_file(warn_store_path, json.dumps(existing_warn_map, ensure_ascii=False, indent=2).encode("utf-8"))
    elif probe_warnings:
        # Shardless bundle must never erase warnings from previously retained shards; union cleanly
        merged_w = list(dict.fromkeys([*existing_warn_map.get(bundle_key, []), *probe_warnings]))
        existing_warn_map[bundle_key] = merged_w
        write_private_file(warn_store_path, json.dumps(existing_warn_map, ensure_ascii=False, indent=2).encode("utf-8"))

    return {
        "shards_imported": imported_count,
        "shards_replaced": replaced_count,
        "shards_pruned": pruned_count,
        "identities_rekeyed": len(imported_identities),
        "imported_warnings_count": len(probe_warnings),
    }


def merge_and_reconcile(workspace: Path, cfg: AiyearConfig) -> dict[str, Any]:
    """Stream all shards into canonical SQLite, dedup by event key k, normalize deltas, derive TZ, and run sanity checks."""
    shards_dir = workspace / "shards"
    ident_dir = workspace / "identity"
    canon_dir = ensure_private_dir(workspace / "canonical")
    audit_dir = ensure_private_dir(workspace / "audit")

    db_path = canon_dir / "dataset.PRIVATE.sqlite"
    if db_path.exists():
        db_path.unlink()

    con = sqlite3.connect(str(db_path))
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.executescript(
        """
        CREATE TABLE sources (
            shard_id TEXT,
            harness TEXT,
            source_id TEXT,
            bytes INTEGER,
            files_seen INTEGER,
            files_parsed INTEGER,
            parse_errors INTEGER,
            evidence_state TEXT
        );
        CREATE TABLE sessions (
            session_uid TEXT PRIMARY KEY,
            harness TEXT,
            project_key TEXT,
            source_id TEXT,
            first_t TEXT,
            last_t TEXT,
            parent_uid TEXT,
            is_subagent INTEGER,
            service_tier TEXT
        );
        CREATE TABLE usage_events (
            k TEXT PRIMARY KEY,
            dedup TEXT,
            session_uid TEXT,
            harness TEXT,
            t_utc TEXT,
            model_raw TEXT,
            tok_in INTEGER,
            tok_out INTEGER,
            cache_r INTEGER,
            cache_w INTEGER,
            reason INTEGER,
            cache_in_input INTEGER,
            reason_in_output INTEGER,
            tok_mode TEXT,
            cum INTEGER,
            counter_scope TEXT,
            service_tier TEXT,
            session_first_t TEXT,
            seq INTEGER
        );
        CREATE TABLE act_events (
            k TEXT PRIMARY KEY,
            session_uid TEXT,
            harness TEXT,
            t_utc TEXT,
            kind TEXT,
            name TEXT
        );
        """
    )

    shard_files = sorted(shards_dir.glob("*.shard.ndjson.gz")) if shards_dir.is_dir() else []
    shards_loaded = 0
    dup_usage_dropped = 0
    usage_payload_conflicts = 0
    weak_usage_events = 0
    dup_act_dropped = 0
    salt_scopes: set[str] = set()
    ephemeral_hosts: set[str] = set()
    source_warnings: list[str] = []
    # Load any preserved sanitized warnings from offline probe imports
    imp_warn_path = audit_dir / "imported_warnings.PRIVATE.json"
    if imp_warn_path.is_file():
        try:
            imp_w = json.loads(imp_warn_path.read_text(encoding="utf-8"))
            if isinstance(imp_w, dict):
                for wlist in imp_w.values():
                    if isinstance(wlist, list):
                        for wmsg in wlist:
                            if wmsg and str(wmsg) not in source_warnings:
                                source_warnings.append(str(wmsg))
        except (OSError, json.JSONDecodeError):
            pass
    codex_major_versions: set[int] = set()
    codex_minor_versions: set[tuple[int, int]] = set()
    usage_insert_order = 0

    for sfp in shard_files:
        header, body = read_verified_shard(sfp)
        shards_loaded += 1
        harness = str(header["harness"])
        shard_id = str(header["shard_id"])
        adapter_ver = str(header.get("adapter_ver", "1.0.0"))
        s_scope = str(header.get("salt_scope", "workspace"))
        salt_scopes.add(s_scope)
        if s_scope == "ephemeral":
            ephemeral_hosts.add(str(header.get("host_ref") or shard_id))

        if harness == "codex":
            parts = adapter_ver.split(".")
            try:
                major = int(parts[0])
                minor = int(parts[1]) if len(parts) > 1 else 0
            except ValueError:
                major, minor = 1, 0
            codex_major_versions.add(major)
            if major >= 2:
                codex_minor_versions.add((major, minor))
            has_legacy_cum = any(rec.get("type") == "usage" and rec.get("tok_mode") == "cumulative" for rec in body)
            if major < 2 and has_legacy_cum:
                raise ShardIntegrityError(
                    f"Legacy Codex cumulative shard ({sfp.name}, adapter_ver={adapter_ver}) cannot be merged safely; "
                    "re-collect Codex logs with aiyear >= 0.1.3 to avoid subagent double-counting."
                )

        sess_first_map: dict[str, str] = {}
        for rec in body:
            if rec.get("type") == "session":
                sid = str(rec["session_uid"])
                ft = str(rec["first_t"])
                sess_first_map[sid] = ft
                existing = con.execute("SELECT first_t, last_t, project_key FROM sessions WHERE session_uid = ?", (sid,)).fetchone()
                if existing is None:
                    con.execute(
                        "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            sid,
                            harness,
                            rec.get("project_key"),
                            rec.get("source_id"),
                            ft,
                            str(rec["last_t"]),
                            rec.get("parent_uid"),
                            1 if rec.get("is_subagent") else 0,
                            rec.get("service_tier"),
                        ),
                    )
                else:
                    new_ft = min(existing[0], ft)
                    new_lt = max(existing[1], str(rec["last_t"]))
                    new_pk = existing[2] or rec.get("project_key")
                    con.execute(
                        "UPDATE sessions SET first_t=?, last_t=?, project_key=? WHERE session_uid=?",
                        (new_ft, new_lt, new_pk, sid),
                    )
                    sess_first_map[sid] = new_ft

        for rec in body:
            rt = rec.get("type")
            if rt == "source":
                for sw in rec.get("warnings") or []:
                    if sw and str(sw) not in source_warnings:
                        source_warnings.append(str(sw))
                con.execute(
                    "INSERT INTO sources VALUES (?,?,?,?,?,?,?,?)",
                    (
                        shard_id,
                        harness,
                        str(rec["source_id"]),
                        int(rec["bytes"]),
                        int(rec["files_seen"]),
                        int(rec["files_parsed"]),
                        int(rec["parse_errors"]),
                        str(rec.get("evidence_state", "collected")),
                    ),
                )
            elif rt == "usage":
                k = str(rec["k"])
                sid = str(rec["session_uid"])
                s_ft = sess_first_map.get(sid, str(rec["t"]))
                t_val = str(rec["t"])
                seq_val = int(rec["seq"]) if rec.get("seq") is not None else usage_insert_order
                usage_insert_order += 1
                d = rec["d"]
                ti = rec.get("tok_incl") or {}
                existing = con.execute(
                    "SELECT session_first_t, t_utc, tok_in, tok_out, cache_r, cache_w, reason, cache_in_input, reason_in_output, model_raw "
                    "FROM usage_events WHERE k = ?",
                    (k,),
                ).fetchone()
                new_in = int(d.get("in", 0))
                new_out = int(d.get("out", 0))
                new_cr = int(d.get("cache_r", 0))
                new_cw = int(d.get("cache_w", 0))
                new_reason = int(d.get("reason", 0))
                new_c_in = 1 if ti.get("cache_in_input", False) else 0
                new_r_in = 1 if ti.get("reason_in_output", True) else 0
                dedup_kind = str(rec.get("dedup", "strong"))
                if existing is None:
                    if dedup_kind == "weak":
                        weak_usage_events += 1
                    con.execute(
                        "INSERT INTO usage_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            k,
                            dedup_kind,
                            sid,
                            harness,
                            t_val,
                            rec.get("model_raw"),
                            new_in,
                            new_out,
                            new_cr,
                            new_cw,
                            new_reason,
                            new_c_in,
                            new_r_in,
                            str(rec.get("tok_mode", "delta")),
                            rec.get("cum"),
                            rec.get("counter_scope"),
                            rec.get("service_tier"),
                            s_ft,
                            seq_val,
                        ),
                    )
                else:
                    dup_usage_dropped += 1
                    old_tuple = (existing[2], existing[3], existing[4], existing[5], existing[6], existing[7], existing[8])
                    new_tuple = (new_in, new_out, new_cr, new_cw, new_reason, new_c_in, new_r_in)
                    if old_tuple != new_tuple:
                        usage_payload_conflicts += 1
                        # Order-independent deterministic conflict resolution using inclusion-aware effective total
                        old_eff = _effective_usage_total(
                            existing[2], existing[3], existing[4], existing[5], existing[6], bool(existing[7]), bool(existing[8])
                        )
                        new_eff = _effective_usage_total(
                            new_in, new_out, new_cr, new_cw, new_reason, bool(new_c_in), bool(new_r_in)
                        )
                        if (new_eff, new_tuple) > (old_eff, old_tuple):
                            con.execute(
                                "UPDATE usage_events SET tok_in=?, tok_out=?, cache_r=?, cache_w=?, reason=?, "
                                "cache_in_input=?, reason_in_output=?, model_raw=? WHERE k=?",
                                (
                                    new_in,
                                    new_out,
                                    new_cr,
                                    new_cw,
                                    new_reason,
                                    new_c_in,
                                    new_r_in,
                                    rec.get("model_raw") or existing[9],
                                    k,
                                ),
                            )
                    # Fork/sibling dedup rule: deterministically attribute to earliest session & earliest timestamp
                    min_t = min(existing[1], t_val)
                    if s_ft < existing[0]:
                        con.execute(
                            "UPDATE usage_events SET session_uid=?, session_first_t=?, t_utc=?, seq=? WHERE k=?",
                            (sid, s_ft, min_t, seq_val, k),
                        )
                    elif min_t != existing[1]:
                        con.execute("UPDATE usage_events SET t_utc=? WHERE k=?", (min_t, k))
            elif rt == "act":
                k = str(rec["k"])
                try:
                    con.execute(
                        "INSERT INTO act_events VALUES (?,?,?,?,?,?)",
                        (k, str(rec["session_uid"]), harness, str(rec["t"]), str(rec["kind"]), rec.get("name")),
                    )
                except sqlite3.IntegrityError:
                    dup_act_dropped += 1

    if len(codex_major_versions) > 1 or len(codex_minor_versions) > 1:
        con.close()
        raise ShardIntegrityError(
            f"Incompatible Codex shard adapter versions detected (major={sorted(codex_major_versions)}, "
            f"v2_minor={sorted(codex_minor_versions)}); clear old Codex shards and re-collect with aiyear >= 0.1.3."
        )

    con.commit()

    # Load rows for normalization and single-TZ aggregation
    sessions_rows = [
        {
            "session_uid": r[0],
            "harness": r[1],
            "project_key": r[2],
            "first_t": r[3],
            "last_t": r[4],
            "parent_uid": r[5],
            "is_subagent": bool(r[6]),
            "service_tier": r[7],
        }
        for r in con.execute(
            "SELECT session_uid, harness, project_key, first_t, last_t, parent_uid, is_subagent, service_tier FROM sessions"
        ).fetchall()
    ]
    raw_usage = [
        {
            "k": r[0],
            "session_uid": r[1],
            "harness": r[2],
            "t_utc": r[3],
            "model_raw": r[4],
            "tok_in": r[5],
            "tok_out": r[6],
            "cache_r": r[7],
            "cache_w": r[8],
            "reason": r[9],
            "cache_in_input": bool(r[10]),
            "reason_in_output": bool(r[11]),
            "tok_mode": r[12],
            "cum": r[13],
            "counter_scope": r[14],
            "service_tier": r[15],
            "seq": r[16],
        }
        for r in con.execute(
            "SELECT k, session_uid, harness, t_utc, model_raw, tok_in, tok_out, cache_r, cache_w, reason, "
            "cache_in_input, reason_in_output, tok_mode, cum, counter_scope, service_tier, seq FROM usage_events "
            "ORDER BY rowid"
        ).fetchall()
    ]
    act_rows = [
        {"k": r[0], "session_uid": r[1], "harness": r[2], "t_utc": r[3], "kind": r[4], "name": r[5]}
        for r in con.execute("SELECT k, session_uid, harness, t_utc, kind, name FROM act_events").fetchall()
    ]
    source_rows = [
        {
            "shard_id": r[0],
            "harness": r[1],
            "source_id": r[2],
            "bytes": r[3],
            "files_seen": r[4],
            "files_parsed": r[5],
            "parse_errors": r[6],
            "evidence_state": r[7],
        }
        for r in con.execute("SELECT * FROM sources").fetchall()
    ]
    con.close()

    # Physical bytes invariant check
    total_source_bytes = sum(s["bytes"] for s in source_rows)
    if total_source_bytes > MAX_SANE_BYTES:
        raise SanityInvariantError(f"Physical source bytes exceeded 5TB sanity limit: {total_source_bytes}")

    # Single-core cumulative -> delta conversion
    norm_usage, counter_anomalies = normalize_usage_stream(raw_usage)

    # Single-TZ clipping and calendar derivation
    tz = load_zoneinfo(cfg.timezone)
    in_year_sessions_list = [s for s in sessions_rows if to_local_dt(s["first_t"], tz).year == cfg.year]
    in_year_usage_list = [u for u in norm_usage if to_local_dt(u.t_utc, tz).year == cfg.year]
    in_year_acts = [a for a in act_rows if to_local_dt(a["t_utc"], tz).year == cfg.year]

    cal = derive_calendar_series(
        year=cfg.year,
        tz_name=cfg.timezone,
        sessions=in_year_sessions_list,
        usage_events=in_year_usage_list,
    )

    # Arithmetic invariants: monthly == weekday == daily == total
    if sum(m["sessions"] for m in cal["monthly"]) != cal["in_year_sessions"]:
        raise SanityInvariantError("Monthly session sum mismatch against canonical annual sessions.")
    if sum(w["sessions"] for w in cal["weekdays"]) != cal["in_year_sessions"]:
        raise SanityInvariantError("Weekday session sum mismatch against canonical annual sessions.")
    if sum(m["tokens"] for m in cal["monthly"]) != cal["in_year_tokens"]:
        raise SanityInvariantError("Monthly token sum mismatch against canonical annual tokens.")
    if sum(w["tokens"] for w in cal["weekdays"]) != cal["in_year_tokens"]:
        raise SanityInvariantError("Weekday token sum mismatch against canonical annual tokens.")

    # Load private identity labels + optional user projects.toml overrides
    identity_labels: dict[str, str] = {}
    if ident_dir.is_dir():
        for ifp in sorted(ident_dir.glob("*.identity.PRIVATE.json")):
            try:
                data = json.loads(ifp.read_text(encoding="utf-8"))
                for pk, info in data.items():
                    if isinstance(info, dict) and info.get("display_name"):
                        identity_labels[pk] = str(info["display_name"])
            except (OSError, json.JSONDecodeError):
                continue
    proj_overrides = load_projects_overrides(workspace)

    # Aggregate harnesses, models, skills, tools, projects, speed modes
    sess_by_id = {s["session_uid"]: s for s in in_year_sessions_list}

    def _new_harness_stat() -> dict[str, int]:
        return {
            "sessions": 0,
            "main_sessions": 0,
            "subagent_sessions": 0,
            "tokens": 0,
            "events": 0,
            "tokens_input": 0,
            "tokens_cached": 0,
            "tokens_output": 0,
            "tokens_reasoning": 0,
        }

    def _new_proj_stat() -> dict[str, Any]:
        return {"sessions": 0, "tokens": 0, "events": 0, "days": set(), "harnesses": set(), "models": set()}

    def _local_day(utc_iso: str) -> str:
        return to_local_dt(utc_iso, tz).date().isoformat()

    harness_stats: dict[str, dict[str, int]] = {}
    earliest_by_harness: dict[str, str] = {}
    longest_session_sec = 0
    for s in in_year_sessions_list:
        h = s["harness"]
        st = harness_stats.setdefault(h, _new_harness_stat())
        st["sessions"] += 1
        s_day = _local_day(str(s["first_t"]))
        if h not in earliest_by_harness or s_day < earliest_by_harness[h]:
            earliest_by_harness[h] = s_day
        if s["is_subagent"]:
            st["subagent_sessions"] += 1
        else:
            st["main_sessions"] += 1
        try:
            dur = int((parse_utc(str(s["last_t"])) - parse_utc(str(s["first_t"]))).total_seconds())
        except (TypeError, ValueError):
            dur = 0
        if dur > longest_session_sec:
            longest_session_sec = dur

    model_stats: dict[str, dict[str, Any]] = {}
    proj_stats: dict[str, dict[str, Any]] = {}
    session_tokens: dict[str, int] = {}
    total_input = 0
    total_cached = 0
    total_output = 0
    total_reason = 0
    speed_counts = {"fast": 0, "ultrafast": 0, "priority": 0}
    speed_sessions: dict[str, set[str]] = {k: set() for k in speed_counts}

    for s in in_year_sessions_list:
        if s.get("service_tier") in speed_sessions:
            speed_sessions[str(s["service_tier"])].add(s["session_uid"])
        pk = s.get("project_key")
        if pk:
            ov = proj_overrides.get(pk, {})
            if ov.get("hide"):
                continue
            target_pk = str(ov.get("merge_into") or pk)
            ps = proj_stats.setdefault(target_pk, _new_proj_stat())
            ps["sessions"] += 1
            ps["days"].add(_local_day(str(s["first_t"])))
            ps["harnesses"].add(s["harness"])

    for u in in_year_usage_list:
        hs = harness_stats.setdefault(u.harness, _new_harness_stat())
        hs["tokens"] += u.total
        hs["events"] += 1
        u_day = _local_day(u.t_utc)
        if u.harness not in earliest_by_harness or u_day < earliest_by_harness[u.harness]:
            earliest_by_harness[u.harness] = u_day

        mkey = u.model_raw or "unknown"
        ms = model_stats.setdefault(mkey, {"tokens": 0, "events": 0, "sessions": set()})
        ms["tokens"] += u.total
        ms["events"] += 1
        ms["sessions"].add(u.session_uid)

        eff_input = u.tok_in if u.cache_in_input else (u.tok_in + u.cache_r + u.cache_w)
        total_input += eff_input
        total_cached += u.cache_r
        total_output += u.tok_out
        total_reason += u.reason
        hs["tokens_input"] += eff_input
        hs["tokens_cached"] += u.cache_r
        hs["tokens_output"] += u.tok_out
        hs["tokens_reasoning"] += u.reason
        session_tokens[u.session_uid] = session_tokens.get(u.session_uid, 0) + u.total

        if u.service_tier in speed_counts:
            speed_counts[u.service_tier] += 1
            speed_sessions[u.service_tier].add(u.session_uid)

        s_info = sess_by_id.get(u.session_uid)
        if s_info and s_info.get("project_key"):
            pk = s_info["project_key"]
            ov = proj_overrides.get(pk, {})
            if not ov.get("hide"):
                target_pk = str(ov.get("merge_into") or pk)
                ps = proj_stats.setdefault(target_pk, _new_proj_stat())
                ps["tokens"] += u.total
                ps["events"] += 1
                ps["days"].add(_local_day(u.t_utc))
                ps["harnesses"].add(u.harness)
                if u.model_raw:
                    ps["models"].add(u.model_raw)

    skill_counts: dict[str, int] = {}
    skill_sessions: dict[str, set[str]] = {}
    tool_counts: dict[str, int] = {}
    for a in in_year_acts:
        kind = a["kind"]
        name = a.get("name")
        if kind == "skill" and name:
            skill_counts[name] = skill_counts.get(name, 0) + 1
            skill_sessions.setdefault(name, set()).add(a["session_uid"])
        elif kind == "tool" and name:
            tool_counts[name] = tool_counts.get(name, 0) + 1
        elif kind == "fast_mode" and name in speed_counts:
            speed_counts[name] += 1
            speed_sessions[name].add(a["session_uid"])

    local_tokens_by_harness = {h: st["tokens"] for h, st in harness_stats.items()}
    hero_reconciled = reconcile_hero_tokens(
        local_by_harness=local_tokens_by_harness,
        official_snapshots=cfg.official,
    )

    # Monthly 3x spike warning detection
    nonzero_months = [m["sessions"] for m in cal["monthly"] if m["sessions"] > 0]
    warnings: list[str] = []
    if len(nonzero_months) >= 4:
        med = sorted(nonzero_months)[len(nonzero_months) // 2]
        if med > 0:
            for m in cal["monthly"]:
                if m["sessions"] >= med * 3:
                    warnings.append(f"monthly_spike: month {m['label']} ({m['sessions']} sessions >= 3x median {med})")
    if ("ephemeral" in salt_scopes and len(salt_scopes) > 1) or len(ephemeral_hosts) > 1:
        warnings.append("mixed_salt_scopes: offline ephemeral shards merged; cross-host dedup may be partial")
    if usage_payload_conflicts > 0:
        warnings.append(f"usage_payload_conflicts: {usage_payload_conflicts} duplicate event(s) resolved by max-snapshot")
    if weak_usage_events > 0:
        warnings.append(f"weak_dedup_events: {weak_usage_events} usage event(s) lacked native IDs and used fallback keys")

    # Sort collections
    harnesses_ranked = sorted(
        [{"harness": h, **st} for h, st in harness_stats.items()],
        key=lambda x: (-x["sessions"], -x["tokens"], x["harness"]),
    )
    models_ranked = sorted(
        [{"model_raw": m, "tokens": st["tokens"], "events": st["events"], "sessions": len(st["sessions"])} for m, st in model_stats.items()],
        key=lambda x: (-x["tokens"], -x["events"], x["model_raw"]),
    )
    skills_ranked = sorted(
        [{"name": k, "count": v, "sessions": len(skill_sessions.get(k, ()))} for k, v in skill_counts.items()],
        key=lambda x: (-x["count"], x["name"]),
    )
    tools_ranked = sorted(
        [{"name": k, "count": v} for k, v in tool_counts.items()],
        key=lambda x: (-x["count"], x["name"]),
    )

    projects_ranked = []
    for pk, st in sorted(proj_stats.items(), key=lambda kv: (-kv[1]["sessions"], -kv[1]["tokens"], kv[0])):
        ov = proj_overrides.get(pk, {})
        real_name = str(ov.get("name") or identity_labels.get(pk) or f"project-{pk[-4:]}")
        projects_ranked.append(
            {
                "project_key": pk,
                "display_name": real_name,
                "sessions": st["sessions"],
                "tokens": st["tokens"],
                "events": st["events"],
                "active_days": len(st["days"]),
                "harness_count": len(st["harnesses"]),
                "model_count": len(st["models"]),
            }
        )

    cache_hit_pct = round((total_cached / total_input) * 100.0, 1) if total_input > 0 else None
    try:
        as_of_month = int(str(cal["as_of"]).split("-")[1])
    except (IndexError, ValueError):
        as_of_month = 12
    unobserved_months = [
        str(m["label"])
        for m in cal["monthly"]
        if int(m["month"]) <= as_of_month and int(m["sessions"]) == 0 and int(m["tokens"]) == 0
    ]

    canonical = {
        "schema_version": "aiyear.canonical/1.0",
        "year": cfg.year,
        "timezone": cfg.timezone,
        "as_of": cal["as_of"],
        "profile": {
            "display_name": cfg.profile.display_name,
            "handle": cfg.profile.handle,
            "tagline": cfg.profile.tagline,
        },
        "hero": hero_reconciled,
        "summary": {
            "sessions": cal["in_year_sessions"],
            "main_sessions": sum(h["main_sessions"] for h in harnesses_ranked),
            "subagent_sessions": sum(h["subagent_sessions"] for h in harnesses_ranked),
            "tokens_measured": cal["in_year_tokens"],
            "tokens_input": total_input,
            "tokens_cached": total_cached,
            "tokens_output": total_output,
            "tokens_reasoning": total_reason,
            # Remainder that makes input + output + other == tokens_measured exactly
            # (reasoning tokens reported outside output, per provider inclusion semantics).
            "tokens_other": cal["in_year_tokens"] - total_input - total_output,
            "cache_hit_pct": cache_hit_pct,
            "events": cal["in_year_events"],
            "active_days": cal["active_days"],
            "longest_streak": cal["longest_streak"],
            "current_streak": cal["current_streak"],
            "observed_harnesses": len(harnesses_ranked),
            "total_projects": len(projects_ranked),
        },
        "daily": cal["daily"],
        "monthly": cal["monthly"],
        "weekdays": cal["weekdays"],
        "hourly": cal["hourly"],
        "harnesses": harnesses_ranked,
        "models": models_ranked,
        "skills": skills_ranked,
        "tools": tools_ranked,
        "projects": projects_ranked,
        "speed_modes": speed_counts,
        "speed_modes_sessions": {k: len(v) for k, v in speed_sessions.items()},
        "records": {
            "peak_session_tokens": max(session_tokens.values(), default=0),
            "longest_session_sec": max(0, longest_session_sec),
        },
        "coverage": {
            "shards_loaded": shards_loaded,
            "sources_bytes": total_source_bytes,
            "files_seen": sum(s["files_seen"] for s in source_rows),
            "files_parsed": sum(s["files_parsed"] for s in source_rows),
            "parse_errors": sum(s["parse_errors"] for s in source_rows),
            "dup_usage_dropped": dup_usage_dropped,
            "usage_payload_conflicts": usage_payload_conflicts,
            "weak_usage_events": weak_usage_events,
            "dup_act_dropped": dup_act_dropped,
            "bucket_15m_count": cal["bucket_15m_count"],
            "earliest_observed_by_harness": dict(sorted(earliest_by_harness.items())),
            "unobserved_months": unobserved_months,
            "sources": source_rows,
            "source_warnings": source_warnings,
        },
        "anomalies": counter_anomalies,
        "warnings": [*source_warnings, *warnings],
    }

    write_private_file(
        canon_dir / "canonical.PRIVATE.json",
        json.dumps(canonical, ensure_ascii=False, indent=2).encode("utf-8"),
    )

    reconciliation = {
        "year": cfg.year,
        "timezone": cfg.timezone,
        "shards_loaded": shards_loaded,
        "sources": source_rows,
        "sources_bytes_total": total_source_bytes,
        "dup_usage_dropped": dup_usage_dropped,
        "usage_payload_conflicts": usage_payload_conflicts,
        "weak_usage_events": weak_usage_events,
        "dup_act_dropped": dup_act_dropped,
        "counter_anomalies": counter_anomalies,
        "hero_reconciliation": hero_reconciled,
        "warnings": warnings,
    }
    write_private_file(
        audit_dir / "reconciliation.PRIVATE.json",
        json.dumps(reconciliation, ensure_ascii=False, indent=2).encode("utf-8"),
    )

    return canonical
