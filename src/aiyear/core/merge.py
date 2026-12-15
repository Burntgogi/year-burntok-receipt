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


def import_offline_bundle(
    export_dir: Path,
    *,
    workspace: Path,
    keyring: KeyRing,
) -> dict[str, Any]:
    """Import offline shards and optional identity files, re-keying canonical project keys into workspace HMAC."""
    shards_dst = ensure_private_dir(workspace / "shards")
    ident_dst = ensure_private_dir(workspace / "identity")

    src_shards = list((export_dir / "shards").glob("*.shard.ndjson.gz")) if (export_dir / "shards").is_dir() else list(export_dir.glob("*.shard.ndjson.gz"))
    src_idents = list((export_dir / "identity").glob("*.identity.PRIVATE.json")) if (export_dir / "identity").is_dir() else list(export_dir.glob("*.identity.PRIVATE.json"))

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

    if imported_identities:
        out_id_path = ident_dst / f"imported_{hashlib.sha256(str(export_dir).encode()).hexdigest()[:8]}.identity.PRIVATE.json"
        write_private_file(out_id_path, json.dumps(imported_identities, ensure_ascii=False, indent=2).encode("utf-8"))

    imported_count = 0
    for sfp in src_shards:
        header, body = read_verified_shard(sfp)
        dst_path = shards_dst / f"imp_{sfp.name}"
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
        imported_count += 1

    return {"shards_imported": imported_count, "identities_rekeyed": len(imported_identities)}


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
    dup_act_dropped = 0
    salt_scopes: set[str] = set()
    source_warnings: list[str] = []
    codex_major_versions: set[int] = set()
    usage_insert_order = 0

    for sfp in shard_files:
        header, body = read_verified_shard(sfp)
        shards_loaded += 1
        harness = str(header["harness"])
        shard_id = str(header["shard_id"])
        adapter_ver = str(header.get("adapter_ver", "1.0.0"))
        salt_scopes.add(str(header.get("salt_scope", "workspace")))

        if harness == "codex":
            try:
                major = int(adapter_ver.split(".", 1)[0])
            except ValueError:
                major = 1
            codex_major_versions.add(major)
            has_legacy_cum = any(rec.get("type") == "usage" and rec.get("tok_mode") == "cumulative" for rec in body)
            if major < 2 and has_legacy_cum:
                raise ShardIntegrityError(
                    f"Legacy Codex cumulative shard ({sfp.name}, adapter_ver={adapter_ver}) cannot be merged safely; "
                    "re-collect Codex logs with aiyear >= 0.1.1 to avoid subagent double-counting."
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
                existing = con.execute("SELECT session_first_t, t_utc FROM usage_events WHERE k = ?", (k,)).fetchone()
                if existing is None:
                    con.execute(
                        "INSERT INTO usage_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            k,
                            str(rec.get("dedup", "strong")),
                            sid,
                            harness,
                            t_val,
                            rec.get("model_raw"),
                            int(d.get("in", 0)),
                            int(d.get("out", 0)),
                            int(d.get("cache_r", 0)),
                            int(d.get("cache_w", 0)),
                            int(d.get("reason", 0)),
                            1 if ti.get("cache_in_input", False) else 0,
                            1 if ti.get("reason_in_output", True) else 0,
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

    if len(codex_major_versions) > 1:
        con.close()
        raise ShardIntegrityError(
            f"Mixed Codex shard adapter versions detected ({sorted(codex_major_versions)}); "
            "clear old Codex shards and re-collect with aiyear >= 0.1.1."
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
    if "ephemeral" in salt_scopes and len(salt_scopes) > 1:
        warnings.append("mixed_salt_scopes: offline ephemeral shards merged; cross-host dedup may be partial")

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
