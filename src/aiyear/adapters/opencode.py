"""T0 Built-in Adapter: OpenCode (~/.local/share/opencode/opencode.db via WAL Online Backup + legacy JSON)."""

from __future__ import annotations

import json
from pathlib import Path

from aiyear.adapters.base import (
    AdapterCapabilities,
    AdapterResult,
    IdentityCollector,
    ShardWriter,
    in_buffered_year_window,
    parse_iso_to_utc_str,
)
from aiyear.core.projects import attribute_project, canonicalize_path_str
from aiyear.crypto import KeyRing
from aiyear.discover import is_forbidden_discovery_path, safe_walk_files
from aiyear.snapshot import SnapshotError, safe_sqlite_snapshot


class OpenCodeAdapter:
    harness = "opencode"
    adapter_ver = "1.0.0"
    origin = "builtin"
    capabilities = AdapterCapabilities(tokens=True, models=True, skills=True, tools=True, projects=True)

    def collect(
        self,
        roots: list[Path],
        *,
        year: int,
        host_ref: str,
        keyring: KeyRing,
        writer: ShardWriter,
        identity: IdentityCollector,
        seen_realpaths: set[str],
    ) -> AdapterResult:
        db_files: list[Path] = []
        legacy_json_files: list[Path] = []

        for root in roots:
            if is_forbidden_discovery_path(root):
                continue
            if root.is_symlink() or (hasattr(root, "is_junction") and root.is_junction()):
                continue
            if root.is_file() and root.suffix in (".db", ".sqlite", ".sqlite3"):
                db_files.append(root)
            elif root.is_dir():
                for name in ("opencode.db", "opencode.sqlite"):
                    cand = root / name
                    if cand.exists() and not cand.is_symlink() and not is_forbidden_discovery_path(cand):
                        db_files.append(cand)
                storage_msg = root / "storage" / "message"
                if storage_msg.is_dir() and not storage_msg.is_symlink() and not is_forbidden_discovery_path(storage_msg):
                    legacy_json_files.extend(safe_walk_files(storage_msg, lambda fp: fp.suffix.lower() == ".json"))

        dedup_dbs: list[Path] = []
        dedup_jsons: list[Path] = []
        total_bytes = 0

        for fp in db_files:
            canon = (canonicalize_path_str(str(fp.resolve())) or str(fp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            dedup_dbs.append(fp)
            try:
                total_bytes += fp.stat().st_size  # Counted ONCE per shared SQLite file, never per session
            except OSError:
                pass

        for fp in legacy_json_files:
            canon = (canonicalize_path_str(str(fp.resolve())) or str(fp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            dedup_jsons.append(fp)
            try:
                total_bytes += fp.stat().st_size
            except OSError:
                pass

        files_seen = len(dedup_dbs) + len(dedup_jsons)
        res = AdapterResult(
            harness=self.harness,
            adapter_ver=self.adapter_ver,
            origin=self.origin,
            evidence_state="configured" if files_seen else "installed",
            files_seen=files_seen,
            sources_bytes=total_bytes,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for db_path in dedup_dbs:
            try:
                with safe_sqlite_snapshot(db_path) as con:
                    tables = {
                        r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    proj_worktree: dict[str, str] = {}
                    if "project" in tables:
                        cols = {r[1] for r in con.execute("PRAGMA table_info(project)").fetchall()}
                        if "id" in cols and "worktree" in cols:
                            for pid, wt in con.execute("SELECT id, worktree FROM project").fetchall():
                                if pid and wt:
                                    proj_worktree[str(pid)] = str(wt)

                    sess_table = "session_v2" if "session_v2" in tables else ("session" if "session" in tables else None)
                    msg_table = (
                        "session_message"
                        if "session_message" in tables
                        else ("message" if "message" in tables else None)
                    )
                    part_table = (
                        "session_part"
                        if "session_part" in tables
                        else ("part" if "part" in tables else None)
                    )

                    sess_map: dict[str, tuple[str, str | None]] = {}
                    if sess_table:
                        scols = {r[1] for r in con.execute(f"PRAGMA table_info({sess_table})").fetchall()}
                        sel_parent = "parent_id" if "parent_id" in scols else "NULL"
                        sel_dir = "directory" if "directory" in scols else ("path" if "path" in scols else "NULL")
                        sel_proj = "project_id" if "project_id" in scols else "NULL"
                        sel_created = "time_created" if "time_created" in scols else "NULL"
                        sel_updated = "time_updated" if "time_updated" in scols else "NULL"
                        query = (
                            f"SELECT id, {sel_parent}, {sel_dir}, {sel_proj}, {sel_created}, {sel_updated} "
                            f"FROM {sess_table}"
                        )
                        for row in con.execute(query).fetchall():
                            raw_sid, parent_id, sdir, pid, tc, tu = row
                            if not raw_sid:
                                continue
                            t1 = parse_iso_to_utc_str(tc) or parse_iso_to_utc_str(tu)
                            t2 = parse_iso_to_utc_str(tu) or t1
                            if not t1 or not t2:
                                continue
                            if not (in_buffered_year_window(t1, year) or in_buffered_year_window(t2, year)):
                                continue
                            cwd = str(sdir) if sdir else proj_worktree.get(str(pid) if pid else "")
                            sid = keyring.session_uid(self.harness, str(raw_sid))
                            p_uid = keyring.session_uid(self.harness, str(parent_id)) if parent_id else None
                            pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
                            identity.record(pkey, pname, ckey)
                            writer.write_session(
                                session_uid=sid,
                                project_key=pkey,
                                source_id=source_id,
                                first_t=min(t1, t2),
                                last_t=max(t1, t2),
                                parent_uid=p_uid,
                                is_subagent=bool(parent_id),
                            )
                            sess_map[str(raw_sid)] = (sid, min(t1, t2))
                            res.sessions += 1
                            observed = True

                    if msg_table:
                        mcols = {r[1] for r in con.execute(f"PRAGMA table_info({msg_table})").fetchall()}
                        if {"id", "session_id", "data"}.issubset(mcols):
                            sel_tc = "time_created" if "time_created" in mcols else "NULL"
                            for mid, rsid, data_raw, tc in con.execute(
                                f"SELECT id, session_id, data, {sel_tc} FROM {msg_table}"
                            ).fetchall():
                                if not data_raw:
                                    continue
                                try:
                                    data = json.loads(data_raw) if isinstance(data_raw, str) else {}
                                except json.JSONDecodeError:
                                    res.parse_errors += 1
                                    continue
                                if not isinstance(data, dict):
                                    continue
                                time_obj = data.get("time") if isinstance(data.get("time"), dict) else {}
                                ts = (
                                    parse_iso_to_utc_str(time_obj.get("created"))
                                    or parse_iso_to_utc_str(tc)
                                    or parse_iso_to_utc_str(time_obj.get("completed"))
                                )
                                if not ts or not in_buffered_year_window(ts, year):
                                    continue

                                raw_sid = str(rsid or "")
                                if raw_sid not in sess_map:
                                    sid = keyring.session_uid(self.harness, raw_sid or f"orphan:{mid}")
                                    writer.write_session(
                                        session_uid=sid,
                                        project_key=None,
                                        source_id=source_id,
                                        first_t=ts,
                                        last_t=ts,
                                    )
                                    sess_map[raw_sid] = (sid, ts)
                                    res.sessions += 1
                                else:
                                    sid = sess_map[raw_sid][0]

                                observed = True
                                tokens = data.get("tokens")
                                model_obj = data.get("model")
                                model_raw = None
                                if isinstance(model_obj, dict):
                                    model_raw = model_obj.get("id") or model_obj.get("modelID")
                                elif isinstance(model_obj, str):
                                    model_raw = model_obj
                                elif data.get("modelID"):
                                    model_raw = str(data["modelID"])

                                if isinstance(tokens, dict):
                                    cache_obj = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
                                    t_in = int(tokens.get("input") or 0)
                                    t_out = int(tokens.get("output") or 0)
                                    t_reason = int(tokens.get("reasoning") or 0)
                                    t_cr = int(cache_obj.get("read") or 0)
                                    t_cw = int(cache_obj.get("write") or 0)
                                    if t_in + t_out + t_reason + t_cr + t_cw > 0:
                                        writer.write_usage(
                                            k=keyring.event_key(self.harness, str(mid)),
                                            dedup="strong",
                                            session_uid=sid,
                                            t=ts,
                                            model_raw=str(model_raw) if model_raw else None,
                                            tok_in=t_in,
                                            tok_out=t_out,
                                            cache_r=t_cr,
                                            cache_w=t_cw,
                                            reason=t_reason,
                                            cache_in_input=False,
                                            reason_in_output=False,
                                            tok_mode="delta",
                                        )
                                        res.usage_events += 1

                    if part_table:
                        pcols = {r[1] for r in con.execute(f"PRAGMA table_info({part_table})").fetchall()}
                        if {"session_id", "type", "data"}.issubset(pcols):
                            sel_tc = "time_created" if "time_created" in pcols else "NULL"
                            sel_cid = "call_id" if "call_id" in pcols else "rowid"
                            for rsid, ptype, cid, tc, data_raw in con.execute(
                                f"SELECT session_id, type, {sel_cid}, {sel_tc}, data FROM {part_table} WHERE type = 'tool'"
                            ).fetchall():
                                ts = parse_iso_to_utc_str(tc)
                                if not ts or not in_buffered_year_window(ts, year):
                                    continue
                                raw_sid = str(rsid or "")
                                if raw_sid not in sess_map:
                                    continue
                                try:
                                    pdata = json.loads(data_raw) if isinstance(data_raw, str) else {}
                                except json.JSONDecodeError:
                                    continue
                                tname = str(pdata.get("tool") or pdata.get("name") or "").strip() if isinstance(pdata, dict) else ""
                                if tname:
                                    writer.write_act(
                                        k=keyring.act_key(self.harness, f"{raw_sid}:{cid}:{tname}"),
                                        session_uid=sess_map[raw_sid][0],
                                        t=ts,
                                        kind="skill" if tname.lower() == "skill" else "tool",
                                        name=tname,
                                    )
                                    res.act_events += 1
                res.files_parsed += 1
            except SnapshotError:
                res.parse_errors += 1
                res.warnings.append("opencode_snapshot_error: failed to snapshot OpenCode SQLite database safely")

        # Legacy OpenCode JSON storage support
        legacy_sessions: set[str] = set()
        for jfp in dedup_jsons:
            try:
                data = json.loads(jfp.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                res.parse_errors += 1
                continue
            res.files_parsed += 1
            if not isinstance(data, dict):
                continue
            time_obj = data.get("time") if isinstance(data.get("time"), dict) else {}
            ts = parse_iso_to_utc_str(time_obj.get("created")) or parse_iso_to_utc_str(time_obj.get("completed"))
            if not ts or not in_buffered_year_window(ts, year):
                continue
            raw_sid = str(data.get("sessionID") or jfp.parent.name)
            sid = keyring.session_uid(self.harness, raw_sid)
            if raw_sid not in legacy_sessions:
                legacy_sessions.add(raw_sid)
                cwd = None
                path_obj = data.get("path")
                if isinstance(path_obj, dict):
                    cwd = path_obj.get("cwd") or path_obj.get("root")
                pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
                identity.record(pkey, pname, ckey)
                writer.write_session(
                    session_uid=sid,
                    project_key=pkey,
                    source_id=source_id,
                    first_t=ts,
                    last_t=ts,
                )
                res.sessions += 1
            observed = True
            tokens = data.get("tokens")
            if isinstance(tokens, dict):
                cache_obj = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
                t_in = int(tokens.get("input") or 0)
                t_out = int(tokens.get("output") or 0)
                t_reason = int(tokens.get("reasoning") or 0)
                t_cr = int(cache_obj.get("read") or 0)
                t_cw = int(cache_obj.get("write") or 0)
                if t_in + t_out + t_reason + t_cr + t_cw > 0:
                    writer.write_usage(
                        k=keyring.event_key(self.harness, str(data.get("id") or jfp.stem)),
                        dedup="strong",
                        session_uid=sid,
                        t=ts,
                        model_raw=str(data.get("modelID")) if data.get("modelID") else None,
                        tok_in=t_in,
                        tok_out=t_out,
                        cache_r=t_cr,
                        cache_w=t_cw,
                        reason=t_reason,
                        cache_in_input=False,
                        reason_in_output=False,
                        tok_mode="delta",
                    )
                    res.usage_events += 1

        if observed:
            res.evidence_state = "collected"
        writer.write_source(
            source_id=source_id,
            bytes_total=total_bytes,
            files_seen=res.files_seen,
            files_parsed=res.files_parsed,
            parse_errors=res.parse_errors,
            evidence_state=res.evidence_state,
            warnings=res.warnings,
        )
        return res
