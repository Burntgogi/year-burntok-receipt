"""T0 Built-in Adapter: Antigravity (conversations/*.db via WAL Online Backup + brain/* metadata).

Token/model parsing from undocumented protobuf blobs is intentionally deferred (`tokens=False`)
until a verified field contract and per-turn timestamp mapping exist, preventing over-counting.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from aiyear.adapters.base import (
    AdapterCapabilities,
    AdapterResult,
    IdentityCollector,
    ShardWriter,
    in_buffered_year_window,
    parse_iso_to_utc_str,
)
from aiyear.core.projects import canonicalize_path_str
from aiyear.crypto import KeyRing
from aiyear.discover import is_forbidden_discovery_path, safe_walk_files
from aiyear.snapshot import SnapshotError, safe_sqlite_snapshot


def _iter_pb_fields(buf: bytes):
    """Minimal safe protobuf wire reader (varint & length-delimited only; never raises)."""
    i, n = 0, len(buf)
    while i < n:
        k = shift = 0
        while i < n and shift < 64:
            b = buf[i]
            i += 1
            k |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        else:
            return
        fn, wt = k >> 3, k & 7
        if fn <= 0:
            return
        if wt == 0:
            v = shift = 0
            while i < n and shift < 64:
                b = buf[i]
                i += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            else:
                return
            yield fn, wt, v
        elif wt == 2:
            ln = shift = 0
            while i < n and shift < 64:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            else:
                return
            if ln < 0 or i + ln > n:
                return
            yield fn, wt, buf[i : i + ln]
            i += ln
        elif wt == 1:
            if i + 8 > n:
                return
            i += 8
        elif wt == 5:
            if i + 4 > n:
                return
            i += 4
        else:
            return


def _extract_step_epoch(blob: bytes) -> int | None:
    """Extract plausible epoch seconds from steps.metadata protobuf `f1.f1`."""
    for fn, wt, val in _iter_pb_fields(blob):
        if fn == 1 and wt == 2 and isinstance(val, bytes):
            for sfn, swt, sval in _iter_pb_fields(val):
                if sfn == 1 and swt == 0 and isinstance(sval, int):
                    if 1_420_070_400 <= sval <= 4_102_444_800:  # 2015..2100 UTC
                        return sval
    return None


def _inspect_conversation_db(db_path: Path) -> tuple[str, str | None, str | None, bool] | None:
    """Read cascade_id and internal step timestamps via WAL-safe SQLite snapshot.

    Returns `(cascade_id, first_t, last_t, used_internal_ts)` or `None` if not an Antigravity conversation DB.
    """
    cascade_id = db_path.stem
    ts_list: list[str] = []

    with safe_sqlite_snapshot(db_path) as con:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        valid_agy = False
        if "trajectory_meta" in tables:
            cols = {r[1] for r in con.execute("PRAGMA table_info(trajectory_meta)").fetchall()}
            if "cascade_id" in cols:
                valid_agy = True
                row = con.execute("SELECT cascade_id FROM trajectory_meta WHERE cascade_id IS NOT NULL LIMIT 1").fetchone()
                if row and row[0]:
                    cascade_id = str(row[0]).strip()
            for tcol in ("created_at", "updated_at", "timestamp"):
                if tcol in cols:
                    for (val,) in con.execute(f"SELECT {tcol} FROM trajectory_meta WHERE {tcol} IS NOT NULL LIMIT 4").fetchall():
                        parsed = parse_iso_to_utc_str(val)
                        if parsed:
                            ts_list.append(parsed)
        if "gen_metadata" in tables:
            cols = {r[1] for r in con.execute("PRAGMA table_info(gen_metadata)").fetchall()}
            if "data" in cols:
                valid_agy = True
        if "steps" in tables:
            cols = {r[1] for r in con.execute("PRAGMA table_info(steps)").fetchall()}
            if "metadata" in cols:
                valid_agy = True
                for (blob,) in con.execute("SELECT metadata FROM steps WHERE metadata IS NOT NULL").fetchall():
                    if isinstance(blob, (bytes, bytearray)):
                        ep = _extract_step_epoch(bytes(blob))
                        if ep is not None:
                            ts_list.append(datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        if not valid_agy:
            return None

    if ts_list:
        return cascade_id, min(ts_list), max(ts_list), True
    return cascade_id, None, None, False


class AntigravityAdapter:
    harness = "antigravity"
    adapter_ver = "1.1.0"
    origin = "builtin"
    capabilities = AdapterCapabilities(tokens=False, models=False, skills=False, tools=False, projects=False)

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
        brain_dirs: list[Path] = []

        for root in roots:
            if is_forbidden_discovery_path(root):
                continue
            if root.is_symlink() or (hasattr(root, "is_junction") and root.is_junction()):
                continue
            if root.is_file() and root.suffix.lower() == ".db":
                if root.name.lower() != "conversation_summaries.db":
                    db_files.append(root)
                continue
            if not root.is_dir():
                continue

            # Collect conversation SQLite DBs strictly from conversations/ directories (never arbitrary unrelated .db files)
            if root.name.lower() == "conversations":
                conv_roots = [root]
            else:
                conv_roots = [c for c in (root / "conversations",) if c.is_dir() and not c.is_symlink() and not is_forbidden_discovery_path(c)]
            found_dbs: list[Path] = []
            for cr in conv_roots:
                found_dbs.extend(
                    safe_walk_files(cr, lambda fp: fp.suffix.lower() == ".db" and fp.name.lower() != "conversation_summaries.db")
                )
            db_files.extend(found_dbs)

            # Collect brain/<cascade_id> metadata directories strictly under brain/
            brain_candidates: list[Path] = []
            if root.name.lower() == "brain":
                brain_candidates.append(root)
            elif (root / "brain").is_dir() and not is_forbidden_discovery_path(root / "brain"):
                brain_candidates.append(root / "brain")

            for bdir in brain_candidates:
                if bdir.is_symlink() or (hasattr(bdir, "is_junction") and bdir.is_junction()):
                    continue
                try:
                    for child in sorted(bdir.iterdir()):
                        if child.name.startswith("."):
                            continue
                        if child.is_symlink() or (hasattr(child, "is_junction") and child.is_junction()):
                            continue
                        if child.is_dir() and not is_forbidden_discovery_path(child):
                            brain_dirs.append(child)
                except OSError:
                    continue

        dedup_dbs: list[Path] = []
        dedup_brains: list[Path] = []
        total_bytes = 0

        for dbp in db_files:
            canon = (canonicalize_path_str(str(dbp.resolve())) or str(dbp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            dedup_dbs.append(dbp)
            try:
                total_bytes += dbp.stat().st_size
            except OSError:
                pass

        for bdp in brain_dirs:
            canon = (canonicalize_path_str(str(bdp.resolve())) or str(bdp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            dedup_brains.append(bdp)

        files_seen = len(dedup_dbs) + len(dedup_brains)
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

        # Merge by cascade_id so conversations/<id>.db and brain/<id> never double-count the same session
        sessions_by_id: dict[str, tuple[str, str, bool]] = {}
        snapshot_errors = 0

        for dbp in dedup_dbs:
            try:
                inspected = _inspect_conversation_db(dbp)
                res.files_parsed += 1
            except SnapshotError:
                res.parse_errors += 1
                snapshot_errors += 1
                continue
            except OSError:
                res.parse_errors += 1
                continue
            if inspected is None:
                continue
            cid, ft, lt, used_internal = inspected

            if not ft or not lt:
                try:
                    st = dbp.stat()
                    mt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    ft = ft or mt
                    lt = lt or mt
                except OSError:
                    res.parse_errors += 1
                    continue

            prev = sessions_by_id.get(cid)
            if prev is None:
                sessions_by_id[cid] = (min(ft, lt), max(ft, lt), used_internal)
            else:
                p_ft, p_lt, p_int = prev
                if used_internal and not p_int:
                    sessions_by_id[cid] = (min(ft, lt), max(ft, lt), True)
                elif p_int and not used_internal:
                    pass
                else:
                    sessions_by_id[cid] = (min(p_ft, ft, lt), max(p_lt, ft, lt), p_int or used_internal)

        for bdp in dedup_brains:
            try:
                st = bdp.stat()
            except OSError:
                res.parse_errors += 1
                continue
            res.files_parsed += 1
            cid = bdp.name
            mt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            prev = sessions_by_id.get(cid)
            if prev is None:
                sessions_by_id[cid] = (mt, mt, False)
            elif not prev[2]:
                # Only refine mtime range when no internal DB timestamp exists
                sessions_by_id[cid] = (min(prev[0], mt), max(prev[1], mt), False)

        mtime_only_sessions = 0
        for cid, (ft, lt, used_internal) in sorted(sessions_by_id.items()):
            if not (in_buffered_year_window(ft, year) or in_buffered_year_window(lt, year)):
                continue
            observed = True
            if not used_internal:
                mtime_only_sessions += 1
            sid = keyring.session_uid(self.harness, cid)
            writer.write_session(
                session_uid=sid,
                project_key=None,
                source_id=source_id,
                first_t=ft,
                last_t=lt,
            )
            res.sessions += 1

        if snapshot_errors > 0:
            res.warnings.append(f"antigravity_snapshot_errors: {snapshot_errors} conversation DB(s) could not be snapshotted")
        if observed and mtime_only_sessions > 0:
            res.warnings.append(
                f"antigravity_mtime_fallback: {mtime_only_sessions}/{res.sessions} session(s) used filesystem mtime"
            )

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
