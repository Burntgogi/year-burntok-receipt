"""WAL-safe SQLite Online Backup API snapshotting with PRAGMA quick_check."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_IN_MEMORY_MAX_BYTES = 32 * 1024 * 1024  # 32 MB threshold for zero-temp-file :memory: backup


class SnapshotError(RuntimeError):
    """Raised when a consistent read-only SQLite snapshot cannot be obtained."""


def _uri_ro(path: Path) -> str:
    posix = path.resolve().as_posix()
    if not posix.startswith("/"):
        posix = "/" + posix
    return f"file:{posix}?mode=ro"


_RO_PRAGMAS = frozenset({"table_info", "quick_check", "integrity_check"})


def _apply_readonly_authorizer(con: sqlite3.Connection) -> None:
    def _auth(action: int, arg1: str | None, arg2: str | None, *_rest: object) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA:
            pname = (arg1 or "").lower()
            if pname in _RO_PRAGMAS and arg2 is None:
                return sqlite3.SQLITE_OK
            if pname == "table_info" and arg2 is not None:
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    con.set_authorizer(_auth)


def _check_quick_integrity(con: sqlite3.Connection) -> None:
    row = con.execute("PRAGMA quick_check(1)").fetchone()
    if not row or str(row[0]).lower() != "ok":
        raise SnapshotError("SQLite integrity check failed")


@contextmanager
def safe_sqlite_snapshot(source_db: Path) -> Iterator[sqlite3.Connection]:
    """Create a consistent read-only snapshot using sqlite3.Connection.backup().

    Never mutates source_db, never uses immutable=1 on a live WAL DB, and verifies integrity.
    Uses in-memory backup for databases <= 32 MB (eliminating NTFS/AV temp-file churn) and
    falls back to a temporary on-disk snapshot for larger databases.
    """
    src = source_db.resolve()
    if not src.exists():
        raise SnapshotError("SQLite file not found")

    try:
        db_size = src.stat().st_size
    except OSError as exc:
        raise SnapshotError("SQLite file unreadable") from exc

    if db_size <= _IN_MEMORY_MAX_BYTES:
        src_con: sqlite3.Connection | None = None
        mem_con: sqlite3.Connection | None = None
        try:
            src_con = sqlite3.connect(_uri_ro(src), uri=True, timeout=5.0)
            mem_con = sqlite3.connect(":memory:")
            src_con.backup(mem_con)
            mem_con.commit()
            src_con.close()
            src_con = None
            _check_quick_integrity(mem_con)
            _apply_readonly_authorizer(mem_con)
            yield mem_con
        except sqlite3.Error as exc:
            raise SnapshotError("Online Backup API failed") from exc
        finally:
            if src_con is not None:
                src_con.close()
            if mem_con is not None:
                mem_con.close()
        return

    tmpdir = Path(tempfile.mkdtemp(prefix="aiyear_snap_"))
    dst = tmpdir / "snapshot.sqlite"
    src_con = None
    dst_con: sqlite3.Connection | None = None
    ro_con: sqlite3.Connection | None = None
    try:
        try:
            src_con = sqlite3.connect(_uri_ro(src), uri=True, timeout=5.0)
            dst_con = sqlite3.connect(str(dst))
            src_con.backup(dst_con)
            dst_con.commit()
        finally:
            if dst_con is not None:
                dst_con.close()
                dst_con = None
            if src_con is not None:
                src_con.close()
                src_con = None

        ro_con = sqlite3.connect(_uri_ro(dst), uri=True, timeout=5.0)
        _check_quick_integrity(ro_con)
        _apply_readonly_authorizer(ro_con)
        yield ro_con
    except sqlite3.Error as exc:
        raise SnapshotError("Online Backup API failed") from exc
    finally:
        if ro_con is not None:
            ro_con.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
