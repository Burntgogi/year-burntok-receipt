"""WAL-safe SQLite Online Backup API snapshotting with PRAGMA integrity_check."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class SnapshotError(RuntimeError):
    """Raised when a consistent read-only SQLite snapshot cannot be obtained."""


def _uri_ro(path: Path) -> str:
    posix = path.resolve().as_posix()
    if not posix.startswith("/"):
        posix = "/" + posix
    return f"file:{posix}?mode=ro"


def _verify_integrity(db_path: Path) -> None:
    con = sqlite3.connect(_uri_ro(db_path), uri=True, timeout=5.0)
    try:
        row = con.execute("PRAGMA quick_check(1)").fetchone()
        if not row or str(row[0]).lower() != "ok":
            raise SnapshotError(f"SQLite integrity check failed for {db_path.name}: {row}")
    finally:
        con.close()


@contextmanager
def safe_sqlite_snapshot(source_db: Path) -> Iterator[sqlite3.Connection]:
    """Create a temporary consistent read-only snapshot using sqlite3.Connection.backup().

    Never mutates source_db, never uses immutable=1 on a live WAL DB, and verifies integrity.
    """
    src = source_db.resolve()
    if not src.exists():
        raise SnapshotError(f"SQLite file not found: {src}")

    tmpdir = Path(tempfile.mkdtemp(prefix="aiyear_snap_"))
    dst = tmpdir / "snapshot.sqlite"
    src_con: sqlite3.Connection | None = None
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

        _verify_integrity(dst)
        ro_con = sqlite3.connect(_uri_ro(dst), uri=True, timeout=5.0)
        # Enforce SELECT-only at the SQLite authorizer level
        ro_con.set_authorizer(
            lambda action, *_args: sqlite3.SQLITE_OK
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_PRAGMA)
            else sqlite3.SQLITE_DENY
        )
        yield ro_con
    except sqlite3.Error as exc:
        raise SnapshotError(f"Online Backup API failed for {src.name}: {exc}") from exc
    finally:
        if ro_con is not None:
            ro_con.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
