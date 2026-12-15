"""aiyear — Distributed AI Year-in-Review Compiler."""

from __future__ import annotations

import sys

__version__ = "0.1.1"

EXIT_PASS = 0
EXIT_CONFIRM = 10
EXIT_PARTIAL = 12
EXIT_FAIL = 20
EXIT_BLOCKED = 30

SCHEMA_SHARD = "aiyear.shard/1.0"
SCHEMA_PUBLIC = "aiyear.public/1.0"
SCHEMA_PRIVATE = "aiyear.private/1.0"

CANARY_PREFIX = "AIYEAR-PRIVATE-"


def configure_stdio() -> None:
    """Ensure UTF-8 stdout/stderr on Windows cp949 consoles."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
