"""Adapter protocol, streaming aiyear.shard/1.0 writer, and separated identity collector."""

from __future__ import annotations

import gzip
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from aiyear import SCHEMA_SHARD
from aiyear.crypto import KeyRing, ensure_private_dir, write_private_file


@dataclass
class AdapterCapabilities:
    tokens: bool = True
    models: bool = True
    skills: bool = True
    tools: bool = True
    projects: bool = True


@dataclass
class AdapterResult:
    harness: str
    adapter_ver: str
    origin: str  # "builtin" | "manifest"
    evidence_state: str  # installed|configured|observed|collected|excluded|unreachable|unsupported
    files_seen: int = 0
    files_parsed: int = 0
    parse_errors: int = 0
    sources_bytes: int = 0
    sessions: int = 0
    usage_events: int = 0
    act_events: int = 0
    agg_events: int = 0
    shard_path: Path | None = None
    warnings: list[str] = field(default_factory=list)


class IdentityCollector:
    """Stores project_key -> {display_name, canonical_key} strictly outside shard files."""

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, str]] = {}

    def record(self, project_key: str | None, display_name: str | None, canonical_key: str | None = None) -> None:
        if not project_key or not display_name:
            return
        cur = self._entries.get(project_key)
        if cur is None:
            entry = {"display_name": display_name}
            if canonical_key:
                entry["canonical_key"] = canonical_key
            self._entries[project_key] = entry

    def to_dict(self) -> dict[str, dict[str, str]]:
        return dict(self._entries)

    def save(self, path: Path) -> None:
        raw = json.dumps(self._entries, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        write_private_file(path, raw)


class ShardWriter:
    """Writes aiyear.shard/1.0 gzipped NDJSON with body SHA-256 trailer for truncation detection."""

    def __init__(
        self,
        out_path: Path,
        *,
        shard_id: str,
        host_ref: str,
        harness: str,
        adapter_ver: str,
        origin: str,
        salt_scope: str,
    ) -> None:
        self.out_path = out_path
        ensure_private_dir(out_path.parent)
        self._tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        self._fh = gzip.open(self._tmp, mode="wt", encoding="utf-8", compresslevel=6)
        self._hasher = hashlib.sha256()
        self.counts: dict[str, int] = {"source": 0, "session": 0, "usage": 0, "act": 0, "agg": 0}
        self._write_line(
            {
                "type": "header",
                "schema": SCHEMA_SHARD,
                "shard_id": shard_id,
                "host_ref": host_ref,
                "harness": harness,
                "adapter_ver": adapter_ver,
                "origin": origin,
                "salt_scope": salt_scope,
                "collected_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            hash_body=False,
        )

    def _write_line(self, obj: dict[str, Any], hash_body: bool = True) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        if hash_body:
            self._hasher.update(line.encode("utf-8"))
        self._fh.write(line)

    def write_source(
        self,
        *,
        source_id: str,
        bytes_total: int,
        files_seen: int,
        files_parsed: int,
        parse_errors: int,
        evidence_state: str,
        unknown_fields: dict[str, int] | None = None,
        warnings: list[str] | None = None,
    ) -> None:
        self.counts["source"] += 1
        rec: dict[str, Any] = {
            "type": "source",
            "source_id": source_id,
            "bytes": max(0, int(bytes_total)),
            "files_seen": max(0, int(files_seen)),
            "files_parsed": max(0, int(files_parsed)),
            "parse_errors": max(0, int(parse_errors)),
            "evidence_state": evidence_state,
            "unknown_fields": unknown_fields or {},
        }
        if warnings:
            rec["warnings"] = list(warnings)
        self._write_line(rec)

    def write_session(
        self,
        *,
        session_uid: str,
        project_key: str | None,
        source_id: str,
        first_t: str,
        last_t: str,
        parent_uid: str | None = None,
        is_subagent: bool = False,
        service_tier: str | None = None,
    ) -> None:
        self.counts["session"] += 1
        self._write_line(
            {
                "type": "session",
                "session_uid": session_uid,
                "project_key": project_key,
                "source_id": source_id,
                "first_t": first_t,
                "last_t": last_t,
                "parent_uid": parent_uid,
                "is_subagent": bool(is_subagent),
                "service_tier": service_tier,
            }
        )

    def write_usage(
        self,
        *,
        k: str,
        dedup: str,
        session_uid: str,
        t: str,
        model_raw: str | None,
        tok_in: int,
        tok_out: int,
        cache_r: int,
        cache_w: int,
        reason: int,
        cache_in_input: bool,
        reason_in_output: bool,
        tok_mode: str,
        cum: int | None = None,
        reset: bool = False,
        counter_scope: str | None = None,
        service_tier: str | None = None,
        seq: int | None = None,
    ) -> None:
        self.counts["usage"] += 1
        rec: dict[str, Any] = {
            "type": "usage",
            "k": k,
            "dedup": dedup,
            "session_uid": session_uid,
            "t": t,
            "model_raw": model_raw,
            "d": {
                "in": max(0, int(tok_in)),
                "out": max(0, int(tok_out)),
                "cache_r": max(0, int(cache_r)),
                "cache_w": max(0, int(cache_w)),
                "reason": max(0, int(reason)),
            },
            "tok_incl": {
                "cache_in_input": bool(cache_in_input),
                "reason_in_output": bool(reason_in_output),
            },
            "tok_mode": tok_mode,
            "cum": cum,
            "reset": bool(reset),
            "counter_scope": counter_scope,
            "service_tier": service_tier,
        }
        if seq is not None:
            rec["seq"] = int(seq)
        self._write_line(rec)

    def write_act(
        self,
        *,
        k: str,
        session_uid: str,
        t: str,
        kind: str,
        name: str | None = None,
    ) -> None:
        self.counts["act"] += 1
        self._write_line(
            {
                "type": "act",
                "k": k,
                "session_uid": session_uid,
                "t": t,
                "kind": kind,
                "name": name[:80] if name else None,
            }
        )

    def write_agg(
        self,
        *,
        t0: str,
        span: str,
        model_raw: str | None,
        d: dict[str, int],
        precision: str = "exact",
    ) -> None:
        self.counts["agg"] += 1
        self._write_line(
            {
                "type": "agg",
                "t0": t0,
                "span": span,
                "model_raw": model_raw,
                "d": d,
                "precision": precision,
            }
        )

    def close(self) -> Path:
        self._write_line(
            {
                "type": "trailer",
                "counts": dict(self.counts),
                "body_sha256": self._hasher.hexdigest(),
            },
            hash_body=False,
        )
        self._fh.close()
        self._tmp.replace(self.out_path)
        return self.out_path


def parse_iso_to_utc_str(ts: Any) -> str | None:
    """Convert ISO string or epoch seconds/ms to canonical UTC ISO string '...Z'."""
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        val = float(ts)
        if val <= 0:
            return None
        if val > 1e12:
            val /= 1000.0
        try:
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            if dt.year < 2015 or dt.year > 2100:
                return None
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(ts, str):
        s = ts.strip()
        if not s:
            return None
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            if dt_utc.year < 2015 or dt_utc.year > 2100:
                return None
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return None
    return None


def in_buffered_year_window(utc_iso: str, year: int) -> bool:
    """Keep events within [year-01-01 - 14h, (year+1)-01-01 + 14h] for lossless single-TZ clipping."""
    start = f"{year - 1}-12-31T10:00:00Z"
    end = f"{year + 1}-01-01T14:00:00Z"
    return start <= utc_iso <= end


class HarnessAdapter(Protocol):
    harness: str
    adapter_ver: str
    origin: str
    capabilities: AdapterCapabilities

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
    ) -> AdapterResult: ...
