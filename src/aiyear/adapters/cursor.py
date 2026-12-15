"""T0 Built-in Adapter: Cursor (~/.cursor/chats or agent-transcripts JSONL)."""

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


class CursorAdapter:
    harness = "cursor"
    adapter_ver = "1.0.0"
    origin = "builtin"
    capabilities = AdapterCapabilities(tokens=True, models=True, skills=False, tools=True, projects=True)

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
        files: list[Path] = []
        for root in roots:
            if root.is_file() and root.suffix in (".jsonl", ".json"):
                files.append(root)
            elif root.is_dir():
                for sub in ("agent-transcripts", "projects", "chats"):
                    d = root / sub
                    if d.is_dir():
                        files.extend(sorted(d.rglob("*.jsonl")))

        deduped: list[Path] = []
        total_bytes = 0
        for fp in files:
            canon = (canonicalize_path_str(str(fp.resolve())) or str(fp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            deduped.append(fp)
            try:
                total_bytes += fp.stat().st_size
            except OSError:
                pass

        res = AdapterResult(
            harness=self.harness,
            adapter_ver=self.adapter_ver,
            origin=self.origin,
            evidence_state="configured" if any(r.exists() for r in roots) else "installed",
            files_seen=len(deduped),
            sources_bytes=total_bytes,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for fp in deduped:
            first_t: str | None = None
            last_t: str | None = None
            cwd: str | None = None
            usage_rows: list[dict] = []
            try:
                with fp.open("r", encoding="utf-8", errors="replace") as fh:
                    for idx, line in enumerate(fh):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            res.parse_errors += 1
                            continue
                        if not isinstance(rec, dict):
                            continue
                        ts = parse_iso_to_utc_str(rec.get("timestamp") or rec.get("createdAt"))
                        if not ts or not in_buffered_year_window(ts, year):
                            continue
                        if first_t is None or ts < first_t:
                            first_t = ts
                        if last_t is None or ts > last_t:
                            last_t = ts
                        if rec.get("cwd") and not cwd:
                            cwd = str(rec["cwd"])
                        usage = rec.get("usage")
                        if isinstance(usage, dict):
                            t_in = int(usage.get("input_tokens") or usage.get("inputTokens") or 0)
                            t_out = int(usage.get("output_tokens") or usage.get("outputTokens") or 0)
                            t_cr = int(usage.get("cache_read_input_tokens") or usage.get("cachedTokens") or 0)
                            if t_in + t_out + t_cr > 0:
                                usage_rows.append(
                                    {
                                        "native_id": str(rec.get("id") or f"{fp.stem}:{idx}"),
                                        "t": ts,
                                        "model_raw": str(rec.get("model")) if rec.get("model") else None,
                                        "in": t_in,
                                        "out": t_out,
                                        "cache_r": t_cr,
                                    }
                                )
            except OSError:
                res.parse_errors += 1
                continue

            res.files_parsed += 1
            if not first_t or not last_t:
                continue
            observed = True
            sid = keyring.session_uid(self.harness, fp.stem)
            pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
            identity.record(pkey, pname, ckey)
            writer.write_session(
                session_uid=sid,
                project_key=pkey,
                source_id=source_id,
                first_t=first_t,
                last_t=last_t,
            )
            res.sessions += 1
            for u in usage_rows:
                writer.write_usage(
                    k=keyring.event_key(self.harness, u["native_id"]),
                    dedup="strong",
                    session_uid=sid,
                    t=u["t"],
                    model_raw=u["model_raw"],
                    tok_in=u["in"],
                    tok_out=u["out"],
                    cache_r=u["cache_r"],
                    cache_w=0,
                    reason=0,
                    cache_in_input=False,
                    reason_in_output=True,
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
        )
        return res
