"""T0 Built-in Adapter: Gemini CLI (~/.gemini/tmp/**/chats/session-*.json)."""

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


class GeminiCliAdapter:
    harness = "gemini_cli"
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
            if root.is_file() and root.suffix == ".json":
                files.append(root)
            elif root.is_dir():
                files.extend(sorted(root.rglob("chats/session-*.json")))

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
            evidence_state="configured" if deduped else "installed",
            files_seen=len(deduped),
            sources_bytes=total_bytes,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for fp in deduped:
            try:
                data = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                res.parse_errors += 1
                continue
            res.files_parsed += 1
            if not isinstance(data, dict):
                continue

            raw_sid = str(data.get("sessionId") or fp.stem)
            msgs = data.get("messages")
            if not isinstance(msgs, list):
                continue

            first_t = parse_iso_to_utc_str(data.get("startTime"))
            last_t = parse_iso_to_utc_str(data.get("lastUpdated"))
            usage_rows: list[dict] = []
            act_rows: list[dict] = []

            for idx, m in enumerate(msgs):
                if not isinstance(m, dict):
                    continue
                ts = parse_iso_to_utc_str(m.get("timestamp"))
                if not ts or not in_buffered_year_window(ts, year):
                    continue
                if first_t is None or ts < first_t:
                    first_t = ts
                if last_t is None or ts > last_t:
                    last_t = ts

                mtype = str(m.get("type") or "").lower()
                mid = str(m.get("id") or f"{raw_sid}:{idx}")
                if mtype == "user":
                    act_rows.append({"native_id": mid, "t": ts, "kind": "prompt", "name": None})
                elif mtype in ("gemini", "model", "assistant"):
                    toks = m.get("tokens")
                    if isinstance(toks, dict):
                        t_in = int(toks.get("input") or 0)
                        t_out = int(toks.get("output") or 0)
                        t_cr = int(toks.get("cached") or 0)
                        t_reason = int(toks.get("thoughts") or 0)
                        if t_in + t_out + t_cr + t_reason > 0:
                            usage_rows.append(
                                {
                                    "native_id": mid,
                                    "t": ts,
                                    "model_raw": str(m.get("model")) if m.get("model") else None,
                                    "in": t_in,
                                    "out": t_out,
                                    "cache_r": t_cr,
                                    "reason": t_reason,
                                }
                            )
                    tcalls = m.get("toolCalls")
                    if isinstance(tcalls, list):
                        for tc_i, tc in enumerate(tcalls):
                            if isinstance(tc, dict) and tc.get("name"):
                                act_rows.append(
                                    {
                                        "native_id": str(tc.get("id") or f"{mid}:tc:{tc_i}"),
                                        "t": ts,
                                        "kind": "tool",
                                        "name": str(tc["name"]),
                                    }
                                )

            if not first_t or not last_t or not (in_buffered_year_window(first_t, year) or in_buffered_year_window(last_t, year)):
                continue

            observed = True
            sid = keyring.session_uid(self.harness, raw_sid)
            cwd = data.get("projectPath") or data.get("cwd")
            pkey, pname, ckey = attribute_project(str(cwd) if cwd else None, host_ref, keyring)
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
                    reason=u["reason"],
                    cache_in_input=True,
                    reason_in_output=False,
                    tok_mode="delta",
                )
                res.usage_events += 1

            for a in act_rows:
                writer.write_act(
                    k=keyring.act_key(self.harness, a["native_id"]),
                    session_uid=sid,
                    t=a["t"],
                    kind=a["kind"],
                    name=a["name"],
                )
                res.act_events += 1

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
