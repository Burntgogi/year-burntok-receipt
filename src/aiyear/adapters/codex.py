"""T0 Built-in Adapter: OpenAI Codex (~/.codex/sessions/**/*.jsonl)."""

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


class CodexAdapter:
    harness = "codex"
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
        files: list[Path] = []
        for root in roots:
            if root.is_file() and root.suffix == ".jsonl":
                files.append(root)
            elif root.is_dir():
                files.extend(sorted(root.rglob("*.jsonl")))

        deduped_files: list[Path] = []
        total_bytes = 0
        for fp in files:
            canon = (canonicalize_path_str(str(fp.resolve())) or str(fp.resolve())).lower()
            if canon in seen_realpaths:
                continue
            seen_realpaths.add(canon)
            deduped_files.append(fp)
            try:
                total_bytes += fp.stat().st_size
            except OSError:
                pass

        res = AdapterResult(
            harness=self.harness,
            adapter_ver=self.adapter_ver,
            origin=self.origin,
            evidence_state="configured" if deduped_files else "installed",
            files_seen=len(deduped_files),
            sources_bytes=total_bytes,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for fp in deduped_files:
            native_sid = fp.stem
            cwd: str | None = None
            cur_model: str | None = None
            cur_tier: str | None = None
            parent_sid: str | None = None
            is_subagent = False
            first_t: str | None = None
            last_t: str | None = None
            file_had_error = False
            usage_rows: list[dict] = []
            act_rows: list[dict] = []

            try:
                with fp.open("r", encoding="utf-8", errors="replace") as fh:
                    for line_idx, line in enumerate(fh):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            file_had_error = True
                            continue
                        if not isinstance(rec, dict):
                            continue

                        ts = parse_iso_to_utc_str(rec.get("timestamp"))
                        rtype = rec.get("type")
                        payload = rec.get("payload")
                        if not isinstance(payload, dict):
                            payload = {}

                        if rtype == "session_meta":
                            native_sid = str(payload.get("session_id") or payload.get("id") or native_sid)
                            if payload.get("cwd"):
                                cwd = str(payload["cwd"])
                            if payload.get("parent_session_id"):
                                parent_sid = str(payload["parent_session_id"])
                                is_subagent = True
                            src_val = str(payload.get("source") or "").lower()
                            if "subagent" in src_val:
                                is_subagent = True
                            meta_ts = parse_iso_to_utc_str(payload.get("timestamp"))
                            ts = ts or meta_ts

                        elif rtype == "turn_context":
                            if payload.get("model"):
                                cur_model = str(payload["model"])
                            if payload.get("cwd") and not cwd:
                                cwd = str(payload["cwd"])
                            if payload.get("service_tier"):
                                cur_tier = str(payload["service_tier"]).lower()

                        elif rtype == "event_msg":
                            ptype = payload.get("type")
                            if ptype == "thread_settings_applied":
                                settings = payload.get("thread_settings")
                                if isinstance(settings, dict):
                                    if settings.get("model"):
                                        cur_model = str(settings["model"])
                                    if settings.get("cwd") and not cwd:
                                        cwd = str(settings["cwd"])
                                    if settings.get("service_tier"):
                                        cur_tier = str(settings["service_tier"]).lower()
                                    if cur_tier in ("priority", "fast", "ultrafast") and ts and in_buffered_year_window(ts, year):
                                        act_rows.append(
                                            {
                                                "native_id": f"{native_sid}:tier:{line_idx}",
                                                "t": ts,
                                                "kind": "fast_mode",
                                                "name": cur_tier,
                                            }
                                        )
                            elif ptype == "token_count":
                                info = payload.get("info")
                                if isinstance(info, dict) and ts and in_buffered_year_window(ts, year):
                                    tot = info.get("total_token_usage")
                                    last = info.get("last_token_usage")
                                    inc_reason = bool(info.get("last_usage_includes_reasoning", True))
                                    if isinstance(tot, dict) and tot.get("total_tokens") is not None:
                                        usage_rows.append(
                                            {
                                                "native_id": f"{native_sid}:tok:{rec.get('ordinal', line_idx)}:{ts}",
                                                "dedup": "strong" if rec.get("ordinal") is not None else "weak",
                                                "t": ts,
                                                "model_raw": cur_model,
                                                "in": int(tot.get("input_tokens") or 0),
                                                "out": int(tot.get("output_tokens") or 0),
                                                "cache_r": int(tot.get("cached_input_tokens") or 0),
                                                "cache_w": int(tot.get("cache_write_input_tokens") or 0),
                                                "reason": int(tot.get("reasoning_output_tokens") or 0),
                                                "cache_in_input": True,
                                                "reason_in_output": inc_reason,
                                                "tok_mode": "cumulative",
                                                "cum": int(tot.get("total_tokens") or 0),
                                                "counter_scope": "session",
                                                "service_tier": cur_tier,
                                            }
                                        )
                                    elif isinstance(last, dict) and last.get("total_tokens") is not None:
                                        usage_rows.append(
                                            {
                                                "native_id": f"{native_sid}:ltok:{rec.get('ordinal', line_idx)}:{ts}",
                                                "dedup": "strong" if rec.get("ordinal") is not None else "weak",
                                                "t": ts,
                                                "model_raw": cur_model,
                                                "in": int(last.get("input_tokens") or 0),
                                                "out": int(last.get("output_tokens") or 0),
                                                "cache_r": int(last.get("cached_input_tokens") or 0),
                                                "cache_w": int(last.get("cache_write_input_tokens") or 0),
                                                "reason": int(last.get("reasoning_output_tokens") or 0),
                                                "cache_in_input": True,
                                                "reason_in_output": inc_reason,
                                                "tok_mode": "delta",
                                                "cum": None,
                                                "counter_scope": None,
                                                "service_tier": cur_tier,
                                            }
                                        )
                            elif ptype == "user_message" and ts and in_buffered_year_window(ts, year):
                                act_rows.append(
                                    {
                                        "native_id": f"{native_sid}:prompt:{rec.get('ordinal', line_idx)}",
                                        "t": ts,
                                        "kind": "prompt",
                                        "name": None,
                                    }
                                )

                        elif rtype == "response_item":
                            ptype = payload.get("type")
                            if ptype in ("function_call", "custom_tool_call") and ts and in_buffered_year_window(ts, year):
                                tname = str(payload.get("name") or "").strip()
                                call_id = str(payload.get("call_id") or f"{native_sid}:tool:{line_idx}")
                                if tname:
                                    act_rows.append(
                                        {
                                            "native_id": call_id,
                                            "t": ts,
                                            "kind": "tool",
                                            "name": tname,
                                        }
                                    )

                        if ts and in_buffered_year_window(ts, year):
                            if first_t is None or ts < first_t:
                                first_t = ts
                            if last_t is None or ts > last_t:
                                last_t = ts
            except OSError:
                res.parse_errors += 1
                continue

            if file_had_error:
                res.parse_errors += 1
            res.files_parsed += 1

            if first_t is None or last_t is None:
                continue

            observed = True
            sid = keyring.session_uid(self.harness, native_sid)
            p_uid = keyring.session_uid(self.harness, parent_sid) if parent_sid else None
            pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
            identity.record(pkey, pname, ckey)

            writer.write_session(
                session_uid=sid,
                project_key=pkey,
                source_id=source_id,
                first_t=first_t,
                last_t=last_t,
                parent_uid=p_uid,
                is_subagent=is_subagent,
                service_tier=cur_tier,
            )
            res.sessions += 1

            for u in usage_rows:
                writer.write_usage(
                    k=keyring.event_key(self.harness, u["native_id"]),
                    dedup=u["dedup"],
                    session_uid=sid,
                    t=u["t"],
                    model_raw=u["model_raw"],
                    tok_in=u["in"],
                    tok_out=u["out"],
                    cache_r=u["cache_r"],
                    cache_w=u["cache_w"],
                    reason=u["reason"],
                    cache_in_input=u["cache_in_input"],
                    reason_in_output=u["reason_in_output"],
                    tok_mode=u["tok_mode"],
                    cum=u["cum"],
                    counter_scope=u["counter_scope"],
                    service_tier=u["service_tier"],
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
