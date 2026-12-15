"""T0 Built-in Adapter: Claude Code (~/.claude/projects/**/*.jsonl)."""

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


class ClaudeCodeAdapter:
    harness = "claude_code"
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
            is_subagent = "subagents" in [p.lower() for p in fp.parts]
            first_t: str | None = None
            last_t: str | None = None
            file_had_error = False

            # Deduplicate streaming assistant chunks within a session by requestId/message.id,
            # retaining the final/highest token usage snapshot.
            usage_by_req: dict[str, dict] = {}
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

                        if rec.get("sessionId"):
                            native_sid = str(rec["sessionId"])
                        if rec.get("cwd") and not cwd:
                            cwd = str(rec["cwd"])
                        if rec.get("isSidechain"):
                            is_subagent = True

                        ts = parse_iso_to_utc_str(rec.get("timestamp"))
                        rtype = rec.get("type")

                        if ts and in_buffered_year_window(ts, year):
                            if first_t is None or ts < first_t:
                                first_t = ts
                            if last_t is None or ts > last_t:
                                last_t = ts

                        if rtype == "user" and ts and in_buffered_year_window(ts, year):
                            uid = str(rec.get("uuid") or f"{native_sid}:u:{line_idx}")
                            act_rows.append({"native_id": uid, "t": ts, "kind": "prompt", "name": None})

                        elif rtype == "assistant" and ts and in_buffered_year_window(ts, year):
                            msg = rec.get("message")
                            if not isinstance(msg, dict):
                                continue
                            model_raw = msg.get("model") or rec.get("requestedModel")
                            usage = msg.get("usage")
                            if isinstance(usage, dict):
                                req_id = str(rec.get("requestId") or msg.get("id") or rec.get("uuid") or f"{native_sid}:a:{line_idx}")
                                dedup_mode = "strong" if (rec.get("requestId") or msg.get("id") or rec.get("uuid")) else "weak"
                                tok_in = int(usage.get("input_tokens") or 0)
                                cache_r = int(usage.get("cache_read_input_tokens") or 0)
                                cache_w = int(usage.get("cache_creation_input_tokens") or 0)
                                tok_out = int(usage.get("output_tokens") or 0)
                                out_det = usage.get("output_tokens_details")
                                reason = int(out_det.get("thinking_tokens") or 0) if isinstance(out_det, dict) else 0
                                speed = str(usage.get("speed") or usage.get("service_tier") or "").lower() or None
                                score = tok_in + cache_r + cache_w + tok_out
                                prev = usage_by_req.get(req_id)
                                if prev is None or score >= prev["score"]:
                                    usage_by_req[req_id] = {
                                        "native_id": req_id,
                                        "dedup": dedup_mode,
                                        "t": ts,
                                        "model_raw": str(model_raw) if model_raw else None,
                                        "in": tok_in,
                                        "out": tok_out,
                                        "cache_r": cache_r,
                                        "cache_w": cache_w,
                                        "reason": reason,
                                        "service_tier": speed,
                                        "score": score,
                                    }
                                if speed in ("fast", "ultrafast", "priority"):
                                    act_rows.append(
                                        {
                                            "native_id": f"{req_id}:speed",
                                            "t": ts,
                                            "kind": "fast_mode",
                                            "name": speed,
                                        }
                                    )

                            # Structured tool_use / Skill extraction ONLY (never grep text for Available skills)
                            content = msg.get("content")
                            if isinstance(content, list):
                                for b_idx, block in enumerate(content):
                                    if not isinstance(block, dict) or block.get("type") != "tool_use":
                                        continue
                                    tname = str(block.get("name") or "").strip()
                                    bid = str(block.get("id") or f"{native_sid}:tu:{line_idx}:{b_idx}")
                                    if tname == "Skill":
                                        inp = block.get("input")
                                        sname = str(inp.get("skill") or "").strip() if isinstance(inp, dict) else ""
                                        if sname:
                                            act_rows.append(
                                                {
                                                    "native_id": f"{bid}:skill",
                                                    "t": ts,
                                                    "kind": "skill",
                                                    "name": sname,
                                                }
                                            )
                                    elif tname:
                                        act_rows.append(
                                            {
                                                "native_id": bid,
                                                "t": ts,
                                                "kind": "tool",
                                                "name": tname,
                                            }
                                        )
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
            pkey, pname, ckey = attribute_project(cwd, host_ref, keyring)
            identity.record(pkey, pname, ckey)

            writer.write_session(
                session_uid=sid,
                project_key=pkey,
                source_id=source_id,
                first_t=first_t,
                last_t=last_t,
                is_subagent=is_subagent,
            )
            res.sessions += 1

            for u in usage_by_req.values():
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
                    cache_in_input=False,  # Anthropic API separates input_tokens from cache_read/creation
                    reason_in_output=True,
                    tok_mode="delta",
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
