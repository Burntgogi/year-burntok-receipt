"""T0 Built-in Adapter: Gemini CLI (~/.gemini/tmp/**/chats/session-*.json)."""

from __future__ import annotations

import json
import math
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
from aiyear.discover import safe_walk_files


def _safe_int(val) -> tuple[int, bool]:
    if val is None or val == "":
        return 0, True
    if isinstance(val, bool):
        return 0, False
    if isinstance(val, float) and not math.isfinite(val):
        return 0, False
    try:
        n = int(str(val).strip()) if isinstance(val, str) else int(val)
        return max(0, n), n >= 0
    except (TypeError, ValueError, OverflowError):
        return 0, False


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
                files.extend(safe_walk_files(root, lambda fp: fp.suffix == ".json"))
            elif root.is_dir():
                files.extend(
                    safe_walk_files(
                        root,
                        lambda fp: fp.suffix == ".json"
                        and fp.name.startswith("session-")
                        and fp.parent.name == "chats",
                    )
                )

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
        total_mismatch_count = 0

        for fp in deduped:
            file_had_error = False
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
                raw_mid = m.get("id")
                mid = str(raw_mid) if raw_mid else f"{raw_sid}:{idx}"
                dedup_mode = "strong" if raw_mid else "weak"
                if mtype == "user":
                    act_rows.append({"native_id": mid, "t": ts, "kind": "prompt", "name": None})
                elif mtype in ("gemini", "model", "assistant"):
                    toks = m.get("tokens")
                    if isinstance(toks, dict):
                        t_in, ok1 = _safe_int(toks.get("input"))
                        t_out, ok2 = _safe_int(toks.get("output"))
                        t_cr, ok3 = _safe_int(toks.get("cached"))
                        t_reason, ok4 = _safe_int(toks.get("thoughts"))
                        raw_tot = toks.get("total")
                        rep, ok_tot = _safe_int(raw_tot)
                        if not (ok1 and ok2 and ok3 and ok4 and ok_tot):
                            file_had_error = True
                        cache_in_input = True
                        reason_in_output = False
                        if raw_tot is not None and ok_tot and rep > 0:
                            if rep == t_in + t_out:
                                cache_in_input, reason_in_output = True, True
                            elif rep == t_in + t_out + t_reason and t_reason > 0:
                                cache_in_input, reason_in_output = True, False
                            elif rep == t_in + t_cr + t_out and t_cr > 0:
                                cache_in_input, reason_in_output = False, True
                            elif rep == t_in + t_cr + t_out + t_reason and (t_cr > 0 or t_reason > 0):
                                cache_in_input, reason_in_output = False, False
                            else:
                                total_mismatch_count += 1
                        if t_in + t_out + t_cr + t_reason > 0:
                            usage_rows.append(
                                {
                                    "native_id": mid,
                                    "dedup": dedup_mode,
                                    "t": ts,
                                    "model_raw": str(m.get("model")) if m.get("model") else None,
                                    "in": t_in,
                                    "out": t_out,
                                    "cache_r": t_cr,
                                    "reason": t_reason,
                                    "cache_in_input": cache_in_input,
                                    "reason_in_output": reason_in_output,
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

            if file_had_error:
                res.parse_errors += 1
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
                    dedup=u["dedup"],
                    session_uid=sid,
                    t=u["t"],
                    model_raw=u["model_raw"],
                    tok_in=u["in"],
                    tok_out=u["out"],
                    cache_r=u["cache_r"],
                    cache_w=0,
                    reason=u["reason"],
                    cache_in_input=u["cache_in_input"],
                    reason_in_output=u["reason_in_output"],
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

        if total_mismatch_count > 0:
            res.warnings.append(f"gemini_total_mismatch: {total_mismatch_count} usage row(s) had unrecognized total relation")
        if res.parse_errors > 0:
            res.warnings.append(f"gemini_parse_errors: {res.parse_errors} session file(s) had malformed JSON or token values")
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
