"""T0 Built-in Adapter: Pi coding agent (~/.pi/agent/sessions/**/*.jsonl, JSONL v3)."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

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


def _safe_nonneg_int(val: Any) -> tuple[int, bool]:
    """Coerce int/float/numeric-string safely to non-negative int; return `(value, ok)`."""
    if val is None or val == "":
        return 0, True
    if isinstance(val, bool):
        return 0, False
    if isinstance(val, int):
        return max(0, val), val >= 0
    if isinstance(val, float):
        if not math.isfinite(val):
            return 0, False
        try:
            n = int(val)
        except (OverflowError, ValueError):
            return 0, False
        return (max(0, n), val >= 0) if val == n else (0, False)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0, True
        try:
            n = int(s)
            return max(0, n), n >= 0
        except (ValueError, OverflowError):
            return 0, False
    return 0, False


def _resolve_pi_usage(usage: dict) -> tuple[tuple[int, int, int, int, int, bool, bool] | None, bool, bool]:
    """Parse Pi JSONL v3 assistant/compaction usage without double-counting totalTokens.

    Returns `(parsed_tuple_or_None, had_parse_error, had_total_mismatch)`.
    Per Pi's open-source session format v3 (verified on 3,927 real rows):
    `totalTokens == input + cacheRead + cacheWrite + output`, and `reasoning` is a subset of `output`.
    """
    t_in, ok1 = _safe_nonneg_int(usage.get("input") if usage.get("input") is not None else usage.get("inputTokens"))
    t_out, ok2 = _safe_nonneg_int(usage.get("output") if usage.get("output") is not None else usage.get("outputTokens"))
    t_cr, ok3 = _safe_nonneg_int(usage.get("cacheRead") if usage.get("cacheRead") is not None else usage.get("cacheReadTokens"))
    t_cw, ok4 = _safe_nonneg_int(usage.get("cacheWrite") if usage.get("cacheWrite") is not None else usage.get("cacheWriteTokens"))
    t_reason, ok5 = _safe_nonneg_int(usage.get("reasoning") if usage.get("reasoning") is not None else usage.get("reasoningTokens"))
    had_err = not (ok1 and ok2 and ok3 and ok4 and ok5)
    if t_in + t_out + t_cr + t_cw + t_reason <= 0:
        return None, had_err, False

    raw_tot = usage.get("totalTokens") if usage.get("totalTokens") is not None else usage.get("total_tokens")
    rep, ok_tot = _safe_nonneg_int(raw_tot)
    if not ok_tot:
        had_err = True

    cache_in_input = False
    reason_in_output = True
    total_mismatch = False
    if raw_tot is not None and ok_tot and rep > 0:
        if rep == t_in + t_cr + t_cw + t_out:
            cache_in_input, reason_in_output = False, True
        elif rep == t_in + t_out:
            cache_in_input, reason_in_output = True, True
        elif rep == t_in + t_out + t_reason and t_reason > 0:
            cache_in_input, reason_in_output = True, False
        elif rep == t_in + t_cr + t_cw + t_out + t_reason and t_reason > 0:
            cache_in_input, reason_in_output = False, False
        else:
            total_mismatch = True

    if reason_in_output and t_reason > t_out:
        t_reason = t_out
    return (t_in, t_out, t_cr, t_cw, t_reason, cache_in_input, reason_in_output), had_err, total_mismatch


def _extract_parent_session_id(parent_ref: Any) -> str | None:
    if not parent_ref:
        return None
    s = str(parent_ref).strip()
    if not s:
        return None
    if "/" in s or "\\" in s:
        return Path(s).stem
    return s[:-6] if s.lower().endswith(".jsonl") else s


class PiAdapter:
    harness = "pi"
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
            files.extend(safe_walk_files(root, lambda fp: fp.suffix.lower() == ".jsonl"))

        deduped: list[Path] = []
        total_bytes = 0
        for fp in sorted(set(files)):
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

        # Pre-pass headers so forked files resolve to their true root session id (and map file stem -> session id)
        stem_to_sid: dict[str, str] = {}
        parent_map: dict[str, str] = {}
        for fp in deduped:
            try:
                with fp.open("r", encoding="utf-8", errors="replace") as fh:
                    for raw_l in fh:
                        raw_l = raw_l.strip()
                        if not raw_l:
                            continue
                        hdr = json.loads(raw_l)
                        if isinstance(hdr, dict) and hdr.get("type") == "session":
                            sid_val = str(hdr.get("id") or fp.stem)
                            stem_to_sid[fp.stem] = sid_val
                            p_ref = _extract_parent_session_id(hdr.get("parentSession"))
                            if p_ref:
                                parent_map[sid_val] = p_ref
                        break
            except Exception:
                continue

        def _resolve_root_sid(sid_val: str) -> str:
            cur = sid_val
            seen: set[str] = {cur}
            for _ in range(16):
                nxt = parent_map.get(cur)
                if not nxt:
                    break
                nxt = stem_to_sid.get(nxt, nxt)
                if nxt in seen:
                    break
                seen.add(nxt)
                cur = nxt
            return cur

        for fp in deduped:
            native_sid = stem_to_sid.get(fp.stem, fp.stem)
            parent_sid: str | None = None
            cwd: str | None = None
            cur_model: str | None = None
            first_t: str | None = None
            last_t: str | None = None
            file_had_error = False
            usage_by_key: dict[str, dict] = {}
            act_rows: list[dict] = []
            path_tag = hashlib.sha256(str(fp.parent).encode("utf-8", errors="ignore")).hexdigest()[:8]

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

                        rtype = str(rec.get("type") or "")
                        ts = parse_iso_to_utc_str(rec.get("timestamp"))

                        if rtype == "session":
                            if rec.get("id"):
                                native_sid = str(rec["id"])
                            if rec.get("cwd") and not cwd:
                                cwd = str(rec["cwd"])
                            p_ref = _extract_parent_session_id(rec.get("parentSession"))
                            if p_ref:
                                parent_sid = stem_to_sid.get(p_ref, p_ref)
                            if ts and in_buffered_year_window(ts, year):
                                first_t = ts if first_t is None else min(first_t, ts)
                                last_t = ts if last_t is None else max(last_t, ts)
                            continue

                        root_sid = _resolve_root_sid(native_sid)

                        if rtype == "model_change":
                            m_id = rec.get("modelId") or rec.get("model")
                            if m_id:
                                cur_model = str(m_id)
                            continue

                        if rtype == "compaction":
                            usage = rec.get("usage")
                            if isinstance(usage, dict) and ts and in_buffered_year_window(ts, year):
                                parsed_u, u_err, u_mis = _resolve_pi_usage(usage)
                                if u_err:
                                    file_had_error = True
                                if u_mis:
                                    total_mismatch_count += 1
                                if parsed_u is not None:
                                    t_in, t_out, t_cr, t_cw, t_reason, c_in_in, r_in_out = parsed_u
                                    entry_id = rec.get("id")
                                    # Scope entry_id by root_sid so unrelated sessions never collide on short IDs like "c1"
                                    nat_k = f"root:{root_sid}:entry:{entry_id}" if entry_id else f"weak:{path_tag}:{native_sid}:compact:{line_idx}"
                                    dedup_mode = "strong" if entry_id else "weak"
                                    usage_by_key[nat_k] = {
                                        "native_id": nat_k,
                                        "dedup": dedup_mode,
                                        "t": ts,
                                        "model_raw": str(rec.get("model") or cur_model) if (rec.get("model") or cur_model) else None,
                                        "in": t_in,
                                        "out": t_out,
                                        "cache_r": t_cr,
                                        "cache_w": t_cw,
                                        "reason": t_reason,
                                        "cache_in_input": c_in_in,
                                        "reason_in_output": r_in_out,
                                        "score": (t_in if c_in_in else t_in + t_cr + t_cw) + (t_out if r_in_out else t_out + t_reason),
                                    }
                                    first_t = ts if first_t is None else min(first_t, ts)
                                    last_t = ts if last_t is None else max(last_t, ts)
                            continue

                        if rtype != "message":
                            continue

                        msg = rec.get("message")
                        if not isinstance(msg, dict):
                            continue
                        mts = parse_iso_to_utc_str(msg.get("timestamp")) or ts
                        if not mts or not in_buffered_year_window(mts, year):
                            continue
                        first_t = mts if first_t is None else min(first_t, mts)
                        last_t = mts if last_t is None else max(last_t, mts)

                        role = str(msg.get("role") or "").lower()
                        entry_id = rec.get("id")

                        if role == "user":
                            uid = str(entry_id or f"{path_tag}:{native_sid}:u:{line_idx}")
                            act_rows.append({"native_id": f"root:{root_sid}:u:{uid}", "t": mts, "kind": "prompt", "name": None})
                        elif role == "toolresult":
                            tname = str(msg.get("toolName") or "").strip()
                            tcid = str(msg.get("toolCallId") or entry_id or f"{path_tag}:{native_sid}:tr:{line_idx}")
                            if tname:
                                act_rows.append({"native_id": f"root:{root_sid}:tool:{tcid}", "t": mts, "kind": "tool", "name": tname})
                        elif role == "assistant":
                            model_raw = msg.get("model") or cur_model
                            usage = msg.get("usage")
                            if isinstance(usage, dict):
                                parsed_u, u_err, u_mis = _resolve_pi_usage(usage)
                                if u_err:
                                    file_had_error = True
                                if u_mis:
                                    total_mismatch_count += 1
                                if parsed_u is not None:
                                    t_in, t_out, t_cr, t_cw, t_reason, c_in_in, r_in_out = parsed_u
                                    resp_id = msg.get("responseId") or rec.get("responseId")
                                    if entry_id:
                                        # Tree entry ID is shared across forked prefixes even if one side omits responseId,
                                        # and scoping by root_sid prevents unrelated sessions from colliding on short IDs.
                                        nat_k = f"root:{root_sid}:entry:{entry_id}"
                                        dedup_mode = "strong"
                                    elif resp_id:
                                        nat_k = f"resp:{resp_id}"
                                        dedup_mode = "strong"
                                    else:
                                        nat_k = f"weak:{path_tag}:{native_sid}:a:{line_idx}"
                                        dedup_mode = "weak"
                                    score = (t_in if c_in_in else t_in + t_cr + t_cw) + (t_out if r_in_out else t_out + t_reason)
                                    prev = usage_by_key.get(nat_k)
                                    if prev is None or score >= prev["score"]:
                                        usage_by_key[nat_k] = {
                                            "native_id": nat_k,
                                            "dedup": dedup_mode,
                                            "t": mts,
                                            "model_raw": str(model_raw) if model_raw else None,
                                            "in": t_in,
                                            "out": t_out,
                                            "cache_r": t_cr,
                                            "cache_w": t_cw,
                                            "reason": t_reason,
                                            "cache_in_input": c_in_in,
                                            "reason_in_output": r_in_out,
                                            "score": score,
                                        }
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
                is_subagent=False,
            )
            res.sessions += 1

            for u in usage_by_key.values():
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

        if res.parse_errors > 0:
            res.warnings.append(f"pi_parse_errors: {res.parse_errors} session file(s) had malformed lines or usage values")
        if total_mismatch_count > 0:
            res.warnings.append(f"pi_total_mismatch: {total_mismatch_count} usage row(s) had unrecognized totalTokens relation")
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
