"""Single-core cumulative-to-delta token normalizer with reset & carryover anomaly isolation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def compute_event_total(
    tok_in: int,
    tok_out: int,
    cache_r: int,
    cache_w: int,
    reason: int,
    *,
    cache_in_input: bool,
    reason_in_output: bool,
) -> int:
    """Compute canonical total tokens respecting provider inclusion semantics."""
    total = max(0, tok_in) + max(0, tok_out)
    if not cache_in_input:
        total += max(0, cache_r) + max(0, cache_w)
    if not reason_in_output:
        total += max(0, reason)
    return total


@dataclass
class NormalizedUsage:
    k: str
    session_uid: str
    harness: str
    t_utc: str
    model_raw: str | None
    tok_in: int
    tok_out: int
    cache_r: int
    cache_w: int
    reason: int
    total: int
    cache_in_input: bool
    reason_in_output: bool
    service_tier: str | None
    anomaly: str | None = None


# Threshold for flagging suspicious single-event carryover jumps (e.g. Codex parent-child carryover)
CARRYOVER_JUMP_THRESHOLD = 500_000_000  # 500M tokens in a single delta step


def normalize_usage_stream(raw_events: list[dict[str, Any]]) -> tuple[list[NormalizedUsage], list[dict[str, Any]]]:
    """Convert mixed delta and cumulative usage events into strictly non-negative delta records.

    For `tok_mode == 'cumulative'`, events are grouped by `(session_uid, counter_scope)` and sorted by `(t_utc, k)`.
    Negative deltas signal a counter reset (new baseline). Unbounded carryover anomalies are quarantined.
    """
    out: list[NormalizedUsage] = []
    anomalies: list[dict[str, Any]] = []

    cumulative_groups: dict[tuple[str, str], list[tuple[int, dict[str, Any]]]] = {}

    for row_idx, ev in enumerate(raw_events):
        if ev.get("tok_mode") == "cumulative":
            grp_key = (str(ev["session_uid"]), str(ev.get("counter_scope") or "session"))
            cumulative_groups.setdefault(grp_key, []).append((row_idx, ev))
            continue

        c_in = bool(ev.get("cache_in_input", False))
        r_in = bool(ev.get("reason_in_output", True))
        t_in = max(0, int(ev.get("tok_in", 0)))
        t_out = max(0, int(ev.get("tok_out", 0)))
        cr = max(0, int(ev.get("cache_r", 0)))
        cw = max(0, int(ev.get("cache_w", 0)))
        rs = max(0, int(ev.get("reason", 0)))
        tot = compute_event_total(t_in, t_out, cr, cw, rs, cache_in_input=c_in, reason_in_output=r_in)
        out.append(
            NormalizedUsage(
                k=str(ev["k"]),
                session_uid=str(ev["session_uid"]),
                harness=str(ev["harness"]),
                t_utc=str(ev["t_utc"]),
                model_raw=ev.get("model_raw"),
                tok_in=t_in,
                tok_out=t_out,
                cache_r=cr,
                cache_w=cw,
                reason=rs,
                total=tot,
                cache_in_input=c_in,
                reason_in_output=r_in,
                service_tier=ev.get("service_tier"),
            )
        )

    for (sid, scope), indexed_rows in cumulative_groups.items():
        # Deterministic ordering independent of workspace HMAC key `k`:
        # sort by (t_utc, seq if present else input_order, input_order).
        indexed_rows.sort(
            key=lambda item: (
                str(item[1]["t_utc"]),
                int(item[1]["seq"]) if item[1].get("seq") is not None else item[0],
                item[0],
            )
        )
        rows = [item[1] for item in indexed_rows]
        prev_in = 0
        prev_out = 0
        prev_cr = 0
        prev_cw = 0
        prev_rs = 0
        prev_tot = 0
        first_seen = True
        reset_count = 0

        for ev in rows:
            c_in = bool(ev.get("cache_in_input", True))
            r_in = bool(ev.get("reason_in_output", True))
            cur_in = max(0, int(ev.get("tok_in", 0)))
            cur_out = max(0, int(ev.get("tok_out", 0)))
            cur_cr = max(0, int(ev.get("cache_r", 0)))
            cur_cw = max(0, int(ev.get("cache_w", 0)))
            cur_rs = max(0, int(ev.get("reason", 0)))
            cur_tot = compute_event_total(cur_in, cur_out, cur_cr, cur_cw, cur_rs, cache_in_input=c_in, reason_in_output=r_in)

            # Explicit reset flag or counter drop below previous cumulative reading
            explicit_reset = bool(ev.get("reset", False))
            is_reset = (not first_seen) and (explicit_reset or cur_tot < prev_tot or cur_in < prev_in or cur_out < prev_out)
            if first_seen or is_reset:
                d_in, d_out, d_cr, d_cw, d_rs = cur_in, cur_out, cur_cr, cur_cw, cur_rs
                d_tot = cur_tot
                if is_reset:
                    reset_count += 1
                    anomalies.append(
                        {
                            "kind": "counter_reset",
                            "session_uid": sid,
                            "scope": scope,
                            "t_utc": ev["t_utc"],
                            "prev_total": prev_tot,
                            "new_total": cur_tot,
                        }
                    )
            else:
                d_in = max(0, cur_in - prev_in)
                d_out = max(0, cur_out - prev_out)
                d_cr = max(0, cur_cr - prev_cr)
                d_cw = max(0, cur_cw - prev_cw)
                d_rs = max(0, cur_rs - prev_rs)
                d_tot = compute_event_total(d_in, d_out, d_cr, d_cw, d_rs, cache_in_input=c_in, reason_in_output=r_in)

            prev_in, prev_out, prev_cr, prev_cw, prev_rs, prev_tot = cur_in, cur_out, cur_cr, cur_cw, cur_rs, cur_tot
            first_seen = False

            # Quarantine unbounded carryover spikes (e.g. inherited cumulative counter from a parent session)
            if d_tot >= CARRYOVER_JUMP_THRESHOLD:
                anomalies.append(
                    {
                        "kind": "carryover_quarantined",
                        "session_uid": sid,
                        "scope": scope,
                        "t_utc": ev["t_utc"],
                        "quarantined_tokens": d_tot,
                    }
                )
                continue

            if d_tot == 0 and d_in == 0 and d_out == 0:
                continue

            out.append(
                NormalizedUsage(
                    k=str(ev["k"]),
                    session_uid=sid,
                    harness=str(ev["harness"]),
                    t_utc=str(ev["t_utc"]),
                    model_raw=ev.get("model_raw"),
                    tok_in=d_in,
                    tok_out=d_out,
                    cache_r=d_cr,
                    cache_w=d_cw,
                    reason=d_rs,
                    total=d_tot,
                    cache_in_input=c_in,
                    reason_in_output=r_in,
                    service_tier=ev.get("service_tier"),
                )
            )

    return out, anomalies
