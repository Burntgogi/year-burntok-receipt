"""Single canonical timezone derivation for daily/monthly/weekday/hourly/15m-bucket series."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def load_zoneinfo(tz_name: str) -> tzinfo:
    if tz_name.strip().upper() in ("UTC", "ETC/UTC", "Z"):
        return timezone.utc
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise RuntimeError(
            f"Timezone '{tz_name}' unavailable. On Windows, install `tzdata` (`pip install tzdata`)."
        ) from exc


def parse_utc(utc_iso: str) -> datetime:
    s = utc_iso.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_local_dt(utc_iso: str, tz: tzinfo) -> datetime:
    return parse_utc(utc_iso).astimezone(tz)


def derive_calendar_series(
    *,
    year: int,
    tz_name: str,
    sessions: list[dict[str, Any]],
    usage_events: list[Any],
) -> dict[str, Any]:
    """Derive daily, monthly, weekday (Mon=0..Sun=6), hourly (0..23), streaks, and 15m buckets from ONE timezone."""
    tz = load_zoneinfo(tz_name)
    start_date = date(year, 1, 1)
    end_date = date(year, 12, 31)
    total_days = (end_date - start_date).days + 1

    daily_map: dict[str, dict[str, Any]] = {}
    for i in range(total_days):
        d = start_date + timedelta(days=i)
        ds = d.isoformat()
        daily_map[ds] = {
            "date": ds,
            "month": d.month,
            "weekday": d.weekday(),  # 0=Mon .. 6=Sun
            "sessions": 0,
            "main_sessions": 0,
            "tokens": 0,
            "events": 0,
        }

    hourly_sessions = [0] * 24
    hourly_tokens = [0] * 24
    buckets_15m: dict[tuple[int, str], int] = {}

    in_year_sessions = 0
    latest_date: str | None = None

    for s in sessions:
        dt = to_local_dt(s["first_t"], tz)
        if dt.year != year:
            continue
        ds = dt.date().isoformat()
        daily_map[ds]["sessions"] += 1
        if not s.get("is_subagent"):
            daily_map[ds]["main_sessions"] += 1
        hourly_sessions[dt.hour] += 1
        in_year_sessions += 1
        if latest_date is None or ds > latest_date:
            latest_date = ds

    in_year_tokens = 0
    in_year_events = 0
    for u in usage_events:
        dt = to_local_dt(u.t_utc, tz)
        if dt.year != year:
            continue
        ds = dt.date().isoformat()
        daily_map[ds]["tokens"] += u.total
        daily_map[ds]["events"] += 1
        hourly_tokens[dt.hour] += u.total
        in_year_tokens += u.total
        in_year_events += 1
        if latest_date is None or ds > latest_date:
            latest_date = ds
        t15 = int(dt.astimezone(timezone.utc).timestamp()) // 900
        mkey = u.model_raw or "unknown"
        buckets_15m[(t15, mkey)] = buckets_15m.get((t15, mkey), 0) + u.total

    daily_list = [daily_map[(start_date + timedelta(days=i)).isoformat()] for i in range(total_days)]

    # Derive monthly and weekday strictly from daily_list to guarantee 100% arithmetic identity
    monthly = [{"month": m, "label": f"{m:02d}", "sessions": 0, "tokens": 0, "events": 0, "active_days": 0} for m in range(1, 13)]
    weekday_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    weekdays = [{"weekday": w, "label": weekday_names[w], "sessions": 0, "tokens": 0, "events": 0} for w in range(7)]

    active_days = 0
    longest_streak = 0
    cur_streak = 0
    for row in daily_list:
        m = monthly[row["month"] - 1]
        m["sessions"] += row["sessions"]
        m["tokens"] += row["tokens"]
        m["events"] += row["events"]

        wd = weekdays[row["weekday"]]
        wd["sessions"] += row["sessions"]
        wd["tokens"] += row["tokens"]
        wd["events"] += row["events"]

        is_active = (row["sessions"] > 0) or (row["tokens"] > 0)
        if is_active:
            active_days += 1
            m["active_days"] += 1
            cur_streak += 1
            if cur_streak > longest_streak:
                longest_streak = cur_streak
        else:
            cur_streak = 0

    # Current streak ending at latest_date
    trailing_streak = 0
    if latest_date:
        cur_d = date.fromisoformat(latest_date)
        while cur_d >= start_date:
            row = daily_map[cur_d.isoformat()]
            if row["sessions"] > 0 or row["tokens"] > 0:
                trailing_streak += 1
                cur_d -= timedelta(days=1)
            else:
                break

    hourly = [
        {"hour": h, "label": f"{h:02d}", "sessions": hourly_sessions[h], "tokens": hourly_tokens[h]}
        for h in range(24)
    ]

    return {
        "year": year,
        "timezone": tz_name,
        "as_of": latest_date or f"{year}-12-31",
        "in_year_sessions": in_year_sessions,
        "in_year_tokens": in_year_tokens,
        "in_year_events": in_year_events,
        "active_days": active_days,
        "longest_streak": longest_streak,
        "current_streak": trailing_streak,
        "daily": daily_list,
        "monthly": monthly,
        "weekdays": weekdays,
        "hourly": hourly,
        "bucket_15m_count": len(buckets_15m),
    }
