"""Independent Private DTO and Allowlist-Only Public Projection builders."""

from __future__ import annotations

import re
from typing import Any

from aiyear import SCHEMA_PRIVATE, SCHEMA_PUBLIC
from aiyear.privacy.model_filter import PublicLabelMapper, validate_explicit_allow_skill

PUBLIC_SKILL_SAFE_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,60}$", re.IGNORECASE)
UNIFORM_BLUR_WIDTH_PX = 132


def _sanitize_skill_name(name: str, allowed_skills: set[str], private_tokens: set[str], idx: int) -> str:
    """Default-redact public skill names to SKILL-NN unless explicitly allowlisted and safe."""
    n = name.strip()
    low = n.lower()
    if low not in allowed_skills:
        return f"SKILL-{idx:02d}"
    ok, clean = validate_explicit_allow_skill(n, private_tokens)
    if not ok:
        return f"SKILL-{idx:02d}"
    return clean


_HARNESS_TOKEN_FIELDS = ("tokens_input", "tokens_cached", "tokens_output", "tokens_reasoning")
_SPEED_TIERS = ("fast", "ultrafast", "priority")


def _harness_token_fields(row: dict[str, Any]) -> dict[str, int]:
    return {k: int(row.get(k, 0) or 0) for k in _HARNESS_TOKEN_FIELDS}


def _summary_tokens_other(s_src: dict[str, Any]) -> int:
    """Exact remainder so input + output + other == tokens_measured (ribbon closure)."""
    return int(s_src["tokens_measured"]) - int(s_src["tokens_input"]) - int(s_src["tokens_output"])


def _records(canonical: dict[str, Any]) -> dict[str, int]:
    rec = canonical.get("records") or {}
    return {
        "peak_session_tokens": int(rec.get("peak_session_tokens", 0) or 0),
        "longest_session_sec": int(rec.get("longest_session_sec", 0) or 0),
    }


def _speed_sessions(canonical: dict[str, Any]) -> dict[str, int]:
    src = canonical.get("speed_modes_sessions") or {}
    return {k: int(src.get(k, 0) or 0) for k in _SPEED_TIERS}


def _skills_meta(canonical: dict[str, Any]) -> dict[str, int]:
    skills = canonical.get("skills") or []
    return {
        "total_invocations": sum(int(s.get("count", 0) or 0) for s in skills),
        "unique": len(skills),
    }


def _daily_rows(canonical: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "date": str(d["date"]),
            "month": int(d["month"]),
            "weekday": int(d["weekday"]),
            "sessions": int(d["sessions"]),
            "main_sessions": int(d.get("main_sessions", d["sessions"]) or 0),
            "tokens": int(d["tokens"]),
            "events": int(d["events"]),
        }
        for d in canonical["daily"]
    ]


def build_private_dto(canonical: dict[str, Any], *, canary: str) -> dict[str, Any]:
    """Build full unredacted Personal Edition DTO with canary marker."""
    return {
        "schema_version": SCHEMA_PRIVATE,
        "edition": "private",
        "canary": canary,
        "year": int(canonical["year"]),
        "timezone": str(canonical["timezone"]),
        "as_of": str(canonical["as_of"]),
        "profile": dict(canonical["profile"]),
        "hero": dict(canonical["hero"]),
        "summary": {**dict(canonical["summary"]), "tokens_other": _summary_tokens_other(canonical["summary"])},
        "daily": _daily_rows(canonical),
        "monthly": list(canonical["monthly"]),
        "weekdays": list(canonical["weekdays"]),
        "hourly": list(canonical["hourly"]),
        "harnesses": [
            {
                "harness": h["harness"],
                "label": h["harness"],
                "sessions": int(h["sessions"]),
                "main_sessions": int(h["main_sessions"]),
                "subagent_sessions": int(h["subagent_sessions"]),
                "tokens": int(h["tokens"]),
                "events": int(h["events"]),
                **_harness_token_fields(h),
            }
            for h in canonical["harnesses"]
        ],
        "models": [
            {
                "model": m["model_raw"],
                "tokens": int(m["tokens"]),
                "events": int(m["events"]),
                "sessions": int(m["sessions"]),
            }
            for m in canonical["models"][:12]
        ],
        "models_meta": {
            "distinct_count": len(canonical["models"]),
            "tail_tokens": sum(int(m["tokens"]) for m in canonical["models"][12:]),
        },
        "skills": [
            {"name": str(s["name"]), "count": int(s["count"]), "sessions": int(s.get("sessions", 0) or 0)}
            for s in canonical["skills"][:12]
        ],
        "skills_meta": _skills_meta(canonical),
        "projects": [
            {
                "rank": idx + 1,
                "label": p["display_name"],
                "redacted": False,
                "blur_width": None,
                "sessions": int(p["sessions"]),
                "tokens": int(p["tokens"]),
                "events": int(p["events"]),
                "active_days": int(p.get("active_days", 0) or 0),
                "harness_count": int(p.get("harness_count", 0) or 0),
                "model_count": int(p.get("model_count", 0) or 0),
            }
            for idx, p in enumerate(canonical["projects"][:10])
        ],
        "speed_modes": dict(canonical["speed_modes"]),
        "speed_modes_sessions": _speed_sessions(canonical),
        "records": _records(canonical),
        "coverage": {
            "shards_loaded": int(canonical["coverage"]["shards_loaded"]),
            "files_parsed": int(canonical["coverage"]["files_parsed"]),
            "files_seen": int(canonical["coverage"]["files_seen"]),
            "parse_errors": int(canonical["coverage"]["parse_errors"]),
            "observed_harnesses": int(canonical["summary"]["observed_harnesses"]),
        },
    }


def build_public_projection(
    canonical: dict[str, Any],
    *,
    explicit_allow_models: list[str] | None = None,
    explicit_allow_skills: list[str] | None = None,
    private_tokens: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct an allowlist-only Public Projection (zero raw project names, paths, hostnames, or session IDs).

    Returns (public_dataset, projection_meta).
    """
    ptoks = set(private_tokens or set())
    for p in canonical.get("projects", []):
        dn = str(p.get("display_name") or "").strip()
        if dn:
            ptoks.add(dn)

    allowed_skills: set[str] = set()
    for sk in explicit_allow_skills or []:
        ok, clean = validate_explicit_allow_skill(sk, ptoks)
        if ok:
            allowed_skills.add(clean.lower())

    mapper = PublicLabelMapper(explicit_allow_models=explicit_allow_models, private_tokens=ptoks)
    pub_harnesses, redacted_harnesses = mapper.map_harnesses(canonical["harnesses"])
    pub_models, redacted_models, top_model_redacted = mapper.map_models(canonical["models"])

    # Strict allowlist construction — never copy dicts blindly from canonical
    pub_projects: list[dict[str, Any]] = []
    for idx, p in enumerate(canonical["projects"][:10]):
        pub_projects.append(
            {
                "rank": idx + 1,
                "label": f"PROJECT-{idx + 1:02d}",
                "redacted": True,
                "blur_width": UNIFORM_BLUR_WIDTH_PX,
                "sessions": int(p["sessions"]),
                "tokens": int(p["tokens"]),
                "events": int(p["events"]),
                "active_days": int(p.get("active_days", 0) or 0),
                "harness_count": int(p.get("harness_count", 0) or 0),
                "model_count": int(p.get("model_count", 0) or 0),
            }
        )

    pub_skills: list[dict[str, Any]] = []
    for idx, s in enumerate(canonical["skills"][:10]):
        pub_skills.append(
            {
                "name": _sanitize_skill_name(str(s["name"]), allowed_skills, ptoks, idx + 1),
                "count": int(s["count"]),
                "sessions": int(s.get("sessions", 0) or 0),
            }
        )

    hero_src = canonical["hero"]
    pub_hero = {
        "mode": str(hero_src["mode"]),
        "headline_tokens": int(hero_src["headline_tokens"]),
        "is_approximate": bool(hero_src["is_approximate"]),
        "local_measured_tokens": int(hero_src["local_measured_tokens"]),
        "official_tokens": int(hero_src["official_tokens"]),
        "segments": [
            {
                "label": str(seg["label"]),
                "tokens": int(seg["tokens"]),
                "style": str(seg["style"]),
                "provenance": str(seg["provenance"]),
            }
            for seg in hero_src.get("segments", [])
        ],
    }

    s_src = canonical["summary"]
    pub_summary = {
        "sessions": int(s_src["sessions"]),
        "main_sessions": int(s_src["main_sessions"]),
        "subagent_sessions": int(s_src["subagent_sessions"]),
        "tokens_measured": int(s_src["tokens_measured"]),
        "tokens_input": int(s_src["tokens_input"]),
        "tokens_cached": int(s_src["tokens_cached"]),
        "tokens_output": int(s_src["tokens_output"]),
        "tokens_reasoning": int(s_src["tokens_reasoning"]),
        "tokens_other": _summary_tokens_other(s_src),
        "cache_hit_pct": float(s_src["cache_hit_pct"]) if s_src["cache_hit_pct"] is not None else None,
        "events": int(s_src["events"]),
        "active_days": int(s_src["active_days"]),
        "longest_streak": int(s_src["longest_streak"]),
        "current_streak": int(s_src["current_streak"]),
        "observed_harnesses": int(s_src["observed_harnesses"]),
        "total_projects": int(s_src["total_projects"]),
    }

    pub_daily = _daily_rows(canonical)
    pub_monthly = [
        {
            "month": int(m["month"]),
            "label": str(m["label"]),
            "sessions": int(m["sessions"]),
            "tokens": int(m["tokens"]),
            "events": int(m["events"]),
            "active_days": int(m["active_days"]),
        }
        for m in canonical["monthly"]
    ]
    pub_weekdays = [
        {
            "weekday": int(w["weekday"]),
            "label": str(w["label"]),
            "sessions": int(w["sessions"]),
            "tokens": int(w["tokens"]),
            "events": int(w["events"]),
        }
        for w in canonical["weekdays"]
    ]
    pub_hourly = [
        {
            "hour": int(h["hour"]),
            "label": str(h["label"]),
            "sessions": int(h["sessions"]),
            "tokens": int(h["tokens"]),
        }
        for h in canonical["hourly"]
    ]

    prof = canonical["profile"]
    public_dataset = {
        "schema_version": SCHEMA_PUBLIC,
        "edition": "public",
        "year": int(canonical["year"]),
        "timezone": str(canonical["timezone"]),
        "as_of": str(canonical["as_of"]),
        "profile": {
            "display_name": str(prof["display_name"])[:40],
            "handle": str(prof["handle"])[:40],
            "tagline": str(prof["tagline"])[:80],
        },
        "hero": pub_hero,
        "summary": pub_summary,
        "daily": pub_daily,
        "monthly": pub_monthly,
        "weekdays": pub_weekdays,
        "hourly": pub_hourly,
        "harnesses": pub_harnesses,
        "models": pub_models[:12],
        "models_meta": {
            "distinct_count": len(pub_models),
            "tail_tokens": sum(int(m["tokens"]) for m in pub_models[12:]),
        },
        "skills": pub_skills,
        "skills_meta": _skills_meta(canonical),
        "projects": pub_projects,
        "speed_modes": {
            "fast": int(canonical["speed_modes"].get("fast", 0)),
            "ultrafast": int(canonical["speed_modes"].get("ultrafast", 0)),
            "priority": int(canonical["speed_modes"].get("priority", 0)),
        },
        "speed_modes_sessions": _speed_sessions(canonical),
        "records": _records(canonical),
        "coverage": {
            "observed_harnesses": int(s_src["observed_harnesses"]),
            "files_parsed": int(canonical["coverage"]["files_parsed"]),
            "parse_errors": int(canonical["coverage"]["parse_errors"]),
        },
    }

    meta = {
        "redacted_models": redacted_models,
        "redacted_harnesses_count": redacted_harnesses,
        "top_model_redacted": top_model_redacted,
        "project_count": len(pub_projects),
        "uniform_blur_width": UNIFORM_BLUR_WIDTH_PX,
    }
    return public_dataset, meta
