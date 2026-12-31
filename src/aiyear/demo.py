"""Zero-PII synthetic demo shard generator for `aiyear demo` and examples/demo."""

from __future__ import annotations

import math
import random
import tempfile
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from aiyear.adapters.base import IdentityCollector, ShardWriter
from aiyear.config import AiyearConfig, ProfileConfig
from aiyear.core.merge import merge_and_reconcile
from aiyear.crypto import KeyRing, ensure_private_dir
from aiyear.render.builder import build_dual_editions

# harness -> (share, [(model, share)], cache_in_input, reason_in_output, subagent_probability)
_HARNESSES: dict[str, tuple[float, list[tuple[str, float]], bool, bool, float]] = {
    "codex": (0.30, [("gpt-5-codex", 0.55), ("gpt-5", 0.25), ("gpt-4.1", 0.20)], True, True, 0.62),
    "claude_code": (0.34, [("claude-opus-4-5", 0.6), ("claude-sonnet-4-5", 0.28), ("claude-haiku-4-5", 0.12)], False, True, 0.33),
    "opencode": (0.18, [("qwen3-coder", 0.4), ("glm-4.7", 0.3), ("deepseek-v3", 0.3)], True, True, 0.30),
    "gemini_cli": (0.12, [("gemini-2.5-pro", 0.7), ("gemini-2.5-flash", 0.3)], True, False, 0.20),
    "cursor": (0.06, [("grok-3", 1.0)], True, True, 0.10),
}
_PROJECTS = [
    "aurora-compiler", "swiss-grid-kit", "edge-router", "ledger-core", "vector-studio", "pulse-monitor",
    "atlas-docs", "harbor-api", "nimbus-cli", "quartz-ui", "delta-sync", "orbit-lab",
]
_SKILLS = [
    ("verification-before-completion", 0.26), ("test-driven-development", 0.20), ("systematic-debugging", 0.17),
    ("writing-plans", 0.12), ("code-review", 0.10), ("executing-plans", 0.08), ("brainstorming", 0.05),
    ("frontend-design", 0.02),
]
# Relative session-start likelihood per local hour (late-morning, afternoon and late-night peaks)
_HOUR_WEIGHTS = [
    0.9, 0.7, 0.45, 0.25, 0.12, 0.08, 0.1, 0.2, 0.45, 0.8, 1.15, 1.25,
    0.9, 1.1, 1.35, 1.4, 1.3, 1.05, 0.8, 0.75, 0.95, 1.2, 1.3, 1.1,
]
_LOCAL_UTC_OFFSET_H = 9  # synthetic wall clock is Asia/Seoul


def _iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_synthetic_workspace(workspace: Path, year: int = 2026) -> tuple[AiyearConfig, KeyRing, set[str]]:
    """Populate workspace with realistic, deterministic, 100% synthetic shards (zero real user data).

    Models a plausible working year: slow January ramp, weekday/weekend rhythm, two quiet breaks, spring and
    autumn crunches, day/night hour peaks, sub-agent fan-out, several models per harness, skills and tiers.
    """
    ensure_private_dir(workspace)
    keyring = KeyRing.load_or_create(workspace)
    host_ref = keyring.host_ref("demo-workstation")
    shards_dir = ensure_private_dir(workspace / "shards")
    ident_dir = ensure_private_dir(workspace / "identity")
    rng = random.Random(20260101 + year)

    identity = IdentityCollector()
    proj_keys: list[str] = []
    for p in _PROJECTS:
        ck = f"git:example.invalid/demo/{p}"
        pk = keyring.project_key(ck)
        identity.record(pk, p, ck)
        proj_keys.append(pk)
    identity.save(ident_dir / f"{host_ref}.identity.PRIVATE.json")
    proj_weights = [1.0 / (i + 1) ** 0.85 for i in range(len(_PROJECTS))]

    writers: dict[str, ShardWriter] = {}
    per_harness_sessions: dict[str, int] = {}
    for h_name in _HARNESSES:
        writers[h_name] = ShardWriter(
            shards_dir / f"{host_ref}.{h_name}.shard.ndjson.gz",
            shard_id=f"sh_demo_{h_name}_{year}",
            host_ref=host_ref,
            harness=h_name,
            adapter_ver="1.0.0",
            origin="builtin",
            salt_scope="workspace",
        )
        per_harness_sessions[h_name] = 0

    h_names = list(_HARNESSES)
    h_weights = [v[0] for v in _HARNESSES.values()]
    start = date(year, 1, 1)
    last_day = date(year, 12, 12)
    breaks = [(date(year, 2, 14), date(year, 2, 19)), (date(year, 8, 3), date(year, 8, 9))]
    seq = 0
    ev_seq = 0
    d = start
    while d <= last_day:
        doy = (d - start).days
        ramp = min(1.0, 0.3 + doy / 55)
        wave = 1.0 + 1.1 * math.exp(-((d.month - 4.2) ** 2) / 1.3) + 0.8 * math.exp(-((d.month - 10.3) ** 2) / 1.6)
        weekend = d.weekday() >= 5
        p_active = (0.5 if weekend else 0.94) * min(1.0, ramp + 0.25)
        if any(a <= d <= b for a, b in breaks):
            p_active = 0.06
        if rng.random() > p_active:
            d += timedelta(days=1)
            continue
        mean = 6.5 * ramp * wave * (0.55 if weekend else 1.0)
        n_main = max(1, int(round(rng.gammavariate(2.4, mean / 2.4))))
        for _ in range(n_main):
            h_name = rng.choices(h_names, weights=h_weights)[0]
            _share, models, c_in, r_in, sub_p = _HARNESSES[h_name]
            writer = writers[h_name]
            hour = rng.choices(range(24), weights=_HOUR_WEIGHTS)[0]
            local_start = datetime(d.year, d.month, d.day, hour, rng.randrange(60), rng.randrange(60))
            dur_min = int(min(60 * 30, rng.lognormvariate(3.3, 1.05)))
            pk = proj_keys[rng.choices(range(len(_PROJECTS)), weights=proj_weights)[0]]
            model = rng.choices([m for m, _ in models], weights=[w for _, w in models])[0]
            tier = None
            if h_name == "codex":
                r = rng.random()
                tier = "priority" if r < 0.09 else ("ultrafast" if r < 0.12 else ("fast" if r < 0.15 else None))
            n_sub = rng.choice((1, 1, 2, 3, 4)) if rng.random() < sub_p else 0
            parent_uid: str | None = None
            for j in range(1 + n_sub):
                seq += 1
                is_sub = j > 0
                sid = keyring.session_uid(h_name, f"demo-sess-{seq:06d}")
                if not is_sub:
                    parent_uid = sid
                s_local = local_start + timedelta(minutes=j * rng.randrange(1, 9))
                s_dur = dur_min if not is_sub else max(2, int(dur_min * rng.uniform(0.1, 0.5)))
                first_utc = s_local - timedelta(hours=_LOCAL_UTC_OFFSET_H)
                last_utc = first_utc + timedelta(minutes=s_dur)
                writer.write_session(
                    session_uid=sid,
                    project_key=pk,
                    source_id=f"src_{h_name}_01",
                    first_t=_iso_utc(first_utc),
                    last_t=_iso_utc(last_utc),
                    parent_uid=parent_uid if is_sub else None,
                    is_subagent=is_sub,
                    service_tier=tier,
                )
                per_harness_sessions[h_name] += 1
                n_ev = 1 + min(7, int(rng.expovariate(1 / 2.2)))
                for e in range(n_ev):
                    ev_seq += 1
                    t_ev = first_utc + timedelta(minutes=int(s_dur * (e + 0.5) / n_ev))
                    scale = wave * rng.lognormvariate(0.0, 0.6) * (0.45 if is_sub else 1.0)
                    tok_in = int(260_000 * scale)
                    cache_r = int(tok_in * rng.uniform(0.82, 0.95))
                    cache_w = 0 if c_in else int(tok_in * 0.03)
                    if not c_in:
                        tok_in = max(1, tok_in - cache_r)  # cache reported separately from input
                    tok_out = int(6_800 * scale * rng.uniform(0.6, 1.4))
                    reason = int(tok_out * rng.uniform(0.2, 0.5))
                    writer.write_usage(
                        k=keyring.event_key(h_name, f"demo-msg-{ev_seq:07d}"),
                        dedup="strong",
                        session_uid=sid,
                        t=_iso_utc(t_ev),
                        model_raw=model,
                        tok_in=tok_in,
                        tok_out=tok_out,
                        cache_r=cache_r,
                        cache_w=cache_w,
                        reason=reason,
                        cache_in_input=c_in,
                        reason_in_output=r_in,
                        tok_mode="delta",
                        service_tier=tier,
                    )
                if not is_sub and rng.random() < 0.34:
                    for _k in range(rng.choice((1, 1, 1, 2, 3))):
                        ev_seq += 1
                        writer.write_act(
                            k=keyring.act_key(h_name, f"demo-sk-{ev_seq:07d}"),
                            session_uid=sid,
                            t=_iso_utc(first_utc + timedelta(minutes=1)),
                            kind="skill",
                            name=rng.choices([s for s, _ in _SKILLS], weights=[w for _, w in _SKILLS])[0],
                        )
        d += timedelta(days=1)

    for h_name, writer in writers.items():
        n = per_harness_sessions[h_name]
        writer.write_source(
            source_id=f"src_{h_name}_01",
            bytes_total=2_048_000 + n * 900,
            files_seen=max(1, n),
            files_parsed=max(1, n),
            parse_errors=0,
            evidence_state="collected",
        )
        writer.close()

    cfg = AiyearConfig(
        year=year,
        timezone="Asia/Seoul",
        discovery="only",
        profile=ProfileConfig(
            display_name="Demo Builder",
            handle="@aiyear-demo",
            tagline="Synthetic zero-PII annual AI ledger",
        ),
    )
    return cfg, keyring, set(_PROJECTS)


def run_demo(out_public_dir: Path | None = None, *, year: int = 2026, render_png: bool = True) -> dict[str, Any]:
    """Run full compile + triple public verification pipeline on synthetic data."""
    with tempfile.TemporaryDirectory(prefix="aiyear_demo_") as tmp:
        ws = Path(tmp) / "ws"
        cfg, keyring, proj_names = generate_synthetic_workspace(ws, year=year)
        canonical = merge_and_reconcile(ws, cfg)
        res = build_dual_editions(
            canonical,
            workspace=ws,
            canary=keyring.canary,
            private_denylist=proj_names | {"demo-workstation"},
            explicit_allow_skills=[s for s, _ in _SKILLS],
            render_png=render_png,
            require_png=False,
        )
        if out_public_dir and res["result"] == "PASS":
            import shutil

            out_public_dir.parent.mkdir(parents=True, exist_ok=True)
            if out_public_dir.exists():
                shutil.rmtree(out_public_dir)
            shutil.copytree(Path(res["public_dir"]), out_public_dir)
            res["copied_demo_public_dir"] = str(out_public_dir.resolve())
        return res
