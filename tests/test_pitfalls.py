"""Regression tests locking all 14 battle-tested data & privacy pitfalls plus contract invariants."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from aiyear.adapters.base import IdentityCollector, ShardWriter
from aiyear.adapters.claude_code import ClaudeCodeAdapter
from aiyear.adapters.codex import CodexAdapter
from aiyear.adapters.opencode import OpenCodeAdapter
from aiyear.config import AiyearConfig, OfficialSnapshot
from aiyear.core.counters import CARRYOVER_JUMP_THRESHOLD, normalize_usage_stream
from aiyear.core.figures import reconcile_hero_tokens
from aiyear.core.merge import import_offline_bundle, merge_and_reconcile
from aiyear.core.projects import canonicalize_path_str, is_home_or_non_project_path
from aiyear.core.timezone import derive_calendar_series
from aiyear.crypto import KeyRing, WorkspaceSecurityError, resolve_workspace_home
from aiyear.demo import generate_synthetic_workspace, run_demo
from aiyear.privacy.model_filter import PublicLabelMapper, is_closed_vocab_public_model, load_public_registry, normalize_model_raw
from aiyear.privacy.projection import UNIFORM_BLUR_WIDTH_PX, build_public_projection
from aiyear.privacy.verify import ascii_boundary_contains, verify_public_bundle
from aiyear.render.builder import build_dual_editions, check_non_interference, extract_template_baseline_tokens
from aiyear.snapshot import safe_sqlite_snapshot


# 1. shared_sqlite_bytes
def test_01_shared_sqlite_bytes_counted_once(tmp_path: Path) -> None:
    db = tmp_path / "opencode.db"
    con = sqlite3.connect(str(db))
    con.executescript(
        """
        CREATE TABLE project (id TEXT, worktree TEXT);
        CREATE TABLE session_v2 (id TEXT, parent_id TEXT, directory TEXT, project_id TEXT, time_created INTEGER, time_updated INTEGER);
        CREATE TABLE session_message (id TEXT, session_id TEXT, data TEXT, time_created INTEGER);
        INSERT INTO project VALUES ('p1', '/work/demo-app');
        """
    )
    for i in range(50):
        con.execute("INSERT INTO session_v2 VALUES (?,?,?,?,?,?)", (f"s{i}", None, "/work/demo-app", "p1", 1775000000000 + i * 1000, 1775000005000 + i * 1000))
    con.commit()
    con.close()
    actual_size = db.stat().st_size

    kr = KeyRing.ephemeral()
    writer = ShardWriter(tmp_path / "s.shard.ndjson.gz", shard_id="s1", host_ref=kr.host_ref("h"), harness="opencode", adapter_ver="1.0", origin="builtin", salt_scope="ephemeral")
    res = OpenCodeAdapter().collect([db], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=writer, identity=IdentityCollector(), seen_realpaths=set())
    writer.close()

    assert res.sessions == 50
    assert res.sources_bytes == actual_size  # Never 50 * actual_size


# 2. sqlite_live_wal
def test_02_sqlite_live_wal_online_backup(tmp_path: Path) -> None:
    db = tmp_path / "live.db"
    con = sqlite3.connect(str(db))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    con.execute("INSERT INTO items VALUES (1, 'committed_in_wal')")
    con.commit()
    try:
        with safe_sqlite_snapshot(db) as ro:
            rows = ro.execute("SELECT val FROM items").fetchall()
            assert rows == [("committed_in_wal",)]
            # Verify authorizer blocks writes on snapshot
            with pytest.raises(sqlite3.DatabaseError):
                ro.execute("INSERT INTO items VALUES (2, 'blocked')")
    finally:
        con.close()


# 3. home_as_project
def test_03_home_and_root_excluded_as_project() -> None:
    for bad in [r"C:\Users\alice", r"C:\Users\devuser", "/home/alice", "/Users/bob", "/root", "C:\\", "/", "/tmp/foo", "/work/550e8400-e29b-41d4-a716-446655440000"]:
        assert is_home_or_non_project_path(bad), f"Expected non-project: {bad}"
    assert not is_home_or_non_project_path(r"C:\work\aurora-engine")
    assert not is_home_or_non_project_path("/home/alice/projects/aurora-engine")


# 4. single_tz_boundary
def test_04_single_timezone_derivation_identities() -> None:
    # 2025-12-31T16:00:00Z is 2026-01-01 01:00:00 in Asia/Seoul (Thursday, weekday=3)
    sessions = [
        {"session_uid": "s1", "first_t": "2025-12-31T16:00:00Z"},
        {"session_uid": "s2", "first_t": "2025-12-31T14:59:59Z"},  # still 2025 in KST -> excluded
    ]
    cal = derive_calendar_series(year=2026, tz_name="Asia/Seoul", sessions=sessions, usage_events=[])
    assert cal["in_year_sessions"] == 1
    assert sum(m["sessions"] for m in cal["monthly"]) == 1
    assert sum(w["sessions"] for w in cal["weekdays"]) == 1
    assert cal["monthly"][0]["sessions"] == 1
    assert cal["weekdays"][3]["sessions"] == 1  # 2026-01-01 is Thursday
    assert cal["hourly"][1]["sessions"] == 1


# 5. skills_false_positive
def test_05_skills_catalog_text_ignored_only_structured_counted(tmp_path: Path) -> None:
    log = tmp_path / "sess.jsonl"
    lines = [
        {
            "type": "user",
            "uuid": "u1",
            "sessionId": "s1",
            "timestamp": "2026-04-02T01:00:00Z",
            "cwd": "/work/proj-a",
            "message": {"role": "user", "content": "Available skills: fake-skill-1, fake-skill-2, systematic-debugging"},
        },
        {
            "type": "assistant",
            "uuid": "a1",
            "requestId": "req1",
            "sessionId": "s1",
            "timestamp": "2026-04-02T01:00:05Z",
            "message": {
                "id": "m1",
                "model": "claude-sonnet-4-5",
                "content": [
                    {"type": "text", "text": "Available skills: fake-skill-99"},
                    {"type": "tool_use", "id": "tu1", "name": "Skill", "input": {"skill": "verification-before-completion"}},
                ],
                "usage": {"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 500, "cache_creation_input_tokens": 0},
            },
        },
    ]
    log.write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")

    ws = tmp_path / "ws"
    kr = KeyRing.load_or_create(ws)
    writer = ShardWriter(ws / "shards" / "h.claude.shard.ndjson.gz", shard_id="sh1", host_ref=kr.host_ref("h"), harness="claude_code", adapter_ver="1.0", origin="builtin", salt_scope="workspace")
    ClaudeCodeAdapter().collect([log], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=writer, identity=IdentityCollector(), seen_realpaths=set())
    writer.close()

    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["skills"] == [{"name": "verification-before-completion", "count": 1, "sessions": 1}]


# 6. codex_carryover_reset
def test_06_cumulative_reset_and_carryover_quarantine() -> None:
    events = [
        {"k": "k1", "session_uid": "s1", "harness": "codex", "t_utc": "2026-07-01T01:00:00Z", "model_raw": "gpt-5-codex", "tok_in": 1000, "tok_out": 200, "cache_r": 800, "cache_w": 0, "reason": 50, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
        {"k": "k2", "session_uid": "s1", "harness": "codex", "t_utc": "2026-07-01T01:05:00Z", "model_raw": "gpt-5-codex", "tok_in": 1500, "tok_out": 300, "cache_r": 1200, "cache_w": 0, "reason": 80, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
        # Counter reset (dropped to 400)
        {"k": "k3", "session_uid": "s1", "harness": "codex", "t_utc": "2026-07-01T01:10:00Z", "model_raw": "gpt-5-codex", "tok_in": 400, "tok_out": 100, "cache_r": 200, "cache_w": 0, "reason": 20, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
        # Unbounded carryover jump (>500M) -> quarantined
        {"k": "k4", "session_uid": "s1", "harness": "codex", "t_utc": "2026-07-01T01:15:00Z", "model_raw": "gpt-5-codex", "tok_in": CARRYOVER_JUMP_THRESHOLD + 5000, "tok_out": 100, "cache_r": 0, "cache_w": 0, "reason": 0, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
    ]
    norm, anomalies = normalize_usage_stream(events)
    assert [u.total for u in norm] == [1200, 600, 500]  # 1200 + (1800-1200) + 500; carryover excluded
    kinds = {a["kind"] for a in anomalies}
    assert "counter_reset" in kinds
    assert "carryover_quarantined" in kinds


# 7. fork_resume_dedup
def test_07_fork_resume_event_dedup_earliest_session(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(ws / "shards" / "h.codex.shard.ndjson.gz", shard_id="sh1", host_ref=kr.host_ref("h"), harness="codex", adapter_ver="1.0", origin="builtin", salt_scope="workspace")
    s_orig = kr.session_uid("codex", "orig")
    s_fork = kr.session_uid("codex", "fork")
    w.write_session(session_uid=s_orig, project_key=None, source_id="src1", first_t="2026-05-01T01:00:00Z", last_t="2026-05-01T02:00:00Z")
    w.write_session(session_uid=s_fork, project_key=None, source_id="src1", first_t="2026-05-01T03:00:00Z", last_t="2026-05-01T04:00:00Z")
    shared_k = kr.event_key("codex", "msg-shared-1")
    # Write fork FIRST, orig SECOND to prove earliest first_t wins regardless of arrival order
    w.write_usage(k=shared_k, dedup="strong", session_uid=s_fork, t="2026-05-01T01:05:00Z", model_raw="gpt-5-codex", tok_in=500, tok_out=100, cache_r=0, cache_w=0, reason=0, cache_in_input=True, reason_in_output=True, tok_mode="delta")
    w.write_usage(k=shared_k, dedup="strong", session_uid=s_orig, t="2026-05-01T01:05:00Z", model_raw="gpt-5-codex", tok_in=500, tok_out=100, cache_r=0, cache_w=0, reason=0, cache_in_input=True, reason_in_output=True, tok_mode="delta")
    w.write_source(source_id="src1", bytes_total=100, files_seen=2, files_parsed=2, parse_errors=0, evidence_state="collected")
    w.close()

    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["summary"]["tokens_measured"] == 600
    assert canon["coverage"]["dup_usage_dropped"] == 1


# 8. wsl_windows_dedup
def test_08_wsl_and_windows_path_canonicalize_identically() -> None:
    assert canonicalize_path_str("/mnt/c/Users/Alice/work/repo") == canonicalize_path_str(r"C:\Users\Alice\work\repo")


# 9. korean_particle_leak
def test_09_korean_particle_attached_leak_detected() -> None:
    assert ascii_boundary_contains("이번 작업은 SecretProject에서 진행됨", "SecretProject")
    assert ascii_boundary_contains("SecretProject의 토큰 통계", "SecretProject")
    assert not ascii_boundary_contains("MySecretProjectExtended", "SecretProject")


# 10. ipv6_and_path_leak
def test_10_compressed_ipv6_and_path_detected_without_http_false_positive(tmp_path: Path) -> None:
    pub = tmp_path / "pub"
    pub.mkdir()
    minimal_json = json.dumps(
        {
            "schema_version": "aiyear.public/1.0",
            "edition": "public",
            "year": 2026,
            "timezone": "Asia/Seoul",
            "as_of": "2026-12-15",
            "profile": {"display_name": "Dev", "handle": "@dev", "tagline": "Ledger"},
            "hero": {"mode": "measured_only", "headline_tokens": 100, "is_approximate": False, "local_measured_tokens": 100, "official_tokens": 0, "segments": []},
            "summary": {"sessions": 1, "main_sessions": 1, "subagent_sessions": 0, "tokens_measured": 100, "tokens_input": 80, "tokens_cached": 40, "tokens_output": 20, "tokens_reasoning": 0, "cache_hit_pct": 50.0, "events": 1, "active_days": 1, "longest_streak": 1, "current_streak": 1, "observed_harnesses": 1, "total_projects": 0},
            "daily": [], "monthly": [], "weekdays": [], "hourly": [],
            "harnesses": [], "models": [], "skills": [], "projects": [],
            "speed_modes": {"fast": 0, "ultrafast": 0, "priority": 0},
            "coverage": {"observed_harnesses": 1, "files_parsed": 1, "parse_errors": 0},
        }
    )
    # Test compressed IPv6 leak detection
    html_ipv6 = f'<!DOCTYPE html><html><body><script type="application/json" id="aiyear-data">{minimal_json}</script><p>host fe80::1</p></body></html>'
    (pub / "index.html").write_text(html_ipv6, encoding="utf-8")
    (pub / "poster.html").write_text(html_ipv6, encoding="utf-8")
    ver = verify_public_bundle(pub, baseline_tokens={"host"}, private_denylist=set())
    assert ver["result"] == "FAIL"
    assert any("IPv6" in e for e in ver["errors"])


# 11. common_word_project
def test_11_common_word_project_zero_false_positive(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cfg, kr, _ = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    # Inject common words ("web", "claude", "tokens") as private project names
    canon["projects"][0]["display_name"] = "web"
    canon["projects"][1]["display_name"] = "claude"
    canon["projects"][2]["display_name"] = "tokens"

    res = build_dual_editions(
        canon,
        workspace=ws,
        canary=kr.canary,
        private_denylist={"web", "claude", "tokens"},
        render_png=False,
    )
    assert res["result"] == "PASS", res["verification"]
    assert res["promoted"] is True


# 12. model_arn_azure_filter
def test_12_closed_model_filter_blocks_arn_and_internal_passes_new_official() -> None:
    reg = load_public_registry()
    # Bedrock ARN with account ID stripped -> recognized official model (snapshot date stripped dynamically)
    norm_arn = normalize_model_raw("arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-5-20250929:0")
    assert is_closed_vocab_public_model(norm_arn, reg) == "claude-sonnet-4-5"
    # New 2027 official version passes via closed grammar without code change
    assert is_closed_vocab_public_model("claude-opus-6", reg) == "claude-opus-6"
    assert is_closed_vocab_public_model("gpt-7-mini", reg) == "gpt-7-mini"
    # Internal corporate Azure deployment blocked
    assert is_closed_vocab_public_model("mycorp-gpt4-prod", reg) is None
    assert is_closed_vocab_public_model("gpt-acme-internal", reg) is None

    mapper = PublicLabelMapper(registry=reg)
    mapped, redacted, top_red = mapper.map_models([{"model_raw": "mycorp-gpt4-prod", "tokens": 9999, "events": 5, "sessions": 1}])
    assert mapped[0]["model"] == "OTHER-MODEL-01"
    assert top_red is True
    assert redacted == ["mycorp-gpt4-prod"]


# 13. non_interference_blur
def test_13_non_interference_and_constant_blur_width(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cfg, kr, _ = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    ok, msg = check_non_interference(canon, explicit_allow_models=None, private_tokens={"aurora-compiler"})
    assert ok, msg
    pub, _ = build_public_projection(canon)
    widths = {p["blur_width"] for p in pub["projects"]}
    assert widths == {UNIFORM_BLUR_WIDTH_PX}


# 14. edge_cases_adaptive & official disjoint guard & offline rekey & repo-external workspace guard
def test_14_official_disjoint_guard_offline_rekey_and_repo_isolation(tmp_path: Path) -> None:
    # Overlapping official figure -> juxtaposed (NOT summed)
    snap_overlap = OfficialSnapshot(id="s1", provider="openai", harness="codex", metric="total_tokens", value=100_000, display="100K", covers_harnesses=["codex"], disjoint_from_local=False)
    res_jux = reconcile_hero_tokens(local_by_harness={"codex": 90_000, "opencode": 20_000}, official_snapshots=[snap_overlap])
    assert res_jux["mode"] == "juxtaposed"
    assert res_jux["headline_tokens"] == 110_000

    # Disjoint official figure -> replaces covered harness cleanly
    snap_disj = OfficialSnapshot(id="s2", provider="openai", harness="codex", metric="total_tokens", value=100_000, display="100K", covers_harnesses=["codex"], disjoint_from_local=True)
    res_comb = reconcile_hero_tokens(local_by_harness={"codex": 90_000, "opencode": 20_000}, official_snapshots=[snap_disj])
    assert res_comb["mode"] == "disjoint_combined"
    assert res_comb["headline_tokens"] == 120_000
    assert res_comb["is_approximate"] is True

    # Offline import re-keys ephemeral shard project_key to workspace HMAC
    exp = tmp_path / "export"
    kr_ephem = KeyRing.ephemeral()
    ck = "git:example.invalid/team/alpha"
    old_pk = kr_ephem.project_key(ck)
    id_col = IdentityCollector()
    id_col.record(old_pk, "alpha", ck)
    id_col.save(exp / "identity" / "remote.identity.PRIVATE.json")
    sw = ShardWriter(exp / "shards" / "r.codex.shard.ndjson.gz", shard_id="r1", host_ref=kr_ephem.host_ref("rem"), harness="codex", adapter_ver="1.0", origin="builtin", salt_scope="ephemeral")
    sw.write_session(session_uid=kr_ephem.session_uid("codex", "rs1"), project_key=old_pk, source_id="src1", first_t="2026-06-01T01:00:00Z", last_t="2026-06-01T01:10:00Z")
    sw.write_source(source_id="src1", bytes_total=50, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
    sw.close()

    ws = tmp_path / "main_ws"
    kr_main = KeyRing.load_or_create(ws)
    imp = import_offline_bundle(exp, workspace=ws, keyring=kr_main)
    assert imp["shards_imported"] == 1
    assert imp["identities_rekeyed"] == 1
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["projects"][0]["project_key"] == kr_main.project_key(ck)
    assert canon["projects"][0]["display_name"] == "alpha"

    # Repo-external isolation refuses paths inside a .git directory
    fake_repo = tmp_path / "myrepo"
    (fake_repo / ".git").mkdir(parents=True)
    with pytest.raises(WorkspaceSecurityError):
        resolve_workspace_home(2026, override=fake_repo / "workspace", allow_in_repo=False)


def test_15_zero_pii_demo_end_to_end() -> None:
    res = run_demo(out_public_dir=None, year=2026, render_png=False)
    assert res["result"] == "PASS", res["verification"]
    assert res["promoted"] is True


# ---------------------------------------------------------------------------
# Render-layer guards: DOM safety lint, public-surface lint, kernel geometry
# ---------------------------------------------------------------------------
_TPL_DIR = Path(__file__).resolve().parents[1] / "src" / "aiyear" / "render" / "templates"
_RENDER_FILES = ("web.html", "poster.html", "_kernel.js")
_UNSAFE_DOM_RE = re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?)\b")


def _strip_style_blocks(text: str) -> str:
    return re.sub(r"<style[^>]*>.*?</style>", "", text, flags=re.DOTALL | re.IGNORECASE)


def test_16_templates_are_dom_safe_and_public_surface_clean() -> None:
    from aiyear.privacy import verify as v
    from aiyear.render.builder import _load_template

    for name in _RENDER_FILES:
        raw = (_TPL_DIR / name).read_text(encoding="utf-8")
        hits = _UNSAFE_DOM_RE.findall(raw)
        assert not hits, f"{name}: unsafe DOM sink(s) {sorted(set(hits))} — use h()/s()/textContent"

    for name in ("web.html", "poster.html"):
        rendered = _load_template(name)
        assert "/*__KERNEL__*/" not in rendered and "var AIYEAR" in rendered, f"{name}: kernel not inlined"
        assert "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'" in rendered
        for font in ('"Pretendard Variable"', '"Pretendard"', '"Inter"', '"Noto Sans KR"', '"Malgun Gothic"', '"Apple SD Gothic Neo"'):
            assert font in rendered, f"{name}: font stack missing {font}"
        non_css = _strip_style_blocks(rendered)
        assert "::" not in non_css, f"{name}: '::' outside <style> trips the IPv6 scanner"
        assert not re.search(r"\d{1,2}:\d{2}:\d{2}", non_css), f"{name}: hh:mm:ss literal outside <style>"
        assert not v._WIN_PATH_RE.search(rendered), f"{name}: drive-letter path pattern"
        assert not v._POSIX_HOME_RE.search(rendered), f"{name}: POSIX home path pattern"
        assert not v._IPV4_RE.search(rendered), f"{name}: IPv4-like literal"
        assert not v._IPV6_RE.search(non_css), f"{name}: IPv6-like literal"
        assert not v._EMAIL_RE.search(non_css), f"{name}: email-like literal"
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", non_css), f"{name}: external URL in template"


def _run_kernel(js_body: str, payload: dict) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available for kernel geometry tests")
    script = (
        "const K = require(process.argv[1]);\n"
        "const D = JSON.parse(require('fs').readFileSync(0, 'utf8') || '{}');\n"
        "const out = (function(){ " + js_body + " })();\n"
        "process.stdout.write(JSON.stringify(out));\n"
    )
    proc = subprocess.run(
        [node, "-e", script, str(_TPL_DIR / "_kernel.js")],
        input=json.dumps(payload), encoding="utf-8", capture_output=True, timeout=60, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_17_kernel_calendar_startdow_places_every_day_on_its_weekday() -> None:
    res = _run_kernel(
        """
        const r = {};
        for (const y of [2024, 2025, 2026, 2027]) {
          const daily = [];
          const cal = K.calendar(y, daily, y + "-06-30");
          const bad = cal.cells.filter(c => {
            const dow = (new Date(Date.UTC(y, 0, 1 + c.i)).getUTCDay() + 6) % 7;
            return c.row !== dow || c.col !== Math.floor((c.i + cal.startDow) / 7);
          }).length;
          const lonely = cal.cells.filter(c => c.col === cal.nCols - 1).length;
          r[y] = {len: cal.len, startDow: cal.startDow, bad, nCols: cal.nCols, lonely,
                  future: cal.cells.filter(c => c.future).length, firstRow: cal.cells[0].row};
        }
        return r;
        """,
        {},
    )
    assert res["2026"]["startDow"] == 3 and res["2026"]["firstRow"] == 3  # 2026-01-01 is a Thursday
    assert res["2024"]["len"] == 366 and res["2026"]["len"] == 365
    for y, info in res.items():
        assert info["bad"] == 0, f"{y}: days placed on the wrong weekday row"
        assert info["nCols"] <= 54
        assert info["lonely"] >= 1
    assert res["2026"]["future"] == 184  # 07-01..12-31 render as dashed future rings


def test_18_kernel_quantile_bins_and_rank_fallback() -> None:
    res = _run_kernel(
        """
        const many = Array.from({length: 200}, (_, i) => (i % 50) + 1).concat([0, 0, 0]);
        const q = K.quantileBins(many);
        const binsMany = many.map(q.bin);
        const few = K.quantileBins([0, 3, 0, 9, 1]);
        const flat = K.quantileBins([2, 2, 2, 2, 2, 2, 2]);
        const empty = K.quantileBins([0, 0]);
        const mono = (arr, f) => arr.slice().sort((a, b) => a - b).every((v, i, s) => i === 0 || f(v) >= f(s[i - 1]));
        return {mode: q.mode, th: q.th, zero: q.bin(0), maxBin: Math.max(...binsMany),
                minNonZero: Math.min(...binsMany.filter(b => b > 0)), monotonic: mono(many, q.bin),
                fewMode: few.mode, fewBins: [1, 3, 9].map(few.bin), flatMode: flat.mode, flatBin: flat.bin(2),
                emptyBin: empty.bin(5), metric: K.activityMetric([{sessions: 0, tokens: 5}]),
                metric2: K.activityMetric([{sessions: 1, tokens: 5}])};
        """,
        {},
    )
    assert res["mode"] == "quantile" and len(res["th"]) == 4
    assert res["th"] == sorted(res["th"])
    assert res["zero"] == 0 and res["maxBin"] == 5 and res["minNonZero"] == 1 and res["monotonic"]
    assert res["fewMode"] == "rank" and res["fewBins"] == [1, 3, 5]  # <5 active days -> rank bins span 1..5
    assert res["flatMode"] == "rank" and 1 <= res["flatBin"] <= 5
    assert res["emptyBin"] == 0
    assert res["metric"] == "tokens" and res["metric2"] == "sessions"


def test_19_public_projection_extensions_numeric_only_and_ribbon_closes(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cfg, _kr, proj_names = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    pub, _ = build_public_projection(canon)
    s = pub["summary"]

    def _numeric(obj: object) -> bool:
        return isinstance(obj, (int, float, bool)) and not isinstance(obj, str)

    for h in pub["harnesses"]:
        for k in ("tokens_input", "tokens_cached", "tokens_output", "tokens_reasoning"):
            assert _numeric(h[k])
        assert h["tokens_cached"] <= h["tokens_input"]
    assert s["tokens_input"] + s["tokens_output"] + s["tokens_other"] == s["tokens_measured"]
    assert sum(h["tokens"] for h in pub["harnesses"]) == s["tokens_measured"]
    assert sum(h["tokens_input"] for h in pub["harnesses"]) == s["tokens_input"]
    for block in ("records", "speed_modes_sessions", "models_meta", "skills_meta"):
        assert all(_numeric(v) for v in pub[block].values()), block
    assert pub["records"]["longest_session_sec"] > 0 and pub["records"]["peak_session_tokens"] > 0
    assert pub["skills_meta"]["total_invocations"] == sum(x["count"] for x in canon["skills"])
    for k, n in pub["speed_modes_sessions"].items():
        assert n <= pub["speed_modes"][k]
    for p in pub["projects"]:
        extra = {k: v for k, v in p.items() if k not in ("label", "redacted", "blur_width", "rank")}
        assert all(_numeric(v) for v in extra.values()), p
        assert {"active_days", "harness_count", "model_count"} <= set(extra)
        assert p["blur_width"] == UNIFORM_BLUR_WIDTH_PX
    for sk in pub["skills"]:
        assert set(sk) == {"name", "count", "sessions"} and sk["sessions"] <= sk["count"]
    assert all(0 <= d["main_sessions"] <= d["sessions"] for d in pub["daily"])
    # No project display name may reach any new public field
    blob = json.dumps(pub, ensure_ascii=False)
    for name in proj_names:
        assert name not in blob

    # Ribbon closure in the shared kernel: segments always sum to the measured total
    res = _run_kernel(
        """
        const a = K.ribbon(D);
        const io = K.ribbon(Object.assign({}, D, {harnesses: [], hero: {segments: []}}));
        const sumA = a.segs.reduce((x, s) => x + s.tokens, 0);
        const sumIo = io.segs.reduce((x, s) => x + s.tokens, 0);
        return {source: a.source, sumA, total: a.total, ioSource: io.source, sumIo,
                magnify: a.magnify, tailOk: !a.magnify || a.tail.reduce((x, s) => x + s.tokens, 0) === a.tailTotal};
        """,
        pub,
    )
    assert res["source"] == "harness" and res["sumA"] == s["tokens_measured"] == res["total"]
    assert res["ioSource"] == "io" and res["sumIo"] == s["tokens_measured"]
    assert res["tailOk"]


# 20. VERIFIED.json must never leak colliding private project names
def test_20_verified_manifest_never_leaks_colliding_project_names(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cfg, kr, _ = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    canon["projects"][0]["display_name"] = "claude"
    canon["projects"][1]["display_name"] = "tokens"

    res = build_dual_editions(
        canon,
        workspace=ws,
        canary=kr.canary,
        private_denylist={"claude", "tokens"},
        render_png=False,
    )
    assert res["result"] == "PASS"
    manifest_text = (Path(res["public_dir"]) / "VERIFIED.json").read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)
    assert "common_word_collisions_handled" not in manifest
    assert manifest["common_word_collisions_count"] >= 2
    assert "claude" not in manifest_text.lower()
    assert "tokens" not in manifest_text.lower()


# 21. Extended AI harness trace discovery + forbidden credential directory hard-block
def test_21_extended_harness_trace_discovery_and_forbidden_path_guard(tmp_path: Path) -> None:
    from aiyear.discover import build_collection_plan, is_forbidden_discovery_path

    fake_home = tmp_path / "home"
    (fake_home / ".aider").mkdir(parents=True)
    (fake_home / ".omp").mkdir(parents=True)
    (fake_home / ".ssh").mkdir(parents=True)
    (fake_home / ".aws").mkdir(parents=True)
    (fake_home / ".env").write_text("SECRET=1", encoding="utf-8")

    assert is_forbidden_discovery_path(fake_home / ".ssh")
    assert is_forbidden_discovery_path(fake_home / ".aws")
    assert is_forbidden_discovery_path(fake_home / ".env")
    assert not is_forbidden_discovery_path(fake_home / ".aider")

    cfg = AiyearConfig(
        year=2026,
        timezone="Asia/Seoul",
        discovery="auto",
        extra_paths={"codex": [str(fake_home / ".ssh"), str(fake_home / ".aws")]},
    )
    plan = build_collection_plan(cfg, include_wsl=False, include_remote_enum=False, home_override=fake_home)
    by_name = {h["harness"]: h for h in plan["harnesses"]}

    assert by_name["aider"]["evidence_state"] == "unsupported"
    assert by_name["aider"]["supported_builtin"] is False
    assert by_name["omp"]["evidence_state"] == "unsupported"
    # Forbidden paths injected via extra_paths must never appear in collected roots
    codex_roots = by_name.get("codex", {}).get("roots", [])
    assert not any(".ssh" in r or ".aws" in r for r in codex_roots)


# 22. Issue #1 + sibling(guardian) copy + reverse read order + cross-shard + key invariance
def test_22_issue1_codex_subagent_dedup_and_order_invariance(tmp_path: Path) -> None:
    PARENT = "00000000-0000-7000-8000-00000000000a"
    CHILD = "00000000-0000-7000-8000-00000000000b"
    GUARDIAN = "00000000-0000-7000-8000-00000000000c"

    def meta(ts: str, sid: str, **extra: object) -> dict:
        return {"timestamp": ts, "type": "session_meta", "payload": {"id": sid, "timestamp": ts, "cwd": "/work/proj-x", **extra}}

    def tok(ts: str, total: int, last: int, ordinal: int) -> dict:
        return {
            "timestamp": ts,
            "ordinal": ordinal,
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {
                    "total_token_usage": {"input_tokens": total, "cached_input_tokens": 0, "output_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": total},
                    "last_token_usage": {"input_tokens": last, "cached_input_tokens": 0, "output_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": last},
                    "last_usage_includes_reasoning": True,
                },
            },
        }

    def run_case(file_specs: list[tuple[str, list[dict]]], kr: KeyRing | None = None) -> tuple[int, int, int]:
        case_dir = tmp_path / f"case_{len(list(tmp_path.iterdir()))}"
        logs_dir = case_dir / "logs"
        logs_dir.mkdir(parents=True)
        paths = []
        for fname, rows in file_specs:
            p = logs_dir / fname
            p.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            paths.append(p)
        ws = case_dir / "ws"
        ring = kr or KeyRing.load_or_create(ws)
        for idx, p in enumerate(paths):
            w = ShardWriter(
                ws / "shards" / f"s{idx}.codex.shard.ndjson.gz",
                shard_id=f"sh{idx}",
                host_ref=ring.host_ref("h"),
                harness="codex",
                adapter_ver="2.0.0",
                origin="builtin",
                salt_scope=ring.salt_scope,
            )
            CodexAdapter().collect([p], year=2026, host_ref=ring.host_ref("h"), keyring=ring, writer=w, identity=IdentityCollector(), seen_realpaths=set())
            w.close()
        canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
        resets = sum(1 for a in canon["anomalies"] if a["kind"] == "counter_reset")
        return canon["summary"]["tokens_measured"], canon["summary"]["sessions"], resets

    parent_rows = [
        meta("2026-06-01T01:00:00Z", PARENT, session_id=PARENT),
        tok("2026-06-01T01:00:05Z", 2000, 2000, 1),
        tok("2026-06-01T01:00:10Z", 5000, 3000, 2),
        # Duplicate re-emission of identical total should produce 0
        tok("2026-06-01T01:00:10Z", 5000, 3000, 3),
    ]
    # Case A: independent counter subagent with repeated parent session_meta on line 2
    child_a_rows = [
        meta("2026-06-01T01:00:15Z", CHILD, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        meta("2026-06-01T01:00:00Z", PARENT, session_id=PARENT),
        tok("2026-06-01T01:00:20Z", 400, 400, 1),
    ]
    # Case B: Codex 0.144-0.146 copied parent prefix (same second) + child continues counting
    child_b_rows = [
        meta("2026-06-01T01:00:15Z", CHILD, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        meta("2026-06-01T01:00:00Z", PARENT, session_id=PARENT),
        tok("2026-06-01T01:00:15Z", 2000, 2000, 1),
        tok("2026-06-01T01:00:15Z", 5000, 3000, 2),
        tok("2026-06-01T01:00:25Z", 5400, 400, 3),
    ]
    # Sibling (guardian) copy: copies prefix from sibling under same root without parent file present
    guardian_rows = [
        meta("2026-06-01T01:00:16Z", GUARDIAN, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        tok("2026-06-01T01:00:16Z", 2000, 2000, 1),
        tok("2026-06-01T01:00:16Z", 5000, 3000, 2),
        tok("2026-06-01T01:00:30Z", 5700, 700, 3),
    ]

    assert run_case([("parent.jsonl", parent_rows)]) == (5000, 1, 0)
    assert run_case([("parent.jsonl", parent_rows), ("child_a.jsonl", child_a_rows)]) == (5400, 2, 0)
    assert run_case([("parent.jsonl", parent_rows), ("child_b.jsonl", child_b_rows)]) == (5400, 2, 0)
    # Reverse read order (child before parent across separate shards) -> identical result
    assert run_case([("01_child_b.jsonl", child_b_rows), ("02_parent.jsonl", parent_rows)]) == (5400, 2, 0)
    # Missing parent + two siblings copying same prefix -> shared 5,000 counted once + 400 + 700 = 6,100
    assert run_case([("child_b.jsonl", child_b_rows), ("guardian.jsonl", guardian_rows)]) == (6100, 2, 0)
    # Deterministic across 5 distinct random workspace keys
    for _ in range(5):
        assert run_case([("parent.jsonl", parent_rows), ("child_b.jsonl", child_b_rows)], kr=KeyRing.ephemeral()) == (5400, 2, 0)

    # Regression: two independent subagents under the same parent with identical first usage (400 each)
    # must NOT be falsely deduplicated against each other in either read order (5000 + 400 + 400 = 5800).
    CHILD_A2 = "00000000-0000-7000-8000-00000000000d"
    CHILD_B2 = "00000000-0000-7000-8000-00000000000e"
    CHILD_INHERITED = "00000000-0000-7000-8000-00000000000f"
    child_a2_rows = [
        meta("2026-06-01T01:00:16Z", CHILD_A2, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        meta("2026-06-01T01:00:00Z", PARENT, session_id=PARENT),
        tok("2026-06-01T01:00:20Z", 400, 400, 1),
    ]
    assert run_case([("parent.jsonl", parent_rows), ("child_a.jsonl", child_a_rows), ("child_a2.jsonl", child_a2_rows)]) == (5800, 3, 0)
    assert run_case([("01_child_a2.jsonl", child_a2_rows), ("02_child_a.jsonl", child_a_rows), ("03_parent.jsonl", parent_rows)]) == (5800, 3, 0)

    # Same-timestamp as meta_ts independent children with identical 400-token first usage -> still 5,800 both ways
    child_a1_same_ts = [
        meta("2026-06-01T01:00:15Z", CHILD, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        tok("2026-06-01T01:00:15Z", 400, 400, 1),
    ]
    child_a2_same_ts = [
        meta("2026-06-01T01:00:15Z", CHILD_A2, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        tok("2026-06-01T01:00:15Z", 400, 400, 1),
    ]
    assert run_case([("parent.jsonl", parent_rows), ("a1.jsonl", child_a1_same_ts), ("a2.jsonl", child_a2_same_ts)]) == (5800, 3, 0)
    assert run_case([("01_a2.jsonl", child_a2_same_ts), ("02_a1.jsonl", child_a1_same_ts), ("03_parent.jsonl", parent_rows)]) == (5800, 3, 0)

    # Two copied-prefix children both doing identical +400 own work after copying 5,000 -> 5,000 + 400 + 400 = 5,800
    child_b2_rows = [
        meta("2026-06-01T01:00:17Z", CHILD_B2, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        meta("2026-06-01T01:00:00Z", PARENT, session_id=PARENT),
        tok("2026-06-01T01:00:17Z", 2000, 2000, 1),
        tok("2026-06-01T01:00:17Z", 5000, 3000, 2),
        tok("2026-06-01T01:00:26Z", 5400, 400, 3),
    ]
    assert run_case([("parent.jsonl", parent_rows), ("child_b.jsonl", child_b_rows), ("child_b2.jsonl", child_b2_rows)]) == (5800, 3, 0)
    assert run_case([("01_child_b2.jsonl", child_b2_rows), ("02_child_b.jsonl", child_b_rows), ("03_parent.jsonl", parent_rows)]) == (5800, 3, 0)

    # Inherited first row (total=5000 > last=3000) still dedupes against parent, while child's own +400 counts
    child_inherited_rows = [
        meta("2026-06-01T01:00:15Z", CHILD_INHERITED, session_id=PARENT, parent_thread_id=PARENT, source="subagent"),
        tok("2026-06-01T01:00:18Z", 5000, 3000, 1),
        tok("2026-06-01T01:00:25Z", 5400, 400, 2),
    ]
    assert run_case([("parent.jsonl", parent_rows), ("inherited.jsonl", child_inherited_rows)]) == (5400, 2, 0)
    assert run_case([("01_inherited.jsonl", child_inherited_rows), ("02_parent.jsonl", parent_rows)]) == (5400, 2, 0)

    # Duplicate copy of the exact same independent child file still deduplicates cleanly (5000 + 400 = 5400)
    assert run_case([("parent.jsonl", parent_rows), ("child_a.jsonl", child_a_rows), ("child_a_dup.jsonl", child_a_rows)]) == (5400, 2, 0)


# 23. Same-second cumulative events remain ordered independently of HMAC key `k`
def test_23_same_second_cumulative_order_key_independent() -> None:
    for _ in range(25):
        kr = KeyRing.ephemeral()
        events = [
            {"k": kr.event_key("other", "ev1"), "seq": 1, "session_uid": "s1", "harness": "other", "t_utc": "2026-05-01T01:00:00Z", "model_raw": "gpt-5", "tok_in": 100, "tok_out": 0, "cache_r": 0, "cache_w": 0, "reason": 0, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
            {"k": kr.event_key("other", "ev2"), "seq": 2, "session_uid": "s1", "harness": "other", "t_utc": "2026-05-01T01:00:00Z", "model_raw": "gpt-5", "tok_in": 200, "tok_out": 0, "cache_r": 0, "cache_w": 0, "reason": 0, "cache_in_input": True, "reason_in_output": True, "tok_mode": "cumulative", "counter_scope": "session"},
        ]
        norm, anomalies = normalize_usage_stream(events)
        assert sum(u.total for u in norm) == 200
        assert not any(a["kind"] == "counter_reset" for a in anomalies)


# 24. Year-boundary Codex carryover + legacy Codex 1.x cumulative shard guard
def test_24_codex_year_boundary_and_legacy_shard_guard(tmp_path: Path) -> None:
    log = tmp_path / "cross_year.jsonl"
    rows = [
        {"timestamp": "2025-12-30T10:00:00Z", "type": "session_meta", "payload": {"id": "s-cross", "session_id": "s-cross", "cwd": "/work/proj-y"}},
        {"timestamp": "2025-12-30T10:05:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 10000, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": 10000}, "last_token_usage": {"input_tokens": 10000, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": 10000}}}},
        {"timestamp": "2026-01-02T01:00:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 12500, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": 12500}, "last_token_usage": {"input_tokens": 2500, "output_tokens": 0, "cached_input_tokens": 0, "reasoning_output_tokens": 0, "total_tokens": 2500}}}},
    ]
    log.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    ws = tmp_path / "ws"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(ws / "shards" / "h.codex.shard.ndjson.gz", shard_id="sh1", host_ref=kr.host_ref("h"), harness="codex", adapter_ver="2.0.0", origin="builtin", salt_scope="workspace")
    CodexAdapter().collect([log], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["summary"]["tokens_measured"] == 2500  # 2025 carried 10,000 NOT double-counted into 2026

    # Legacy 1.0.0 cumulative Codex shard must be rejected on merge
    from aiyear.core.merge import ShardIntegrityError

    ws_old = tmp_path / "ws_old"
    kr_old = KeyRing.load_or_create(ws_old)
    w_old = ShardWriter(ws_old / "shards" / "old.codex.shard.ndjson.gz", shard_id="old1", host_ref=kr_old.host_ref("h"), harness="codex", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    sid = kr_old.session_uid("codex", "s1")
    w_old.write_session(session_uid=sid, project_key=None, source_id="src1", first_t="2026-05-01T01:00:00Z", last_t="2026-05-01T01:05:00Z")
    w_old.write_usage(k=kr_old.event_key("codex", "u1"), dedup="strong", session_uid=sid, t="2026-05-01T01:00:00Z", model_raw="gpt-5", tok_in=100, tok_out=10, cache_r=0, cache_w=0, reason=0, cache_in_input=True, reason_in_output=True, tok_mode="cumulative", cum=110)
    w_old.write_source(source_id="src1", bytes_total=10, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
    w_old.close()
    with pytest.raises(ShardIntegrityError):
        merge_and_reconcile(ws_old, AiyearConfig(year=2026, timezone="Asia/Seoul"))


# 25. Codex archived_sessions discovery + .zst decoding & missing-decoder PARTIAL warning
def test_25_codex_zst_and_archived_sessions_support(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aiyear.adapters import codex as codex_mod
    from aiyear.discover import build_collection_plan

    fake_home = tmp_path / "home"
    (fake_home / ".codex" / "sessions").mkdir(parents=True)
    (fake_home / ".codex" / "archived_sessions").mkdir(parents=True)
    plan = build_collection_plan(AiyearConfig(year=2026, discovery="auto"), include_wsl=False, include_remote_enum=False, home_override=fake_home)
    codex_entry = next(h for h in plan["harnesses"] if h["harness"] == "codex")
    assert any("archived_sessions" in r for r in codex_entry["roots"])

    # Simulate missing zst decoder -> warning propagated into source_warnings without crashing
    zst_dummy = fake_home / ".codex" / "archived_sessions" / "rollout-00000000-0000-7000-8000-000000000099.jsonl.zst"
    zst_dummy.write_bytes(b"not-real-zst")
    monkeypatch.setattr(codex_mod, "_detect_zst_backend", lambda: None)

    ws = tmp_path / "ws_zst"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(ws / "shards" / "h.codex.shard.ndjson.gz", shard_id="sh1", host_ref=kr.host_ref("h"), harness="codex", adapter_ver="2.0.0", origin="builtin", salt_scope="workspace")
    res = CodexAdapter().collect([zst_dummy], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()
    assert any("zst_decoder_missing" in msg for msg in res.warnings)
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert any("zst_decoder_missing" in msg for msg in canon["coverage"]["source_warnings"])


# 26. Reported public models pass; account-ID bypasses, cross-vendor combos, and tampered JSON fail
def test_26_provider_scoped_model_filter_and_account_id_hardening(tmp_path: Path) -> None:
    reg = load_public_registry()
    reported_public = [
        "gpt-5.6-luna", "gpt-6-astra", "gpt-6.1-terra", "gpt-6.2-sol", "gpt-5.3-codex-spark",
        "claude-fable-5", "claude-fable-5-1", "claude-fable-5-2",
        "gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen", "gemini-pro-orchestrator-neon",
        "composer-2.5", "codex-auto-review", "beam-contributor", "big-pickle", "amazon-ergo-1.0", "arrow-2",
    ]
    for m in reported_public:
        assert is_closed_vocab_public_model(m, reg) == m, f"Expected public pass: {m}"

    # Common-word project names (e.g. "claude", "codex", "astra") must not falsely redact closed-vocab public models
    assert is_closed_vocab_public_model("claude-opus-5-5", reg, private_tokens={"claude", "opus"}) == "claude-opus-5-5"
    assert is_closed_vocab_public_model("gpt-6.3-astra", reg, private_tokens={"astra", "codex"}) == "gpt-6.3-astra"

    blocked = [
        "gpt-v123456789012",
        "gpt-6.123456789012",
        "gpt-6--mini",
        "claude-terra",
        "gpt-hydrogen",
        "mycorp-gpt4-prod",
        "gpt-acme-internal",
    ]
    for m in blocked:
        assert is_closed_vocab_public_model(m, reg) is None, f"Expected blocked: {m}"

    # Verify independent model-slot validation catches tampered unverified model in public HTML
    pub = tmp_path / "pub_tamper"
    pub.mkdir()
    tampered_json = json.dumps(
        {
            "schema_version": "aiyear.public/1.0",
            "edition": "public",
            "year": 2026,
            "timezone": "Asia/Seoul",
            "as_of": "2026-12-15",
            "profile": {"display_name": "Dev", "handle": "@dev", "tagline": "Ledger"},
            "hero": {"mode": "measured_only", "headline_tokens": 100, "is_approximate": False, "local_measured_tokens": 100, "official_tokens": 0, "segments": []},
            "summary": {"sessions": 1, "main_sessions": 1, "subagent_sessions": 0, "tokens_measured": 100, "tokens_input": 80, "tokens_cached": 40, "tokens_output": 20, "tokens_reasoning": 0, "cache_hit_pct": 50.0, "events": 1, "active_days": 1, "longest_streak": 1, "current_streak": 1, "observed_harnesses": 1, "total_projects": 0},
            "daily": [], "monthly": [], "weekdays": [], "hourly": [],
            "harnesses": [], "models": [{"model": "mycorp-secret-deploy-01", "tokens": 100, "events": 1, "sessions": 1}],
            "skills": [], "projects": [],
            "speed_modes": {"fast": 0, "ultrafast": 0, "priority": 0},
            "coverage": {"observed_harnesses": 1, "files_parsed": 1, "parse_errors": 0},
        }
    )
    html = f'<!DOCTYPE html><html><body><script type="application/json" id="aiyear-data">{tampered_json}</script></body></html>'
    (pub / "index.html").write_text(html, encoding="utf-8")
    (pub / "poster.html").write_text(html, encoding="utf-8")
    ver = verify_public_bundle(pub, baseline_tokens=set(), private_denylist=set())
    assert ver["result"] == "FAIL"
    assert any("unverified model label" in e for e in ver["errors"])


# 27. Dual registry files stay byte-identical
def test_27_registry_files_stay_in_sync() -> None:
    repo = Path(__file__).resolve().parents[1]
    c_bytes = (repo / "contracts" / "public_registry.toml").read_bytes()
    d_bytes = (repo / "src" / "aiyear" / "data" / "public_registry.toml").read_bytes()
    assert c_bytes == d_bytes


# 28. Multi-account ~/.codex-* sibling profiles auto-discovery, opt-out, and CODEX_HOME dedup
def test_28_codex_sibling_profiles_discovery_and_opt_out(tmp_path: Path, monkeypatch) -> None:
    from aiyear.discover import build_collection_plan

    fake_home = tmp_path / "home"
    (fake_home / ".codex" / "sessions").mkdir(parents=True)
    (fake_home / ".codex-b" / "sessions").mkdir(parents=True)
    (fake_home / ".codex-t3-secondary" / "archived_sessions").mkdir(parents=True)
    (fake_home / ".codex-empty").mkdir(parents=True)  # no sessions/ or archived_sessions/ -> ignored
    monkeypatch.setenv("CODEX_HOME", str(fake_home / ".codex"))

    cfg = AiyearConfig(year=2026, discovery="auto")
    plan = build_collection_plan(cfg, include_wsl=False, include_remote_enum=False, home_override=fake_home)
    codex_entry = next(h for h in plan["harnesses"] if h["harness"] == "codex")
    assert "sibling_profile" in codex_entry["source_kinds"]
    assert codex_entry["sibling_profiles_count"] == 2
    roots_norm = [Path(r).resolve() for r in codex_entry["roots"]]
    assert (fake_home / ".codex-b" / "sessions").resolve() in roots_norm
    assert (fake_home / ".codex-t3-secondary" / "archived_sessions").resolve() in roots_norm
    assert all(".codex-empty" not in str(r) for r in roots_norm)

    # Opt-out via include_sibling_profiles=False
    plan_optout = build_collection_plan(
        cfg, include_wsl=False, include_remote_enum=False, include_sibling_profiles=False, home_override=fake_home
    )
    codex_optout = next(h for h in plan_optout["harnesses"] if h["harness"] == "codex")
    assert "sibling_profile" not in codex_optout["source_kinds"]
    assert codex_optout.get("sibling_profiles_skipped") == 2


# 29. CLAUDE_CONFIG_DIR env var discovery
def test_29_claude_config_dir_discovery(tmp_path: Path, monkeypatch) -> None:
    from aiyear.discover import build_collection_plan

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    custom_claude = tmp_path / "custom-claude"
    (custom_claude / "projects").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(custom_claude))

    plan = build_collection_plan(
        AiyearConfig(year=2026, discovery="auto"), include_wsl=False, include_remote_enum=False, home_override=fake_home
    )
    cc = next(h for h in plan["harnesses"] if h["harness"] == "claude_code")
    assert (custom_claude / "projects").resolve() in [Path(r).resolve() for r in cc["roots"]]


# 30. Missing extra roots, drive/home root guard, and forbidden subdir traversal blocking
def test_30_extra_root_diagnostics_and_traversal_guards(tmp_path: Path) -> None:
    from aiyear.discover import build_collection_plan, safe_walk_files

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    missing_dir = tmp_path / "does-not-exist"
    fs_root = Path(tmp_path.anchor)
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir()

    cfg = AiyearConfig(year=2026, discovery="only")
    cfg.add_extra_roots([
        f"codex={missing_dir}",
        f"codex={fs_root}",
        f"codex={fake_home}",
        f"codex={ssh_dir}",
    ])
    plan = build_collection_plan(cfg, include_wsl=False, include_remote_enum=False, home_override=fake_home)
    assert len(plan["missing_extra_paths"]) == 1
    assert plan["missing_extra_paths"][0]["harness"] == "codex"
    blocked_reasons = {b["reason"] for b in plan["blocked_extra_roots"]}
    assert {"filesystem_root", "home_root", "forbidden_path"} <= blocked_reasons

    # Nested forbidden subdir inside a valid extra root is never walked
    cold = tmp_path / "cold_codex"
    (cold / "sessions").mkdir(parents=True)
    (cold / "sessions" / "ok.jsonl").write_text("{}\n", encoding="utf-8")
    (cold / ".ssh").mkdir()
    (cold / ".ssh" / "secret.jsonl").write_text("{}\n", encoding="utf-8")
    (cold / ".env").mkdir()
    (cold / ".env" / "leak.jsonl").write_text("{}\n", encoding="utf-8")
    walked = safe_walk_files(cold, lambda p: p.suffix == ".jsonl")
    assert [p.name for p in walked] == ["ok.jsonl"]


# 31. Offline probe supports --extra-root / --config and returns PARTIAL(12) on missing extra root
def test_31_offline_probe_extra_root_and_partial(tmp_path: Path, capsys) -> None:
    from aiyear import EXIT_PARTIAL, EXIT_PASS
    from aiyear.probe import main as probe_main

    cold = tmp_path / "cold" / "sessions"
    cold.mkdir(parents=True)
    rollout = cold / "rollout-2026-07-10T01-00-00-aaaabbbb-cccc-dddd-eeee-111111111111.jsonl"
    rollout.write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-07-10T01:00:00Z", "type": "session_meta", "payload": {"id": "aaaabbbb-cccc-dddd-eeee-111111111111", "cwd": str(tmp_path / "coldproj")}}),
            json.dumps({"timestamp": "2026-07-10T01:00:01Z", "type": "turn_context", "payload": {"model": "gpt-6.2-sol"}}),
            json.dumps({"timestamp": "2026-07-10T01:00:02Z", "type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"input_tokens": 5000, "cached_input_tokens": 1000, "output_tokens": 500, "reasoning_output_tokens": 100, "total_tokens": 5500}}}}),
        ]) + "\n",
        encoding="utf-8",
    )
    out_ok = tmp_path / "export_ok"
    cfg_file = tmp_path / "probe.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")
    rc = probe_main(["--offline", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={cold}", "--no-wsl", "--out", str(out_ok)])
    assert rc == EXIT_PASS
    payload = json.loads(capsys.readouterr().out)
    codex_res = next(a for a in payload["adapters"] if a["harness"] == "codex")
    assert codex_res["sessions"] == 1
    assert codex_res["usage_events"] == 1

    out_miss = tmp_path / "export_miss"
    rc_miss = probe_main(["--offline", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={tmp_path / 'nope'}", "--no-wsl", "--out", str(out_miss)])
    assert rc_miss == EXIT_PARTIAL
    payload_miss = json.loads(capsys.readouterr().out)
    assert payload_miss["missing_extra_paths_count"] == 1


# 32. CLI discover next_command preserves --config, --extra-root, and --no-sibling-profiles
def test_32_discover_next_command_preserves_flags(tmp_path: Path, capsys) -> None:
    from aiyear.cli import main as cli_main

    ws = tmp_path / "ws"
    cfg_file = tmp_path / "custom.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")
    extra_dir = tmp_path / "extra_codex"
    extra_dir.mkdir()

    rc = cli_main([
        "discover", "--year", "2026", "--home", str(ws), "--allow-in-repo",
        "--config", str(cfg_file), "--extra-root", f"codex={extra_dir}",
        "--no-sibling-profiles", "--no-wsl", "--no-remote-enum", "--json",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    nxt = out["next_command"]
    assert "--config" in nxt
    assert "--extra-root" in nxt
    assert "--no-sibling-profiles" in nxt


# 33. Coverage diagnostics (earliest observed, unobserved months, official coverage_ratio) & scope notice
def test_33_coverage_diagnostics_and_scope_notice(tmp_path: Path) -> None:
    ws = tmp_path / "ws_cov"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(
        ws / "shards" / "h.codex.shard.ndjson.gz",
        shard_id="sh_cov",
        host_ref=kr.host_ref("h"),
        harness="codex",
        adapter_ver="2.0.0",
        origin="builtin",
        salt_scope="workspace",
    )
    sid = kr.session_uid("codex", "s1")
    w.write_session(session_uid=sid, project_key=None, source_id="src_codex_01", first_t="2026-05-10T01:00:00Z", last_t="2026-05-10T01:10:00Z")
    w.write_usage(
        k="k1",
        dedup="strong",
        session_uid=sid,
        t="2026-05-10T01:05:00Z",
        model_raw="gpt-6.2-sol",
        tok_in=800,
        tok_out=200,
        cache_r=400,
        cache_w=0,
        reason=50,
        cache_in_input=True,
        reason_in_output=True,
        tok_mode="delta",
    )
    w.write_source(
        source_id="src_codex_01",
        bytes_total=1024,
        files_seen=1,
        files_parsed=1,
        parse_errors=0,
        evidence_state="collected",
    )
    w.close()

    cfg = AiyearConfig(
        year=2026,
        timezone="Asia/Seoul",
        official=[
            OfficialSnapshot(
                id="codex-web",
                provider="openai",
                harness="codex",
                metric="total_tokens",
                value=2000,
                display="2,000",
                covers_harnesses=["codex"],
                disjoint_from_local=False,
            )
        ],
    )
    canon = merge_and_reconcile(ws, cfg)
    assert canon["coverage"]["earliest_observed_by_harness"]["codex"] == "2026-05-10"
    assert canon["coverage"]["unobserved_months"] == ["01", "02", "03", "04"]
    jux = canon["hero"]["juxtaposed_official"]
    assert len(jux) == 1
    assert jux[0]["coverage_ratio"] == 0.5

    # Verify permanent scope limitation notice is embedded in rendered templates
    kernel = (Path(__file__).resolve().parents[1] / "src" / "aiyear" / "render" / "templates" / "_kernel.js").read_text(encoding="utf-8")
    assert "삭제 로그·미연결 기기·웹/클라우드 제외" in kernel
    assert "excludes deleted logs, unlinked devices & web/cloud" in kernel
