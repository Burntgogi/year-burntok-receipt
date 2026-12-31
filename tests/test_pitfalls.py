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


# 34. Codex mixed last-only + cumulative, root reset key collision, and ambiguous initial subagent total
def test_34_codex_mixed_last_only_and_root_reset_key(tmp_path: Path) -> None:
    # Case A: cum 100 -> last-only 20 -> cum 150 (last 30) must sum to 150, NOT 170
    mixed = tmp_path / "rollout-2026-05-01T00-00-00-aaaa1111-1111-1111-1111-111111111111.jsonl"
    mixed.write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-05-01T01:00:00Z", "type": "session_meta", "payload": {"id": "sess-mixed", "cwd": "/work/app"}}),
            json.dumps({"timestamp": "2026-05-01T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
                "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            }}}),
            json.dumps({"timestamp": "2026-05-01T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
            }}}),
            json.dumps({"timestamp": "2026-05-01T01:03:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
                "last_token_usage": {"input_tokens": 25, "output_tokens": 5, "total_tokens": 30},
            }}}),
        ]) + "\n",
        encoding="utf-8",
    )

    # Case B: root cum 100 -> 120 -> reset 100 (same tuple as first) must sum to 220, NOT 120
    reset_f = tmp_path / "rollout-2026-05-02T00-00-00-bbbb2222-2222-2222-2222-222222222222.jsonl"
    reset_f.write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-05-02T01:00:00Z", "type": "session_meta", "payload": {"id": "sess-reset", "cwd": "/work/app"}}),
            json.dumps({"timestamp": "2026-05-02T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
                "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            }}}),
            json.dumps({"timestamp": "2026-05-02T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 95, "output_tokens": 25, "total_tokens": 120},
                "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
            }}}),
            json.dumps({"timestamp": "2026-05-02T01:03:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
                "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            }}}),
        ]) + "\n",
        encoding="utf-8",
    )

    # Case C: subagent missing initial last_token_usage emits warning and deduplicates identical parent row
    sub_amb = tmp_path / "rollout-2026-05-02T00-05-00-cccc3333-3333-3333-3333-333333333333.jsonl"
    sub_amb.write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-05-02T01:01:30Z", "type": "session_meta", "payload": {
                "id": "sess-sub-amb", "parent_thread_id": "sess-reset", "cwd": "/work/app"
            }}),
            json.dumps({"timestamp": "2026-05-02T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            }}}),
        ]) + "\n",
        encoding="utf-8",
    )

    ws = tmp_path / "ws"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(
        ws / "shards" / "h.codex.shard.ndjson.gz",
        shard_id="sh_codex_34",
        host_ref=kr.host_ref("h"),
        harness="codex",
        adapter_ver=CodexAdapter.adapter_ver,
        origin="builtin",
        salt_scope="workspace",
    )
    res = CodexAdapter().collect([mixed, reset_f, sub_amb], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()

    assert any("codex_ambiguous_initial_total" in msg for msg in res.warnings)
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    # 150 (mixed) + 220 (reset) + 0 (deduped parent row in sub_amb) == 370
    assert canon["summary"]["tokens_measured"] == 370


# 35. Codex v2.0 vs v2.1 shard mixing blocked + corrupted .zst warning has no file paths & yields PARTIAL
def test_35_codex_minor_mismatch_and_corrupted_zst_warning(tmp_path: Path) -> None:
    from aiyear.core.merge import ShardIntegrityError

    ws = tmp_path / "ws_mix"
    kr = KeyRing.load_or_create(ws)
    for idx, ver in enumerate(("2.0.1", "2.1.0")):
        w = ShardWriter(
            ws / "shards" / f"h{idx}.codex.shard.ndjson.gz",
            shard_id=f"sh_{idx}",
            host_ref=kr.host_ref(f"h{idx}"),
            harness="codex",
            adapter_ver=ver,
            origin="builtin",
            salt_scope="workspace",
        )
        w.write_source(source_id="src_codex_01", bytes_total=10, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
        w.close()
    with pytest.raises(ShardIntegrityError):
        merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))

    # Corrupted .zst must warn without leaking path/filename
    bad_zst = tmp_path / "secret_dir_xyz" / "rollout-2026-06-01-corrupt-name.jsonl.zst"
    bad_zst.parent.mkdir(parents=True)
    bad_zst.write_bytes(b"not-a-valid-zstd-frame-at-all")

    ws2 = tmp_path / "ws_bad"
    kr2 = KeyRing.load_or_create(ws2)
    w2 = ShardWriter(
        ws2 / "shards" / "h.codex.shard.ndjson.gz",
        shard_id="sh_bad",
        host_ref=kr2.host_ref("h"),
        harness="codex",
        adapter_ver=CodexAdapter.adapter_ver,
        origin="builtin",
        salt_scope="workspace",
    )
    res2 = CodexAdapter().collect([bad_zst], year=2026, host_ref=kr2.host_ref("h"), keyring=kr2, writer=w2, identity=IdentityCollector(), seen_realpaths=set())
    w2.close()
    assert res2.warnings
    joined = " ".join(res2.warnings)
    assert "secret_dir_xyz" not in joined
    assert "corrupt-name" not in joined


# 36. contracts/public_registry.toml and src/aiyear/data/public_registry.toml stay byte-identical
def test_36_public_registry_contracts_identical() -> None:
    root = Path(__file__).resolve().parents[1]
    a = (root / "contracts" / "public_registry.toml").read_bytes()
    b = (root / "src" / "aiyear" / "data" / "public_registry.toml").read_bytes()
    assert a == b
    reg = load_public_registry()
    assert "pi" in reg["harnesses"]["allowed"]
    assert "dsh" not in reg["harnesses"]["allowed"]


# 37. Public skills default to SKILL-NN and verify_public_bundle blocks tampered skill/harness slots
def test_37_public_skills_default_redacted_and_verify_blocks_tampering(tmp_path: Path) -> None:
    ws = tmp_path / "ws_demo"
    cfg, kr, proj_names = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    canon["skills"] = [{"name": "acme-internal-deploy", "count": 42, "sessions": 10}]

    # Default public projection redacts skill names to SKILL-01
    pub_default, _ = build_public_projection(canon, private_tokens=proj_names)
    assert pub_default["skills"][0]["name"] == "SKILL-01"

    # Explicit safe allowlist permits approved skill name
    pub_allowed, _ = build_public_projection(canon, explicit_allow_skills=["acme-internal-deploy"], private_tokens=proj_names)
    assert pub_allowed["skills"][0]["name"] == "acme-internal-deploy"

    # Build clean public bundle, then tamper skill & harness slots -> verifier MUST reject (no self-approval)
    res = build_dual_editions(canon, workspace=ws, canary=kr.canary, private_denylist=proj_names, render_png=False)
    assert res["result"] == "PASS"
    pub_dir = Path(res["public_dir"])
    baseline = extract_template_baseline_tokens()

    # Tamper 1: unverified skill injected into index.html
    idx_path = pub_dir / "index.html"
    orig_html = idx_path.read_text(encoding="utf-8")
    idx_path.write_text(orig_html.replace('"SKILL-01"', '"unverified-corp-skill"'), encoding="utf-8")
    v1 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v1["result"] == "FAIL"
    assert any("unverified skill" in e for e in v1["errors"])

    # Tamper 2: mismatched harness label injected into index.html
    idx_path.write_text(orig_html.replace('"label":"Codex"', '"label":"SecretInternalRunner"'), encoding="utf-8")
    v2 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v2["result"] == "FAIL"
    assert any("mismatched harness label" in e for e in v2["errors"])


# 38. Forbidden paths block browser profiles, intermediate .env.*, file symlinks, and inspect_shape_only
def test_38_forbidden_paths_browser_profiles_env_and_inspect(tmp_path: Path) -> None:
    from aiyear.discover import is_forbidden_discovery_path, safe_walk_files
    from aiyear.probe import inspect_shape_only

    chrome_login = tmp_path / "Google" / "Chrome" / "User Data" / "Default" / "Login Data"
    chrome_login.parent.mkdir(parents=True)
    chrome_login.write_text("secret", encoding="utf-8")

    env_nested = tmp_path / ".env.production" / "session.jsonl"
    env_nested.parent.mkdir(parents=True)
    env_nested.write_text('{"a": 1}\n', encoding="utf-8")

    firefox_dir = tmp_path / "Mozilla" / "Firefox" / "Profiles" / "abc" / "data.json"
    firefox_dir.parent.mkdir(parents=True)
    firefox_dir.write_text("{}", encoding="utf-8")

    safe_edge_proj = tmp_path / "edge-router" / "session.jsonl"
    safe_edge_proj.parent.mkdir(parents=True)
    safe_edge_proj.write_text('{"a": 1}\n', encoding="utf-8")

    assert is_forbidden_discovery_path(chrome_login)
    assert is_forbidden_discovery_path(env_nested)
    assert is_forbidden_discovery_path(firefox_dir)
    assert not is_forbidden_discovery_path(safe_edge_proj)

    walked = safe_walk_files(tmp_path, lambda fp: fp.suffix in (".jsonl", ".json"))
    assert safe_edge_proj in walked
    assert env_nested not in walked
    assert firefox_dir not in walked

    with pytest.raises(PermissionError):
        inspect_shape_only(env_nested)
    with pytest.raises(PermissionError):
        inspect_shape_only(chrome_login)


# 39. Antigravity deduplicates conversations/*.db + brain/<id>, uses internal timestamp, stays tokens=False
def test_39_antigravity_db_brain_dedup_and_internal_ts(tmp_path: Path) -> None:
    from aiyear.adapters.antigravity import AntigravityAdapter

    def _varint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    # Encode protobuf steps.metadata: f1 -> { f1: 1775000000 (2026-04-01T00:53:20Z) }
    inner = bytes([0x08]) + _varint(1775000000)
    pb_blob = bytes([0x0A]) + _varint(len(inner)) + inner

    conv_dir = tmp_path / "conversations"
    brain_dir = tmp_path / "brain"
    conv_dir.mkdir()
    (brain_dir / "cid-1234").mkdir(parents=True)

    db_path = conv_dir / "cid-1234.db"
    con = sqlite3.connect(str(db_path))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE trajectory_meta (cascade_id TEXT)")
    con.execute("CREATE TABLE steps (idx INTEGER, metadata BLOB)")
    con.execute("INSERT INTO trajectory_meta VALUES ('cid-1234')")
    con.execute("INSERT INTO steps VALUES (0, ?)", (pb_blob,))
    con.commit()

    ws = tmp_path / "ws"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(
        ws / "shards" / "h.antigravity.shard.ndjson.gz",
        shard_id="sh_agy",
        host_ref=kr.host_ref("h"),
        harness="antigravity",
        adapter_ver=AntigravityAdapter.adapter_ver,
        origin="builtin",
        salt_scope="workspace",
    )
    try:
        res = AntigravityAdapter().collect([conv_dir, brain_dir], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    finally:
        con.close()
        w.close()

    assert res.sessions == 1
    assert res.usage_events == 0
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["summary"]["sessions"] == 1
    assert canon["summary"]["tokens_measured"] == 0
    assert canon["coverage"]["earliest_observed_by_harness"]["antigravity"] == "2026-04-01"


# 40. Pi JSONL v3 adapter: cacheWrite, reasoning subset, compaction, and fork prefix dedup
def test_40_pi_adapter_v3_tokens_fork_and_compaction(tmp_path: Path) -> None:
    from aiyear.adapters.pi import PiAdapter

    parent_f = tmp_path / "parent.jsonl"
    parent_f.write_text(
        "\n".join([
            json.dumps({"type": "session", "version": 3, "id": "pi-s1", "timestamp": "2026-06-10T01:00:00Z", "cwd": "/work/pi-proj"}),
            json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-10T01:01:00Z", "message": {
                "role": "assistant", "model": "gpt-6.3-astra", "responseId": "resp-1",
                "usage": {"input": 100, "output": 50, "cacheRead": 400, "cacheWrite": 50, "reasoning": 20, "totalTokens": 600},
            }}),
            json.dumps({"type": "compaction", "id": "c1", "timestamp": "2026-06-10T01:05:00Z", "model": "gpt-6.3-astra",
                "usage": {"input": 20, "output": 10, "cacheRead": 70, "cacheWrite": 0, "reasoning": 0, "totalTokens": 100},
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    fork_f = tmp_path / "fork.jsonl"
    fork_f.write_text(
        "\n".join([
            json.dumps({"type": "session", "version": 3, "id": "pi-s2", "parentSession": "parent.jsonl", "timestamp": "2026-06-10T01:10:00Z", "cwd": "/work/pi-proj"}),
            # Copied prefix from parent (same responseId -> must deduplicate!)
            json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-10T01:01:00Z", "message": {
                "role": "assistant", "model": "gpt-6.3-astra", "responseId": "resp-1",
                "usage": {"input": 100, "output": 50, "cacheRead": 400, "cacheWrite": 50, "reasoning": 20, "totalTokens": 600},
            }}),
            # New turn on fork
            json.dumps({"type": "message", "id": "e2", "timestamp": "2026-06-10T01:12:00Z", "message": {
                "role": "assistant", "model": "gpt-6.3-astra", "responseId": "resp-2",
                "usage": {"input": 30, "output": 20, "cacheRead": 150, "cacheWrite": 0, "reasoning": 10, "totalTokens": 200},
            }}),
        ]) + "\n",
        encoding="utf-8",
    )

    ws = tmp_path / "ws_pi"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(
        ws / "shards" / "h.pi.shard.ndjson.gz",
        shard_id="sh_pi",
        host_ref=kr.host_ref("h"),
        harness="pi",
        adapter_ver=PiAdapter.adapter_ver,
        origin="builtin",
        salt_scope="workspace",
    )
    PiAdapter().collect([fork_f, parent_f], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()

    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    # 600 (resp-1 deduped) + 100 (compaction c1) + 200 (resp-2) == 900 (reasoning never added twice, totalTokens never added twice)
    assert canon["summary"]["tokens_measured"] == 900
    assert canon["summary"]["tokens_cached"] == 620
    assert canon["summary"]["tokens_reasoning"] == 30


# 41. Duplicate event key with conflicting payloads resolves deterministically regardless of shard order
def test_41_merge_conflict_resolution_order_independent(tmp_path: Path) -> None:
    def _run_with_order(first_val: int, second_val: int, sub: str) -> dict:
        ws = tmp_path / sub
        kr = KeyRing.load_or_create(ws)
        for idx, val in enumerate((first_val, second_val)):
            w = ShardWriter(
                ws / "shards" / f"h{idx}.claude_code.shard.ndjson.gz",
                shard_id=f"sh_{idx}",
                host_ref=kr.host_ref(f"h{idx}"),
                harness="claude_code",
                adapter_ver="1.0.0",
                origin="builtin",
                salt_scope="workspace",
            )
            sid = kr.session_uid("claude_code", "s1")
            w.write_session(session_uid=sid, project_key=None, source_id="src_1", first_t="2026-07-01T01:00:00Z", last_t="2026-07-01T01:05:00Z")
            w.write_usage(
                k="shared_req_key",
                dedup="strong",
                session_uid=sid,
                t="2026-07-01T01:02:00Z",
                model_raw="claude-opus-5-5",
                tok_in=val,
                tok_out=50,
                cache_r=0,
                cache_w=0,
                reason=0,
                cache_in_input=False,
                reason_in_output=True,
                tok_mode="delta",
            )
            w.write_source(source_id="src_1", bytes_total=100, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
            w.close()
        return merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))

    c_ab = _run_with_order(100, 500, "ws_ab")
    c_ba = _run_with_order(500, 100, "ws_ba")
    assert c_ab["summary"]["tokens_measured"] == 550
    assert c_ba["summary"]["tokens_measured"] == 550
    assert c_ab["coverage"]["usage_payload_conflicts"] == 1
    assert c_ba["coverage"]["usage_payload_conflicts"] == 1


# 42. Multiple ephemeral bundles warn even without local shard + re-import is idempotent
def test_42_offline_multiple_ephemeral_warning_and_idempotent_reimport(tmp_path: Path) -> None:
    ws = tmp_path / "ws_imp"
    kr_ws = KeyRing.load_or_create(ws)

    def _make_bundle(name: str, tok_in: int) -> Path:
        bdir = tmp_path / name
        kr = KeyRing.ephemeral()
        href = kr.host_ref(name)
        w = ShardWriter(
            bdir / "shards" / f"{href}.codex.shard.ndjson.gz",
            shard_id=f"sh_{name}",
            host_ref=href,
            harness="codex",
            adapter_ver="2.1.0",
            origin="builtin",
            salt_scope="ephemeral",
        )
        sid = kr.session_uid("codex", f"s_{name}")
        w.write_session(session_uid=sid, project_key=None, source_id="src_codex_01", first_t="2026-08-01T01:00:00Z", last_t="2026-08-01T01:05:00Z")
        w.write_usage(
            k=kr.event_key("codex", f"ev_{name}"),
            dedup="strong",
            session_uid=sid,
            t="2026-08-01T01:02:00Z",
            model_raw="gpt-6.3-astra",
            tok_in=tok_in,
            tok_out=100,
            cache_r=0,
            cache_w=0,
            reason=0,
            cache_in_input=True,
            reason_in_output=True,
            tok_mode="delta",
        )
        w.write_source(source_id="src_codex_01", bytes_total=100, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
        w.close()
        return bdir

    b1 = _make_bundle("host_a", 400)
    b2 = _make_bundle("host_b", 600)
    import_offline_bundle(b1, workspace=ws, keyring=kr_ws)
    import_offline_bundle(b1, workspace=ws, keyring=kr_ws)  # idempotent re-import
    import_offline_bundle(b2, workspace=ws, keyring=kr_ws)

    assert len(list((ws / "shards").glob("*.shard.ndjson.gz"))) == 2
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert canon["summary"]["tokens_measured"] == 1200
    assert any("mixed_salt_scopes" in w for w in canon["warnings"])


# 43. Gemini CLI and Cursor reconcile provider total to avoid double-counting + mark fallback IDs weak
def test_43_gemini_and_cursor_total_reconciliation_and_weak_dedup(tmp_path: Path) -> None:
    from aiyear.adapters.cursor import CursorAdapter
    from aiyear.adapters.gemini_cli import GeminiCliAdapter
    from aiyear.core.merge import read_verified_shard

    g_chats = tmp_path / "gemini_root" / "p1" / "chats"
    g_chats.mkdir(parents=True)
    g_file = g_chats / "session-1.json"
    g_file.write_text(
        json.dumps({
            "sessionId": "gs1",
            "startTime": "2026-09-01T01:00:00Z",
            "lastUpdated": "2026-09-01T01:05:00Z",
            "messages": [
                # total == input + output -> thoughts is included in output (reason_in_output=True)
                {"type": "gemini", "timestamp": "2026-09-01T01:01:00Z", "model": "gemini-4-neon",
                 "tokens": {"input": 500, "output": 200, "cached": 300, "thoughts": 80, "total": 700}},
                # total == input + output + thoughts -> thoughts separate (reason_in_output=False)
                {"id": "m2", "type": "gemini", "timestamp": "2026-09-01T01:02:00Z", "model": "gemini-4-neon",
                 "tokens": {"input": 500, "output": 200, "cached": 300, "thoughts": 80, "total": 780}},
            ],
        }),
        encoding="utf-8",
    )

    c_dir = tmp_path / "cursor_root" / "chats"
    c_dir.mkdir(parents=True)
    c_file = c_dir / "c1.jsonl"
    c_file.write_text(
        json.dumps({
            "timestamp": "2026-09-01T02:00:00Z",
            "model": "claude-opus-5-5",
            # totalTokens == inputTokens + outputTokens -> cachedTokens already inside inputTokens
            "usage": {"inputTokens": 400, "outputTokens": 100, "cachedTokens": 250, "totalTokens": 500},
        }) + "\n",
        encoding="utf-8",
    )

    ws = tmp_path / "ws_gc"
    kr = KeyRing.load_or_create(ws)
    gw = ShardWriter(ws / "shards" / "h.gemini_cli.shard.ndjson.gz", shard_id="sh_g", host_ref=kr.host_ref("h"), harness="gemini_cli", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    GeminiCliAdapter().collect([tmp_path / "gemini_root"], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=gw, identity=IdentityCollector(), seen_realpaths=set())
    gw.close()

    cw = ShardWriter(ws / "shards" / "h.cursor.shard.ndjson.gz", shard_id="sh_c", host_ref=kr.host_ref("h"), harness="cursor", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    CursorAdapter().collect([tmp_path / "cursor_root"], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=cw, identity=IdentityCollector(), seen_realpaths=set())
    cw.close()

    _, g_body = read_verified_shard(ws / "shards" / "h.gemini_cli.shard.ndjson.gz")
    g_usages = [r for r in g_body if r["type"] == "usage"]
    assert [u["dedup"] for u in g_usages] == ["weak", "strong"]

    _, c_body = read_verified_shard(ws / "shards" / "h.cursor.shard.ndjson.gz")
    c_usages = [r for r in c_body if r["type"] == "usage"]
    assert c_usages[0]["dedup"] == "weak"

    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    # Gemini: 700 + 780 = 1480; Cursor: 500 -> total 1980
    assert canon["summary"]["tokens_measured"] == 1980


# 44. OpenCode snapshot failure warning is sanitized (no path) and propagated to canonical source_warnings
def test_44_opencode_snapshot_warning_sanitized_and_propagated(tmp_path: Path) -> None:
    bad_db = tmp_path / "private_secret_dir" / "opencode.db"
    bad_db.parent.mkdir(parents=True)
    bad_db.write_bytes(b"corrupted-not-sqlite")

    ws = tmp_path / "ws_oc"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(ws / "shards" / "h.opencode.shard.ndjson.gz", shard_id="sh_oc", host_ref=kr.host_ref("h"), harness="opencode", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    res = OpenCodeAdapter().collect([bad_db.parent], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()

    assert res.parse_errors == 1
    assert any("opencode_snapshot_error" in x for x in res.warnings)
    assert all("private_secret_dir" not in x for x in res.warnings)
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    assert any("opencode_snapshot_error" in x for x in canon["coverage"]["source_warnings"])


# 45. C1 reproducers: subagent ambiguous inherited baseline, copied mixed prefix, first/reset last-only reconciliation
def test_45_codex_c1_all_four_overcount_reproducers(tmp_path: Path) -> None:
    def _run_codex_files(files: list[Path], sub: str) -> tuple[dict, list[str]]:
        ws = tmp_path / sub
        kr = KeyRing.load_or_create(ws)
        w = ShardWriter(
            ws / "shards" / "h.codex.shard.ndjson.gz",
            shard_id=f"sh_{sub}",
            host_ref=kr.host_ref("h"),
            harness="codex",
            adapter_ver=CodexAdapter.adapter_ver,
            origin="builtin",
            salt_scope="workspace",
        )
        res = CodexAdapter().collect(files, year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
        w.close()
        canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
        return canon, res.warnings

    # Repro 1: parent cum 100 -> 150, child inherits 150 (no last) -> 160 => MUST be 160, NOT 310
    p1 = tmp_path / "r1_parent.jsonl"
    p1.write_text("\n".join([
        json.dumps({"timestamp": "2026-05-10T01:00:00Z", "type": "session_meta", "payload": {"id": "p1"}}),
        json.dumps({"timestamp": "2026-05-10T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
        }}}),
        json.dumps({"timestamp": "2026-05-10T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
            "last_token_usage": {"input_tokens": 40, "output_tokens": 10, "total_tokens": 50},
        }}}),
    ]) + "\n", encoding="utf-8")
    c1 = tmp_path / "r1_child.jsonl"
    c1.write_text("\n".join([
        json.dumps({"timestamp": "2026-05-10T01:02:30Z", "type": "session_meta", "payload": {"id": "c1", "parent_thread_id": "p1"}}),
        json.dumps({"timestamp": "2026-05-10T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
        }}}),
        json.dumps({"timestamp": "2026-05-10T01:03:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 128, "output_tokens": 32, "total_tokens": 160},
            "last_token_usage": {"input_tokens": 8, "output_tokens": 2, "total_tokens": 10},
        }}}),
    ]) + "\n", encoding="utf-8")
    canon1, w1 = _run_codex_files([p1, c1], "r1")
    assert canon1["summary"]["tokens_measured"] == 160
    assert any("codex_ambiguous_initial_total" in w for w in w1)

    # Repro 2: parent & child copy identical mixed prefix (cum 100 -> last-only 20 -> cum 150 last 30) => MUST be 150, NOT 170
    shared_rows = [
        json.dumps({"timestamp": "2026-05-11T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
        }}}),
        json.dumps({"timestamp": "2026-05-11T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
        json.dumps({"timestamp": "2026-05-11T01:03:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
            "last_token_usage": {"input_tokens": 25, "output_tokens": 5, "total_tokens": 30},
        }}}),
    ]
    p2 = tmp_path / "r2_parent.jsonl"
    p2.write_text("\n".join([json.dumps({"timestamp": "2026-05-11T01:00:00Z", "type": "session_meta", "payload": {"id": "p2"}}), *shared_rows]) + "\n", encoding="utf-8")
    c2 = tmp_path / "r2_child.jsonl"
    c2.write_text("\n".join([json.dumps({"timestamp": "2026-05-11T01:04:00Z", "type": "session_meta", "payload": {"id": "c2", "parent_thread_id": "p2"}}), *shared_rows]) + "\n", encoding="utf-8")
    canon2, _ = _run_codex_files([p2, c2], "r2")
    assert canon2["summary"]["tokens_measured"] == 150

    # Repro 3: initial last-only 20 -> same cumulative 20 => MUST be 20, NOT 40
    f3 = tmp_path / "r3.jsonl"
    f3.write_text("\n".join([
        json.dumps({"timestamp": "2026-05-12T01:00:00Z", "type": "session_meta", "payload": {"id": "s3"}}),
        json.dumps({"timestamp": "2026-05-12T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
        json.dumps({"timestamp": "2026-05-12T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
    ]) + "\n", encoding="utf-8")
    canon3, _ = _run_codex_files([f3], "r3")
    assert canon3["summary"]["tokens_measured"] == 20

    # Repro 4: cum 100 -> last-only 20 -> reset cum 20 => MUST be 120, NOT 140
    f4 = tmp_path / "r4.jsonl"
    f4.write_text("\n".join([
        json.dumps({"timestamp": "2026-05-13T01:00:00Z", "type": "session_meta", "payload": {"id": "s4"}}),
        json.dumps({"timestamp": "2026-05-13T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
            "last_token_usage": {"input_tokens": 80, "output_tokens": 20, "total_tokens": 100},
        }}}),
        json.dumps({"timestamp": "2026-05-13T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
        json.dumps({"timestamp": "2026-05-13T01:03:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
    ]) + "\n", encoding="utf-8")
    canon4, _ = _run_codex_files([f4], "r4")
    assert canon4["summary"]["tokens_measured"] == 120


# 46. C2 reproducers: reject 12-digit alias bypass & additionalProperties in public JSON
def test_46_verify_blocks_numeric_alias_bypass_and_extra_properties(tmp_path: Path) -> None:
    ws = tmp_path / "ws_c2"
    cfg, kr, proj_names = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    canon["skills"] = [{"name": "internal-corp-skill", "count": 5, "sessions": 2}]
    res = build_dual_editions(canon, workspace=ws, canary=kr.canary, private_denylist=proj_names, render_png=False)
    assert res["result"] == "PASS"
    pub_dir = Path(res["public_dir"])
    baseline = extract_template_baseline_tokens()
    idx_path = pub_dir / "index.html"
    orig_html = idx_path.read_text(encoding="utf-8")

    # 1. SKILL-123456789012 bypass MUST fail
    idx_path.write_text(orig_html.replace('"SKILL-01"', '"SKILL-123456789012"'), encoding="utf-8")
    v1 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v1["result"] == "FAIL"

    # 2. other_harness_123456789012 + OTHER-HARNESS-123456789012 bypass MUST fail
    idx_path.write_text(
        orig_html.replace('"harness":"codex","label":"Codex"', '"harness":"other_harness_123456789012","label":"OTHER-HARNESS-123456789012"'),
        encoding="utf-8",
    )
    v2 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v2["result"] == "FAIL"

    # 3. Unregistered extra property on skill object MUST fail closed schema check
    idx_path.write_text(orig_html.replace('"name":"SKILL-01"', '"name":"SKILL-01","leak_extra":"public"'), encoding="utf-8")
    v3 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v3["result"] == "FAIL"
    assert any("unexpected keys in skills" in e for e in v3["errors"])


# 47. H1 & H2: inclusion flag conflicts and separate-reasoning scoring resolve deterministically
def test_47_merge_inclusion_flag_and_separate_reasoning_order_independent(tmp_path: Path) -> None:
    def _run_pair(a: tuple[int, int, int, int, bool, bool], b: tuple[int, int, int, int, bool, bool], sub: str) -> dict:
        ws = tmp_path / sub
        kr = KeyRing.load_or_create(ws)
        for idx, (ti, to, cr, reas, c_in, r_in) in enumerate((a, b)):
            w = ShardWriter(ws / "shards" / f"h{idx}.opencode.shard.ndjson.gz", shard_id=f"s{idx}", host_ref=kr.host_ref(f"h{idx}"), harness="opencode", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
            sid = kr.session_uid("opencode", "s1")
            w.write_session(session_uid=sid, project_key=None, source_id="src1", first_t="2026-07-01T01:00:00Z", last_t="2026-07-01T01:05:00Z")
            w.write_usage(k="same_k", dedup="strong", session_uid=sid, t="2026-07-01T01:01:00Z", model_raw="gpt-6.3-astra", tok_in=ti, tok_out=to, cache_r=cr, cache_w=0, reason=reas, cache_in_input=c_in, reason_in_output=r_in, tok_mode="delta")
            w.write_source(source_id="src1", bytes_total=10, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
            w.close()
        return merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))

    # H1: same counts (100, 20, 50, 0), differing cache_in_input (True -> 120 vs False -> 170)
    r_ab = _run_pair((100, 20, 50, 0, True, True), (100, 20, 50, 0, False, True), "h1_ab")
    r_ba = _run_pair((100, 20, 50, 0, False, True), (100, 20, 50, 0, True, True), "h1_ba")
    assert r_ab["summary"]["tokens_measured"] == 170
    assert r_ba["summary"]["tokens_measured"] == 170
    assert r_ab["coverage"]["usage_payload_conflicts"] == 1
    assert r_ba["coverage"]["usage_payload_conflicts"] == 1

    # H2: separate reasoning snapshot (100 + 20 + 200 = 320) beats higher raw-in snapshot without reasoning (150 + 20 = 170)
    r2_ab = _run_pair((150, 20, 0, 0, False, False), (100, 20, 0, 200, False, False), "h2_ab")
    r2_ba = _run_pair((100, 20, 0, 200, False, False), (150, 20, 0, 0, False, False), "h2_ba")
    assert r2_ab["summary"]["tokens_measured"] == 320
    assert r2_ba["summary"]["tokens_measured"] == 320


# 48. H4: 1-byte and 5-byte truncated zstd frames MUST be detected with parse_errors > 0 and warning
def test_48_codex_truncated_zst_detected(tmp_path: Path) -> None:
    from aiyear.adapters.codex import _detect_zst_backend

    backend = _detect_zst_backend()
    if backend is None:
        pytest.skip("No zstd backend available")

    raw_jsonl = "\n".join([
        json.dumps({"timestamp": "2026-06-01T01:00:00Z", "type": "session_meta", "payload": {"id": "s-zst"}}),
        json.dumps({"timestamp": "2026-06-01T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 800, "output_tokens": 200, "total_tokens": 1000},
            "last_token_usage": {"input_tokens": 800, "output_tokens": 200, "total_tokens": 1000},
        }}}),
    ]) + "\n"
    raw_bytes = raw_jsonl.encode("utf-8")

    if backend == "stdlib":
        from compression import zstd as _zstd  # type: ignore
        compressed = _zstd.compress(raw_bytes)
    elif backend == "zstandard":
        import zstandard as _zstandard  # type: ignore
        compressed = _zstandard.ZstdCompressor().compress(raw_bytes)
    else:
        proc = subprocess.run(["zstd", "-c"], input=raw_bytes, capture_output=True, check=True)
        compressed = proc.stdout

    for trim in (1, 5):
        fp = tmp_path / f"rollout-2026-06-01-trim{trim}.jsonl.zst"
        fp.write_bytes(compressed[:-trim])
        ws = tmp_path / f"ws_trim_{trim}"
        kr = KeyRing.load_or_create(ws)
        w = ShardWriter(ws / "shards" / "h.codex.shard.ndjson.gz", shard_id=f"sh_t{trim}", host_ref=kr.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
        res = CodexAdapter().collect([fp], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
        w.close()
        assert res.parse_errors >= 1, f"Failed to detect {trim}-byte truncated zstd frame"
        assert any("codex_corrupted_zst" in msg for msg in res.warnings)


# 49. H3 & M1 & M3: Pi unrelated session entry IDs don't collide, fork missing responseId dedups, malformed values warn
def test_49_pi_fork_and_unrelated_entry_ids_and_total_mismatch(tmp_path: Path) -> None:
    from aiyear.adapters.pi import PiAdapter

    # Unrelated session A and B both use short entry id "e1" -> MUST NOT collide (200 + 300 = 500)
    sa = tmp_path / "sess_a.jsonl"
    sa.write_text("\n".join([
        json.dumps({"type": "session", "version": 3, "id": "root-a", "timestamp": "2026-06-01T01:00:00Z"}),
        json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-01T01:01:00Z", "message": {
            "role": "assistant", "model": "gpt-6.3-astra", "responseId": "ra-1",
            "usage": {"input": 50, "output": 50, "cacheRead": 100, "cacheWrite": 0, "totalTokens": 200},
        }}),
    ]) + "\n", encoding="utf-8")
    # Fork of A copies entry e1 WITHOUT responseId -> MUST dedup via root-a:e1!
    sa_fork = tmp_path / "sess_a_fork.jsonl"
    sa_fork.write_text("\n".join([
        json.dumps({"type": "session", "version": 3, "id": "fork-a", "parentSession": "sess_a.jsonl", "timestamp": "2026-06-01T01:05:00Z"}),
        json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-01T01:01:00Z", "message": {
            "role": "assistant", "model": "gpt-6.3-astra",
            "usage": {"input": 50, "output": 50, "cacheRead": 100, "cacheWrite": 0, "totalTokens": 200},
        }}),
    ]) + "\n", encoding="utf-8")
    # Unrelated session B also has entry id "e1", plus string totalTokens "120" and mismatch totalTokens 999 and bad value
    sb = tmp_path / "sess_b.jsonl"
    sb.write_text("\n".join([
        json.dumps({"type": "session", "version": 3, "id": "root-b", "timestamp": "2026-06-02T01:00:00Z"}),
        json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-02T01:01:00Z", "message": {
            "role": "assistant", "model": "gpt-6.3-astra",
            "usage": {"input": 100, "output": 20, "cacheRead": 50, "totalTokens": "120"},
        }}),
        json.dumps({"type": "message", "id": "e2", "timestamp": "2026-06-02T01:02:00Z", "message": {
            "role": "assistant", "model": "gpt-6.3-astra",
            "usage": {"input": "bad", "output": 10, "totalTokens": 999},
        }}),
    ]) + "\n", encoding="utf-8")

    ws = tmp_path / "ws_pi_49"
    kr = KeyRing.load_or_create(ws)
    w = ShardWriter(ws / "shards" / "h.pi.shard.ndjson.gz", shard_id="sh_pi49", host_ref=kr.host_ref("h"), harness="pi", adapter_ver=PiAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
    res = PiAdapter().collect([sa, sa_fork, sb], year=2026, host_ref=kr.host_ref("h"), keyring=kr, writer=w, identity=IdentityCollector(), seen_realpaths=set())
    w.close()

    assert res.parse_errors == 1
    assert any("pi_total_mismatch" in msg for msg in res.warnings)
    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    # 200 (root-a:e1 deduped with fork-a:e1) + 120 (root-b:e1 string totalTokens="120" -> cache_in_input=True) + 10 (root-b:e2) == 330
    assert canon["summary"]["tokens_measured"] == 330


# 50. H5 & H6: Linux/macOS browser profiles & symlinked extra-root blocked BEFORE resolve()
def test_50_browser_profiles_linux_macos_and_symlink_extra_root_blocked(tmp_path: Path) -> None:
    from aiyear.discover import build_collection_plan, is_forbidden_discovery_path

    for bad_rel in [
        ".config/google-chrome/Default/History",
        ".config/microsoft-edge/Default/Cookies",
        "Library/Application Support/Microsoft Edge/Default/Login Data",
        "Library/Application Support/Google/Chrome/Default/Preferences",
    ]:
        p = tmp_path / bad_rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
        assert is_forbidden_discovery_path(p), f"Expected forbidden: {bad_rel}"

    # Symlinked --extra-root must be blocked BEFORE resolve() strips symlink status
    real_dir = tmp_path / "real_codex"
    real_dir.mkdir()
    (real_dir / "rollout-1.jsonl").write_text("{}\n", encoding="utf-8")
    link_dir = tmp_path / "link_codex"
    try:
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires privilege on this host")

    cfg = AiyearConfig(year=2026, discovery="only", extra_paths={"codex": [str(link_dir)]})
    plan = build_collection_plan(cfg, include_wsl=False, include_remote_enum=False, home_override=tmp_path)
    assert any(b["reason"] == "symlink_blocked" for b in plan["blocked_extra_roots"])


# 51. H7: inspect --shape-only sanitizes dynamic keys, type strings, filenames, and SQLite identifiers
def test_51_inspect_shape_only_zero_leak_sanitization(tmp_path: Path) -> None:
    from aiyear.probe import inspect_shape_only

    f = tmp_path / "secret_project_2026_123456.jsonl"
    f.write_text(
        json.dumps({"type": "C:\\Users\\alice\\secret", "C:\\Users\\alice\\repo": {"normal_key": 1, "acct_12345678": "v"}}) + "\n",
        encoding="utf-8",
    )
    out = inspect_shape_only(f)
    blob = json.dumps(out)
    assert "secret_project" not in blob
    assert "alice" not in blob
    assert "12345678" not in blob
    assert "<redacted_key>" in blob
    assert "file" not in out


# 52. H8 & M7: offline probe re-export from same machine replaces prior import & preserves missing_extra_root warning
def test_52_offline_reexport_replaces_and_preserves_probe_warnings(tmp_path: Path, capsys) -> None:
    from aiyear.probe import main as probe_main

    cold = tmp_path / "cold"
    cold.mkdir()
    (cold / "rollout-2026-06-01-11111111-1111-1111-1111-111111111111.jsonl").write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-06-01T01:00:00Z", "type": "session_meta", "payload": {"id": "s-off"}}),
            json.dumps({"timestamp": "2026-06-01T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 400, "output_tokens": 100, "total_tokens": 500},
                "last_token_usage": {"input_tokens": 400, "output_tokens": 100, "total_tokens": 500},
            }}}),
        ]) + "\n",
        encoding="utf-8",
    )
    cfg_file = tmp_path / "p.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")

    exp1 = tmp_path / "exp1"
    exp2 = tmp_path / "exp2"
    rc1 = probe_main(["--offline", "--no-identity", "--machine-id", "box1", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={cold}", "--extra-root", f"opencode={tmp_path / 'missing_oc'}", "--no-wsl", "--out", str(exp1)])
    assert rc1 == 12  # PARTIAL due to missing_extra_root
    capsys.readouterr()

    # Re-export from the same machine (new ephemeral salt!) into a fresh export dir
    rc2 = probe_main(["--offline", "--no-identity", "--machine-id", "box1", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={cold}", "--extra-root", f"opencode={tmp_path / 'missing_oc'}", "--no-wsl", "--out", str(exp2)])
    assert rc2 == 12
    capsys.readouterr()

    ws = tmp_path / "ws_imp_52"
    kr = KeyRing.load_or_create(ws)
    import_offline_bundle(exp1, workspace=ws, keyring=kr)
    imp2 = import_offline_bundle(exp2, workspace=ws, keyring=kr)
    assert imp2["shards_replaced"] == 1
    assert len(list((ws / "shards").glob("*.shard.ndjson.gz"))) == 1

    canon = merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))
    # Must NOT double-count 500 + 500 = 1000!
    assert canon["summary"]["tokens_measured"] == 500
    # Missing extra-root warning from offline probe MUST survive into canonical source_warnings!
    assert any("missing_extra_root" in w for w in canon["coverage"]["source_warnings"])


# 53. M2 & M4 & M5: Gemini 4-way total matrix, Antigravity mtime warning on brain-only, config string allow_skills, short/substr private token
def test_53_gemini_matrix_antigravity_mtime_warning_and_config_guards(tmp_path: Path) -> None:
    from aiyear.adapters.antigravity import AntigravityAdapter
    from aiyear.adapters.gemini_cli import GeminiCliAdapter
    from aiyear.privacy.model_filter import validate_explicit_allow_skill

    # Gemini: cache separate + thoughts included (input=500, cached=300, output=200, thoughts=80, total=1000) => 1000
    g_chats = tmp_path / "groot" / "p1" / "chats"
    g_chats.mkdir(parents=True)
    (g_chats / "session-1.json").write_text(json.dumps({
        "sessionId": "gm1", "startTime": "2026-09-01T01:00:00Z", "lastUpdated": "2026-09-01T01:05:00Z",
        "messages": [
            {"id": "m1", "type": "gemini", "timestamp": "2026-09-01T01:01:00Z", "model": "gemini-4-neon",
             "tokens": {"input": 500, "output": 200, "cached": 300, "thoughts": 80, "total": 1000}},
        ],
    }), encoding="utf-8")
    ws_g = tmp_path / "ws_g53"
    kr_g = KeyRing.load_or_create(ws_g)
    gw = ShardWriter(ws_g / "shards" / "h.gemini_cli.shard.ndjson.gz", shard_id="sg", host_ref=kr_g.host_ref("h"), harness="gemini_cli", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    GeminiCliAdapter().collect([tmp_path / "groot"], year=2026, host_ref=kr_g.host_ref("h"), keyring=kr_g, writer=gw, identity=IdentityCollector(), seen_realpaths=set())
    gw.close()
    assert merge_and_reconcile(ws_g, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 1000

    # Antigravity brain-only MUST warn antigravity_mtime_fallback
    brain = tmp_path / "brain"
    (brain / "cid-brain-only").mkdir(parents=True)
    ws_a = tmp_path / "ws_a53"
    kr_a = KeyRing.load_or_create(ws_a)
    aw = ShardWriter(ws_a / "shards" / "h.antigravity.shard.ndjson.gz", shard_id="sa", host_ref=kr_a.host_ref("h"), harness="antigravity", adapter_ver=AntigravityAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
    ares = AntigravityAdapter().collect([brain], year=2026, host_ref=kr_a.host_ref("h"), keyring=kr_a, writer=aw, identity=IdentityCollector(), seen_realpaths=set())
    aw.close()
    assert any("antigravity_mtime_fallback" in w for w in ares.warnings)

    # Config string allow_skills coerced to list (never char-iterated) + substring/short private collision guard
    cpath = tmp_path / "cfg53.toml"
    cpath.write_text('year = 2026\n[public]\nallow_skills = "my-safe-skill"\n', encoding="utf-8")
    cfg = AiyearConfig.load(cpath)
    assert cfg.public_allow_skills == ["my-safe-skill"]

    ok_sub, _ = validate_explicit_allow_skill("mycorpdeploy", {"mycorp"})
    assert not ok_sub
    ok_short, _ = validate_explicit_allow_skill("rea", {"rea"})
    assert not ok_short


# 54. M7: 0-record BLOCKED(30) preserves underlying collection/missing-root warnings
def test_54_blocked_zero_records_preserves_warnings(tmp_path: Path, capsys) -> None:
    from aiyear.cli import main as cli_main

    ws = tmp_path / "ws_54"
    cfg_file = tmp_path / "empty.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")
    rc = cli_main([
        "run", "--year", "2026", "--home", str(ws), "--allow-in-repo",
        "--config", str(cfg_file), "--extra-root", f"codex={tmp_path / 'does_not_exist'}",
        "--no-wsl", "--no-remote-enum", "--yes", "--format", "html", "--json",
    ])
    assert rc == 30
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "BLOCKED"
    assert any("missing_extra_root" in w for w in out["warnings"])


# 55. R3 Critical 1: scalar field replaced by nested dict with secret key MUST fail verify_public_bundle
def test_55_verify_blocks_scalar_type_smuggling(tmp_path: Path) -> None:
    ws = tmp_path / "ws_55"
    cfg, kr, proj_names = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    canon["skills"] = [{"name": "internal-skill", "count": 5, "sessions": 2}]
    res = build_dual_editions(canon, workspace=ws, canary=kr.canary, private_denylist=proj_names, render_png=False)
    assert res["result"] == "PASS"
    pub_dir = Path(res["public_dir"])
    baseline = extract_template_baseline_tokens()
    idx_path = pub_dir / "index.html"
    orig_html = idx_path.read_text(encoding="utf-8")

    # Replace integer `year` with nested dict containing secret key
    idx_path.write_text(orig_html.replace('"year":2026', '"year":{"AcmeSensitiveKey":123456789012}', 1), encoding="utf-8")
    v1 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v1["result"] == "FAIL"
    assert any("invalid type for root.year" in e for e in v1["errors"])

    # Replace integer `skills[].count` with nested dict
    idx_path.write_text(orig_html.replace('"name":"SKILL-01","count":5', '"name":"SKILL-01","count":{"AcmeSensitiveKey":123456789012}', 1), encoding="utf-8")
    v2 = verify_public_bundle(pub_dir, baseline_tokens=baseline, private_denylist=proj_names, require_png=False)
    assert v2["result"] == "FAIL"
    assert any("invalid type for skills.count" in e for e in v2["errors"])


# 56. R3 Critical 2 & High 6: --no-identity re-export clears stale identity & same-machine re-export prunes removed harness
def test_56_reexport_clears_stale_identity_and_prunes_removed_harness(tmp_path: Path, capsys) -> None:
    from aiyear.probe import main as probe_main

    codex_dir = tmp_path / "c"
    pi_dir = tmp_path / "p"
    codex_dir.mkdir()
    pi_dir.mkdir()
    (codex_dir / "rollout-2026-06-01-11111111-1111-1111-1111-111111111111.jsonl").write_text(
        "\n".join([
            json.dumps({"timestamp": "2026-06-01T01:00:00Z", "type": "session_meta", "payload": {"id": "sc1", "cwd": "/work/SecretProj"}}),
            json.dumps({"timestamp": "2026-06-01T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 400, "output_tokens": 100, "total_tokens": 500},
                "last_token_usage": {"input_tokens": 400, "output_tokens": 100, "total_tokens": 500},
            }}}),
        ]) + "\n",
        encoding="utf-8",
    )
    (pi_dir / "p1.jsonl").write_text(
        "\n".join([
            json.dumps({"type": "session", "version": 3, "id": "pi1", "timestamp": "2026-06-02T01:00:00Z", "cwd": "/work/SecretProj"}),
            json.dumps({"type": "message", "id": "e1", "timestamp": "2026-06-02T01:01:00Z", "message": {
                "role": "assistant", "model": "gpt-6.3-astra",
                "usage": {"input": 45, "output": 10, "cacheRead": 0, "cacheWrite": 0, "totalTokens": 55},
            }}),
        ]) + "\n",
        encoding="utf-8",
    )
    cfg_file = tmp_path / "p.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")

    exp = tmp_path / "exp"
    # First export: Codex 500 + Pi 55 WITH identity
    assert probe_main(["--offline", "--machine-id", "m1", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={codex_dir}", "--extra-root", f"pi={pi_dir}", "--no-wsl", "--out", str(exp)]) == 0
    capsys.readouterr()

    ws = tmp_path / "ws_56"
    kr = KeyRing.load_or_create(ws)
    imp1 = import_offline_bundle(exp, workspace=ws, keyring=kr)
    assert imp1["identities_rekeyed"] >= 1
    assert merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 555

    # Second export to SAME --out: Codex 500 ONLY, WITH --no-identity -> MUST clear identity & prune stale Pi shard!
    assert probe_main(["--offline", "--no-identity", "--machine-id", "m1", "--year", "2026", "--config", str(cfg_file), "--extra-root", f"codex={codex_dir}", "--no-wsl", "--out", str(exp)]) == 0
    capsys.readouterr()
    assert list((exp / "identity").glob("*.identity.PRIVATE.json")) == []

    imp2 = import_offline_bundle(exp, workspace=ws, keyring=kr)
    assert imp2["identities_rekeyed"] == 0
    assert imp2["shards_pruned"] == 1
    assert list((ws / "identity").glob("imported_m1.identity.PRIVATE.json")) == []
    assert merge_and_reconcile(ws, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 500


# 57. R3 High 2 & High 3: multi-frame concatenated zstd (valid + truncated 2nd frame) & same-second last-only ordinals
def test_57_codex_multiframe_zstd_and_same_second_last_only_ordinals(tmp_path: Path) -> None:
    from aiyear.adapters.codex import _detect_zst_backend

    # Same-second distinct ordinal last-only events (20 + 20) + cumulative 40 => MUST be 40, NOT 20!
    f_ord = tmp_path / "rollout-2026-06-03-ord.jsonl"
    f_ord.write_text("\n".join([
        json.dumps({"timestamp": "2026-06-03T01:00:00Z", "type": "session_meta", "payload": {"id": "s-ord"}}),
        json.dumps({"timestamp": "2026-06-03T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "ordinal": 1, "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
        json.dumps({"timestamp": "2026-06-03T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "ordinal": 2, "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
        json.dumps({"timestamp": "2026-06-03T01:01:01Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": 30, "output_tokens": 10, "total_tokens": 40},
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
    ]) + "\n", encoding="utf-8")
    ws_o = tmp_path / "ws_o"
    kr_o = KeyRing.load_or_create(ws_o)
    wo = ShardWriter(ws_o / "shards" / "h.codex.shard.ndjson.gz", shard_id="so", host_ref=kr_o.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
    CodexAdapter().collect([f_ord], year=2026, host_ref=kr_o.host_ref("h"), keyring=kr_o, writer=wo, identity=IdentityCollector(), seen_realpaths=set())
    wo.close()
    assert merge_and_reconcile(ws_o, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 40

    # Multi-frame concatenated zstd
    if _detect_zst_backend() == "zstandard":
        import zstandard as _zstandard  # type: ignore

        cctx = _zstandard.ZstdCompressor()
        f1 = cctx.compress((
            json.dumps({"timestamp": "2026-06-04T01:00:00Z", "type": "session_meta", "payload": {"id": "s-mf"}}) + "\n" +
            json.dumps({"timestamp": "2026-06-04T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 8, "output_tokens": 2, "total_tokens": 10},
                "last_token_usage": {"input_tokens": 8, "output_tokens": 2, "total_tokens": 10},
            }}}) + "\n"
        ).encode("utf-8"))
        f2 = cctx.compress((
            json.dumps({"timestamp": "2026-06-04T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 24, "output_tokens": 6, "total_tokens": 30},
                "last_token_usage": {"input_tokens": 16, "output_tokens": 4, "total_tokens": 20},
            }}}) + "\n"
        ).encode("utf-8"))

        mf_ok = tmp_path / "rollout-2026-06-04-mf-ok.jsonl.zst"
        mf_ok.write_bytes(f1 + f2)
        ws_mf = tmp_path / "ws_mf"
        kr_mf = KeyRing.load_or_create(ws_mf)
        wmf = ShardWriter(ws_mf / "shards" / "h.codex.shard.ndjson.gz", shard_id="smf", host_ref=kr_mf.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
        res_ok = CodexAdapter().collect([mf_ok], year=2026, host_ref=kr_mf.host_ref("h"), keyring=kr_mf, writer=wmf, identity=IdentityCollector(), seen_realpaths=set())
        wmf.close()
        assert res_ok.parse_errors == 0
        assert merge_and_reconcile(ws_mf, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 30

        # Truncated 2nd frame MUST warn & increment parse_errors
        mf_bad = tmp_path / "rollout-2026-06-04-mf-bad.jsonl.zst"
        mf_bad.write_bytes(f1 + f2[:-3])
        ws_mfb = tmp_path / "ws_mfb"
        kr_mfb = KeyRing.load_or_create(ws_mfb)
        wmfb = ShardWriter(ws_mfb / "shards" / "h.codex.shard.ndjson.gz", shard_id="smfb", host_ref=kr_mfb.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
        res_bad = CodexAdapter().collect([mf_bad], year=2026, host_ref=kr_mfb.host_ref("h"), keyring=kr_mfb, writer=wmfb, identity=IdentityCollector(), seen_realpaths=set())
        wmfb.close()
        assert res_bad.parse_errors >= 1
        assert any("codex_corrupted_zst" in w for w in res_bad.warnings)


# 58. R3 High 4 & High 5: inspect --shape-only closed schema allowlist + CLI inspect error handling without AttributeError
def test_58_inspect_closed_allowlist_and_cli_no_traceback(tmp_path: Path, capsys) -> None:
    from aiyear.cli import main as cli_main
    from aiyear.probe import inspect_shape_only

    f = tmp_path / "my_secret_file.jsonl"
    f.write_text(json.dumps({"type": "AliceCorp", "AcmeSecretKey": {"model": "x"}}) + "\n", encoding="utf-8")
    out = inspect_shape_only(f)
    blob = json.dumps(out)
    assert "AliceCorp" not in blob
    assert "AcmeSecretKey" not in blob
    assert "my_secret_file" not in blob

    db = tmp_path / "my_secret.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE AcmeSecretTable (AliceSecretColumn TEXT)")
    con.commit()
    con.close()
    out_db = inspect_shape_only(db)
    blob_db = json.dumps(out_db)
    assert "AcmeSecretTable" not in blob_db
    assert "AliceSecretColumn" not in blob_db

    # CLI inspect on missing file & forbidden path MUST return clean JSON without AttributeError
    rc_miss = cli_main(["inspect", "--shape-only", str(tmp_path / "does_not_exist.jsonl")])
    assert rc_miss == 20
    assert json.loads(capsys.readouterr().out)["status"] == "FAIL"

    env_f = tmp_path / ".env.prod" / "a.jsonl"
    env_f.parent.mkdir()
    env_f.write_text("{}\n", encoding="utf-8")
    rc_forb = cli_main(["inspect", "--shape-only", str(env_f)])
    assert rc_forb == 30
    out_forb = capsys.readouterr().out
    assert json.loads(out_forb)["status"] == "BLOCKED"
    assert ".env.prod" not in out_forb


# 59. R3 Medium 1, 2, 3, 4: browser beta profiles, 1e999 OverflowError guard, unrelated Antigravity DB ignored, short token collision
def test_59_browser_beta_overflow_antigravity_schema_and_short_token(tmp_path: Path) -> None:
    from aiyear.adapters.antigravity import AntigravityAdapter
    from aiyear.adapters.pi import PiAdapter
    from aiyear.discover import is_forbidden_discovery_path
    from aiyear.privacy.model_filter import validate_explicit_allow_skill

    assert is_forbidden_discovery_path(tmp_path / ".config" / "google-chrome-beta" / "Default" / "Cookies")
    assert is_forbidden_discovery_path(tmp_path / "Google" / "Chrome Beta" / "User Data" / "Default" / "Preferences")

    # 1e999 (float inf in JSON) MUST NOT crash Pi/Gemini/Cursor with OverflowError
    f_inf = tmp_path / "inf.jsonl"
    f_inf.write_text("\n".join([
        json.dumps({"type": "session", "version": 3, "id": "s-inf", "timestamp": "2026-06-05T01:00:00Z"}),
        '{"type":"message","id":"e1","timestamp":"2026-06-05T01:01:00Z","message":{"role":"assistant","usage":{"input":1e999,"output":10,"totalTokens":1e999}}}',
    ]) + "\n", encoding="utf-8")
    ws_i = tmp_path / "ws_inf"
    kr_i = KeyRing.load_or_create(ws_i)
    wi = ShardWriter(ws_i / "shards" / "h.pi.shard.ndjson.gz", shard_id="si", host_ref=kr_i.host_ref("h"), harness="pi", adapter_ver="1.0.0", origin="builtin", salt_scope="workspace")
    res_i = PiAdapter().collect([f_inf], year=2026, host_ref=kr_i.host_ref("h"), keyring=kr_i, writer=wi, identity=IdentityCollector(), seen_realpaths=set())
    wi.close()
    assert res_i.parse_errors >= 1

    # Unrelated .db & direct conversation_summaries.db MUST NOT be counted as Antigravity sessions
    rand_db = tmp_path / "random.db"
    c1 = sqlite3.connect(str(rand_db))
    c1.execute("CREATE TABLE notes (id INT)")
    c1.commit()
    c1.close()
    sum_db = tmp_path / "conversation_summaries.db"
    c2 = sqlite3.connect(str(sum_db))
    c2.execute("CREATE TABLE trajectory_meta (cascade_id TEXT)")
    c2.commit()
    c2.close()
    ws_a = tmp_path / "ws_agy59"
    kr_a = KeyRing.load_or_create(ws_a)
    wa = ShardWriter(ws_a / "shards" / "h.antigravity.shard.ndjson.gz", shard_id="sa", host_ref=kr_a.host_ref("h"), harness="antigravity", adapter_ver="1.1.0", origin="builtin", salt_scope="workspace")
    res_a = AntigravityAdapter().collect([rand_db, sum_db], year=2026, host_ref=kr_a.host_ref("h"), keyring=kr_a, writer=wa, identity=IdentityCollector(), seen_realpaths=set())
    wa.close()
    assert res_a.sessions == 0

    # Short exact (ab) & 3-char substring (rea in readeploy) blocked in explicit allowlist
    assert not validate_explicit_allow_skill("ab", {"ab"})[0]
    assert not validate_explicit_allow_skill("readeploy", {"rea"})[0]


# 60. R3 Medium 5: snapshot authorizer blocks write PRAGMAs (e.g. PRAGMA user_version=7)
def test_60_snapshot_authorizer_blocks_write_pragmas(tmp_path: Path) -> None:
    db = tmp_path / "ro_pragma.db"
    con = sqlite3.connect(str(db))
    con.execute("CREATE TABLE t (x INT)")
    con.commit()
    con.close()
    with safe_sqlite_snapshot(db) as ro:
        assert ro.execute("PRAGMA table_info(t)").fetchall()
        with pytest.raises(sqlite3.DatabaseError):
            ro.execute("PRAGMA user_version = 7")


# 61. R4 edge cases: dup JSON keys, exact-262144-byte multi-frame zstd, separate-file payload.ordinal, custom ext & empty-bundle guard, unrelated steps DB
def test_61_r4_hardening_edge_cases(tmp_path: Path) -> None:
    from aiyear.adapters.antigravity import AntigravityAdapter
    from aiyear.adapters.codex import _detect_zst_backend
    from aiyear.probe import inspect_shape_only

    # 1. Duplicate JSON object key smuggling MUST fail verify_public_bundle
    ws = tmp_path / "ws_61_dup"
    cfg, kr, proj_names = generate_synthetic_workspace(ws, year=2026)
    canon = merge_and_reconcile(ws, cfg)
    res = build_dual_editions(canon, workspace=ws, canary=kr.canary, private_denylist=proj_names, render_png=False)
    assert res["result"] == "PASS"
    pub_dir = Path(res["public_dir"])
    idx_path = pub_dir / "index.html"
    orig_html = idx_path.read_text(encoding="utf-8")
    idx_path.write_text(orig_html.replace('"year":2026', '"year":{"AcmeSecretKey":123},"year":2026', 1), encoding="utf-8")
    v_dup = verify_public_bundle(pub_dir, baseline_tokens=extract_template_baseline_tokens(), private_denylist=proj_names, require_png=False)
    assert v_dup["result"] == "FAIL"
    assert any("Duplicate JSON object key" in e for e in v_dup["errors"])

    # 2. Separate-file same-second payload.ordinal 1 & 2 MUST stay distinct (20 + 20 = 40)
    fa = tmp_path / "rollout-a.jsonl"
    fb = tmp_path / "rollout-b.jsonl"
    fa.write_text("\n".join([
        json.dumps({"timestamp": "2026-06-10T01:00:00Z", "type": "session_meta", "payload": {"id": "s-sep"}}),
        json.dumps({"timestamp": "2026-06-10T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "ordinal": 1, "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
    ]) + "\n", encoding="utf-8")
    fb.write_text("\n".join([
        json.dumps({"timestamp": "2026-06-10T01:00:00Z", "type": "session_meta", "payload": {"id": "s-sep"}}),
        json.dumps({"timestamp": "2026-06-10T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "ordinal": 2, "info": {
            "last_token_usage": {"input_tokens": 15, "output_tokens": 5, "total_tokens": 20},
        }}}),
    ]) + "\n", encoding="utf-8")
    ws_sep = tmp_path / "ws_sep"
    kr_sep = KeyRing.load_or_create(ws_sep)
    w_sep = ShardWriter(ws_sep / "shards" / "h.codex.shard.ndjson.gz", shard_id="ssep", host_ref=kr_sep.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
    CodexAdapter().collect([fa, fb], year=2026, host_ref=kr_sep.host_ref("h"), keyring=kr_sep, writer=w_sep, identity=IdentityCollector(), seen_realpaths=set())
    w_sep.close()
    assert merge_and_reconcile(ws_sep, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 40

    # 3. Custom extension in inspect_shape_only MUST NOT echo secret extension
    cust = tmp_path / "data.AcmeSecretKey"
    cust.write_text('{"type": "message"}\n', encoding="utf-8")
    out_c = inspect_shape_only(cust)
    assert "AcmeSecretKey" not in json.dumps(out_c)
    assert out_c["ext"] == "<other>"

    # 4. Unrelated SQLite DB with steps(id, distance) MUST NOT be counted as Antigravity session
    fit_db = tmp_path / "fitness.db"
    c = sqlite3.connect(str(fit_db))
    c.execute("CREATE TABLE steps (id INTEGER, distance REAL)")
    c.execute("INSERT INTO steps VALUES (1, 5.2)")
    c.commit()
    c.close()
    ws_fit = tmp_path / "ws_fit"
    kr_fit = KeyRing.load_or_create(ws_fit)
    wf = ShardWriter(ws_fit / "shards" / "h.antigravity.shard.ndjson.gz", shard_id="sfit", host_ref=kr_fit.host_ref("h"), harness="antigravity", adapter_ver="1.1.0", origin="builtin", salt_scope="workspace")
    res_fit = AntigravityAdapter().collect([fit_db], year=2026, host_ref=kr_fit.host_ref("h"), keyring=kr_fit, writer=wf, identity=IdentityCollector(), seen_realpaths=set())
    wf.close()
    assert res_fit.sessions == 0

    # 5. Importing an empty shardless bundle with machine_tag MUST NOT wipe existing shards for that machine
    ws_emp = tmp_path / "ws_emp"
    kr_emp = KeyRing.load_or_create(ws_emp)
    existing_s = ws_emp / "shards" / "imp_m_box9.codex.shard.ndjson.gz"
    w_ex = ShardWriter(existing_s, shard_id="sex", host_ref="h9", harness="codex", adapter_ver="2.1.0", origin="builtin", salt_scope="ephemeral")
    w_ex.write_source(source_id="src1", bytes_total=10, files_seen=1, files_parsed=1, parse_errors=0, evidence_state="collected")
    w_ex.close()
    empty_exp = tmp_path / "empty_exp"
    (empty_exp / "shards").mkdir(parents=True)
    (empty_exp / "probe_meta.json").write_text(json.dumps({"machine_tag": "box9", "warnings": []}), encoding="utf-8")
    imp_res = import_offline_bundle(empty_exp, workspace=ws_emp, keyring=kr_emp)
    assert imp_res["shards_pruned"] == 0
    assert existing_s.exists()

    # 6. Exact 262,144-byte frame boundary multi-frame zstd (using padded skippable/compressed boundary)
    if _detect_zst_backend() == "zstandard":
        import zstandard as _zstandard  # type: ignore

        cctx = _zstandard.ZstdCompressor(level=1)
        f1 = cctx.compress((
            json.dumps({"timestamp": "2026-06-11T01:00:00Z", "type": "session_meta", "payload": {"id": "s-262k"}}) + "\n" +
            json.dumps({"timestamp": "2026-06-11T01:01:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 8, "output_tokens": 2, "total_tokens": 10},
                "last_token_usage": {"input_tokens": 8, "output_tokens": 2, "total_tokens": 10},
            }}}) + "\n"
        ).encode("utf-8"))
        # Append a standard Zstd skippable frame (magic 0x184D2A50 + uint32 len + payload) so frame1 + skippable == EXACTLY 262,144 bytes!
        pad_len = 262144 - len(f1) - 8
        skip_frame = b"\x50\x2a\x4d\x18" + pad_len.to_bytes(4, "little") + (b"\x00" * pad_len)
        assert len(f1) + len(skip_frame) == 262144
        f2 = cctx.compress((
            json.dumps({"timestamp": "2026-06-11T01:02:00Z", "type": "event_msg", "payload": {"type": "token_count", "info": {
                "total_token_usage": {"input_tokens": 24, "output_tokens": 6, "total_tokens": 30},
                "last_token_usage": {"input_tokens": 16, "output_tokens": 4, "total_tokens": 20},
            }}}) + "\n"
        ).encode("utf-8"))
        mf_exact = tmp_path / "rollout-2026-06-11-exact262k.jsonl.zst"
        mf_exact.write_bytes(f1 + skip_frame + f2)
        ws_ex2 = tmp_path / "ws_exact262k"
        kr_ex2 = KeyRing.load_or_create(ws_ex2)
        wex2 = ShardWriter(ws_ex2 / "shards" / "h.codex.shard.ndjson.gz", shard_id="sex2", host_ref=kr_ex2.host_ref("h"), harness="codex", adapter_ver=CodexAdapter.adapter_ver, origin="builtin", salt_scope="workspace")
        res_ex2 = CodexAdapter().collect([mf_exact], year=2026, host_ref=kr_ex2.host_ref("h"), keyring=kr_ex2, writer=wex2, identity=IdentityCollector(), seen_realpaths=set())
        wex2.close()
        assert res_ex2.parse_errors == 0
        assert merge_and_reconcile(ws_ex2, AiyearConfig(year=2026, timezone="Asia/Seoul"))["summary"]["tokens_measured"] == 30


# 62. R5 edge cases: iterdir() PermissionError propagation, corrupted re-import keeps prior identity, empty bundle keeps prior warnings
def test_62_r5_cleanup_errors_atomic_verify_and_empty_bundle_warnings(tmp_path: Path, monkeypatch, capsys) -> None:
    from aiyear.core.merge import ShardIntegrityError
    from aiyear.probe import main as probe_main

    # 1. Corrupted re-import MUST fail BEFORE deleting existing identity file
    ws = tmp_path / "ws_62"
    kr = KeyRing.load_or_create(ws)
    (ws / "identity").mkdir(parents=True, exist_ok=True)
    prior_id = ws / "identity" / "imported_m9.identity.PRIVATE.json"
    prior_id.write_text('{"pk1":{"display_name":"KeepMe"}}', encoding="utf-8")
    (ws / "audit").mkdir(parents=True, exist_ok=True)
    prior_warn = ws / "audit" / "imported_warnings.PRIVATE.json"
    prior_warn.write_text('{"m_m9":["missing_extra_root: 1 configured path(s) not found"]}', encoding="utf-8")

    corrupt_exp = tmp_path / "corrupt_exp"
    (corrupt_exp / "shards").mkdir(parents=True)
    (corrupt_exp / "probe_meta.json").write_text(json.dumps({"machine_tag": "m9", "warnings": []}), encoding="utf-8")
    (corrupt_exp / "shards" / "bad.codex.shard.ndjson.gz").write_bytes(b"not-a-gzip-shard")
    with pytest.raises((ShardIntegrityError, OSError)):
        import_offline_bundle(corrupt_exp, workspace=ws, keyring=kr)
    assert prior_id.exists(), "Corrupted re-import must not delete existing identity file"

    # 2. Empty shardless bundle MUST preserve existing imported warnings (both with [] and with new warnings)
    empty_exp = tmp_path / "empty_exp_62"
    (empty_exp / "shards").mkdir(parents=True)
    (empty_exp / "probe_meta.json").write_text(json.dumps({"machine_tag": "m9", "warnings": []}), encoding="utf-8")
    import_offline_bundle(empty_exp, workspace=ws, keyring=kr)
    assert "missing_extra_root" in prior_warn.read_text(encoding="utf-8")

    (empty_exp / "probe_meta.json").write_text(json.dumps({"machine_tag": "m9", "warnings": ["adapter_parse_errors: 1"]}), encoding="utf-8")
    import_offline_bundle(empty_exp, workspace=ws, keyring=kr)
    warn_after = json.loads(prior_warn.read_text(encoding="utf-8"))["m_m9"]
    assert "missing_extra_root: 1 configured path(s) not found" in warn_after
    assert "adapter_parse_errors: 1" in warn_after

    # 3. PermissionError on iterdir() during probe cleanup MUST return EXIT_FAIL (never silently PASS)
    out_dir = tmp_path / "exp_perm"
    (out_dir / "identity").mkdir(parents=True)
    (out_dir / "shards").mkdir(parents=True)
    (out_dir / "identity" / "old.identity.PRIVATE.json").write_text("{}", encoding="utf-8")
    cfg_file = tmp_path / "p62.toml"
    cfg_file.write_text('year = 2026\ndiscovery = "only"\n', encoding="utf-8")

    orig_iterdir = Path.iterdir

    def _fail_ident_iterdir(self: Path):
        if self.resolve() == (out_dir / "identity").resolve():
            raise PermissionError("simulated permission denied")
        return orig_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", _fail_ident_iterdir)
    rc = probe_main(["--offline", "--no-identity", "--year", "2026", "--config", str(cfg_file), "--no-wsl", "--out", str(out_dir)])
    assert rc == 20
    assert json.loads(capsys.readouterr().out)["status"] == "FAIL"
