"""Main CLI entry point for aiyear (`demo`, `run`, `doctor`, `discover`, `import`, `status`, `next`, `inspect`, `models`)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import socket
import sys
from pathlib import Path
from typing import Any

from aiyear import (
    EXIT_BLOCKED,
    EXIT_CONFIRM,
    EXIT_FAIL,
    EXIT_PARTIAL,
    EXIT_PASS,
    __version__,
    configure_stdio,
)
from aiyear.config import AiyearConfig
from aiyear.core.merge import SanityInvariantError, ShardIntegrityError, import_offline_bundle, merge_and_reconcile
from aiyear.core.timezone import load_zoneinfo
from aiyear.crypto import KeyRing, WorkspaceSecurityError, resolve_workspace_home
from aiyear.demo import run_demo
from aiyear.discover import build_collection_plan
from aiyear.privacy.model_filter import PublicLabelMapper
from aiyear.probe import collect_from_plan, inspect_shape_only
from aiyear.render.builder import build_dual_editions
from aiyear.render.raster import find_system_browser
from aiyear.state import StateMachine, load_json, save_json_atomic, status_label_for_exit


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        status = payload.get("status") or payload.get("result") or "OK"
        print(f"[aiyear] {status}")
        for k, v in payload.items():
            if k in ("status", "result"):
                continue
            if isinstance(v, (dict, list)):
                print(f"  {k}: {json.dumps(v, ensure_ascii=False)}")
            else:
                print(f"  {k}: {v}")


def _host_private_tokens() -> set[str]:
    toks: set[str] = set()
    try:
        toks.add(socket.gethostname())
    except OSError:
        pass
    try:
        toks.add(getpass.getuser())
    except Exception:
        pass
    for env_k in ("USERNAME", "USER", "COMPUTERNAME"):
        val = os.environ.get(env_k)
        if val:
            toks.add(val)
    return {t for t in toks if len(t.strip()) >= 3}


def cmd_doctor(args: argparse.Namespace) -> int:
    tz_ok = True
    tz_err = None
    try:
        load_zoneinfo(args.timezone)
    except RuntimeError as exc:
        tz_ok = False
        tz_err = str(exc)

    browser = find_system_browser()
    pw_ok = False
    try:
        import playwright  # type: ignore  # noqa: F401
        pw_ok = True
    except ImportError:
        pw_ok = False

    ws_ok = True
    ws_path = None
    ws_err = None
    try:
        ws_path = str(resolve_workspace_home(args.year, args.home))
    except WorkspaceSecurityError as exc:
        ws_ok = False
        ws_err = str(exc)

    code = EXIT_PASS if (tz_ok and ws_ok) else EXIT_BLOCKED
    payload = {
        "status": status_label_for_exit(code),
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "timezone_ok": tz_ok,
        "timezone_error": tz_err,
        "workspace_external_ok": ws_ok,
        "workspace_home": ws_path,
        "workspace_error": ws_err,
        "system_browser": str(browser) if browser else None,
        "playwright_installed": pw_ok,
        "png_capable": bool(browser or pw_ok),
        "next_command": f"aiyear discover --year {args.year} --json" if code == EXIT_PASS else None,
    }
    _emit(payload, args.json)
    return code


def cmd_demo(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).expanduser().resolve() if args.out else None
    res = run_demo(out_public_dir=out_dir, year=args.year, render_png=not args.no_png)
    code = EXIT_PASS if res.get("result") == "PASS" else EXIT_FAIL
    payload = {
        "status": status_label_for_exit(code),
        "result": res.get("result"),
        "png_engine": res.get("public_render", {}).get("png_engine"),
        "output_dir": res.get("copied_demo_public_dir") or "(verified in temporary sandbox)",
        "verification_errors": res.get("verification", {}).get("errors", []),
        "verification_warnings": res.get("verification", {}).get("warnings", []),
    }
    _emit(payload, args.json)
    return code


def _quote_cli_arg(val: str) -> str:
    if any(ch.isspace() for ch in val) or any(ch in val for ch in ('"', "'")):
        return json.dumps(val, ensure_ascii=False)
    return val


def _build_run_next_command(args: argparse.Namespace, year: int) -> str:
    parts = ["aiyear", "run", "--year", str(year)]
    if getattr(args, "config", None):
        parts.extend(["--config", _quote_cli_arg(str(args.config))])
    for er in getattr(args, "extra_root", None) or []:
        parts.extend(["--extra-root", _quote_cli_arg(str(er))])
    if getattr(args, "no_sibling_profiles", False):
        parts.append("--no-sibling-profiles")
    if getattr(args, "no_wsl", False):
        parts.append("--no-wsl")
    if getattr(args, "no_remote_enum", False):
        parts.append("--no-remote-enum")
    parts.extend(["--yes", "--json"])
    return " ".join(parts)


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        ws = resolve_workspace_home(args.year, args.home, allow_in_repo=args.allow_in_repo)
        cfg = AiyearConfig.load(Path(args.config) if args.config else None, year_override=args.year, tz_override=args.timezone)
        cfg.add_extra_roots(getattr(args, "extra_root", None))
    except (WorkspaceSecurityError, OSError, ValueError) as exc:
        _emit({"status": "BLOCKED", "error": str(exc)}, args.json)
        return EXIT_BLOCKED

    plan = build_collection_plan(
        cfg,
        include_wsl=not args.no_wsl,
        include_remote_enum=not args.no_remote_enum,
        include_sibling_profiles=not getattr(args, "no_sibling_profiles", False),
    )
    save_json_atomic(ws / "plan.json", plan, private=True)

    sm = StateMachine(ws)
    redacted_harnesses = []
    for h in plan["harnesses"]:
        item: dict[str, Any] = {
            "harness": h["harness"],
            "evidence_state": h["evidence_state"],
            "source_kinds": h["source_kinds"],
        }
        if h.get("sibling_profiles_count"):
            item["sibling_profiles_count"] = int(h["sibling_profiles_count"])
        if h.get("sibling_profiles_skipped"):
            item["sibling_profiles_skipped"] = int(h["sibling_profiles_skipped"])
        redacted_harnesses.append(item)

    remotes_count = len(plan["remotes"])
    missing_extra = list(plan.get("missing_extra_paths", []))
    blocked_extra = list(plan.get("blocked_extra_roots", []))
    warnings: list[str] = []
    if missing_extra:
        warnings.append(f"missing_extra_root: {len(missing_extra)} configured path(s) not found")
    if blocked_extra:
        warnings.append(f"blocked_extra_root: {len(blocked_extra)} configured path(s) blocked by safety guard")

    exit_code = EXIT_PARTIAL if (missing_extra or blocked_extra) else EXIT_PASS
    status_str = status_label_for_exit(exit_code)
    next_cmd = _build_run_next_command(args, cfg.year)
    sm.update(
        stage="discover",
        status=status_str,
        exit_code=exit_code,
        next_action="run",
        next_command=next_cmd,
        warnings=warnings,
        summary={
            "harnesses": redacted_harnesses,
            "remote_candidates_count": remotes_count,
            "missing_extra_paths_count": len(missing_extra),
            "blocked_extra_roots_count": len(blocked_extra),
        },
    )
    payload = {
        "status": status_str,
        "exit_code": exit_code,
        "year": cfg.year,
        "timezone": cfg.timezone,
        "discovery_mode": cfg.discovery,
        "harnesses": redacted_harnesses,
        "remote_candidates_count": remotes_count,
        "missing_extra_paths_count": len(missing_extra),
        "blocked_extra_roots_count": len(blocked_extra),
        "warnings": warnings,
        "note": (
            "Collected locally only. Deleted logs, unlinked machines, and web/cloud runs are excluded unless "
            "supplemented via --extra-root / aiyear.toml [paths], offline probe+import, or [[official]] snapshots."
        ),
        "next_command": next_cmd,
    }
    _emit(payload, args.json)
    return exit_code


def cmd_import(args: argparse.Namespace) -> int:
    try:
        ws = resolve_workspace_home(args.year, args.home, allow_in_repo=args.allow_in_repo)
        keyring = KeyRing.load_or_create(ws)
        res = import_offline_bundle(Path(args.path).expanduser().resolve(), workspace=ws, keyring=keyring)
    except (WorkspaceSecurityError, ShardIntegrityError, OSError) as exc:
        _emit({"status": "FAIL", "error": str(exc)}, args.json)
        return EXIT_FAIL

    _emit({"status": "PASS", **res, "next_command": f"aiyear run --year {args.year} --skip-collect --yes --json"}, args.json)
    return EXIT_PASS


def cmd_run(args: argparse.Namespace) -> int:
    try:
        ws = resolve_workspace_home(args.year, args.home, allow_in_repo=args.allow_in_repo)
        cfg = AiyearConfig.load(Path(args.config) if args.config else None, year_override=args.year, tz_override=args.timezone)
        cfg.add_extra_roots(getattr(args, "extra_root", None))
        load_zoneinfo(cfg.timezone)
        keyring = KeyRing.load_or_create(ws)
    except (WorkspaceSecurityError, RuntimeError, OSError, ValueError) as exc:
        _emit({"status": "BLOCKED", "error": str(exc)}, args.json)
        return EXIT_BLOCKED

    sm = StateMachine(ws)
    plan = build_collection_plan(
        cfg,
        include_wsl=not args.no_wsl,
        include_remote_enum=not args.no_remote_enum,
        include_sibling_profiles=not getattr(args, "no_sibling_profiles", False),
    )
    save_json_atomic(ws / "plan.json", plan, private=True)

    # Collect local/WSL shards unless --skip-collect
    collect_summary: dict[str, Any] = {"skipped": True}
    if not args.skip_collect:
        collect_summary = collect_from_plan(
            plan,
            shards_dir=ws / "shards",
            identity_dir=ws / "identity",
            keyring=keyring,
            include_identity=not args.no_identity,
        )

    # Merge, dedup, normalize deltas, derive single TZ
    try:
        canonical = merge_and_reconcile(ws, cfg)
    except (ShardIntegrityError, SanityInvariantError) as exc:
        sm.update(stage="reconcile", status="FAIL", exit_code=EXIT_FAIL, next_action="diagnose", warnings=[str(exc)])
        _emit({"status": "FAIL", "stage": "reconcile", "error": str(exc)}, args.json)
        return EXIT_FAIL

    if canonical["summary"]["sessions"] == 0 and canonical["summary"]["tokens_measured"] == 0:
        blocked_warnings = list(canonical.get("warnings", []))
        missing_extra = list(plan.get("missing_extra_paths", []))
        blocked_extra = list(plan.get("blocked_extra_roots", []))
        if missing_extra:
            blocked_warnings.append(f"missing_extra_root: {len(missing_extra)} configured path(s) not found")
        if blocked_extra:
            blocked_warnings.append(f"blocked_extra_root: {len(blocked_extra)} configured path(s) blocked by safety guard")
        parse_errs = int(canonical.get("coverage", {}).get("parse_errors", 0) or 0)
        if parse_errs > 0 and not blocked_warnings:
            blocked_warnings.append(f"parse_errors: {parse_errs} source file(s) failed to parse")
        if not blocked_warnings:
            blocked_warnings.append("No sessions or token events found for the requested year.")
        sm.update(
            stage="reconcile",
            status="BLOCKED",
            exit_code=EXIT_BLOCKED,
            next_action="doctor",
            next_command=f"aiyear doctor --year {cfg.year} --json",
            warnings=blocked_warnings,
        )
        _emit(
            {
                "status": "BLOCKED",
                "stage": "reconcile",
                "error": f"0 records found for year {cfg.year}. Check `aiyear discover` or import offline shards.",
                "harnesses_checked": [h["harness"] for h in plan["harnesses"]],
                "parse_errors": parse_errs,
                "warnings": blocked_warnings,
            },
            args.json,
        )
        return EXIT_BLOCKED

    # Top-1 model protection: if top model maps to OTHER-MODEL-01 and user hasn't confirmed, pause with EXIT_CONFIRM (10)
    private_denylist = _host_private_tokens()
    for p in canonical.get("projects", []):
        if p.get("display_name"):
            private_denylist.add(str(p["display_name"]))

    mapper = PublicLabelMapper(explicit_allow_models=cfg.public_allow_models, private_tokens=private_denylist)
    _, redacted_models, top_model_redacted = mapper.map_models(canonical["models"])
    if top_model_redacted and not args.allow_top_other:
        sm.update(
            stage="model_review",
            status="CONFIRM_REQUIRED",
            exit_code=EXIT_CONFIRM,
            next_action="review_models",
            next_command=f"aiyear models --year {cfg.year}",
            prompt_summary="Top model was classified as OTHER-MODEL-01. Review with `aiyear models` or pass --allow-top-other.",
        )
        _emit(
            {
                "status": "CONFIRM_REQUIRED",
                "exit_code": EXIT_CONFIRM,
                "reason": "Top-ranked model is not in closed public registry (would render as OTHER-MODEL-01).",
                "redacted_models_count": len(redacted_models),
                "next_command": f"aiyear models --year {cfg.year}",
            },
            args.json,
        )
        return EXIT_CONFIRM

    # Dual isolated build + triple public verification + atomic promotion
    require_png = args.format == "png"
    render_png = args.format in ("all", "png")
    build_res = build_dual_editions(
        canonical,
        workspace=ws,
        canary=keyring.canary,
        private_denylist=private_denylist,
        explicit_allow_models=cfg.public_allow_models,
        explicit_allow_skills=cfg.public_allow_skills,
        render_png=render_png,
        require_png=require_png,
    )

    ver = build_res["verification"]
    warnings = list(canonical.get("warnings", [])) + list(ver.get("warnings", []))
    unsupported = [h["harness"] for h in plan["harnesses"] if h["evidence_state"] == "unsupported"]
    if unsupported:
        warnings.append(f"detected_uncollected_harnesses: {', '.join(unsupported)}")
    missing_extra = list(plan.get("missing_extra_paths", []))
    blocked_extra = list(plan.get("blocked_extra_roots", []))
    if missing_extra:
        warnings.append(f"missing_extra_root: {len(missing_extra)} configured path(s) not found")
    if blocked_extra:
        warnings.append(f"blocked_extra_root: {len(blocked_extra)} configured path(s) blocked by safety guard")

    if build_res["result"] != "PASS":
        sm.update(
            stage="verify",
            status="FAIL",
            exit_code=EXIT_FAIL,
            next_action="fix_verification",
            warnings=ver.get("errors", []),
        )
        _emit(
            {
                "status": "FAIL",
                "promoted": False,
                "errors": ver.get("errors", []),
                "warnings": warnings,
            },
            args.json,
        )
        return EXIT_FAIL

    png_missing = render_png and (build_res["public_render"].get("poster_png") is None)
    source_warnings = list(canonical.get("coverage", {}).get("source_warnings", []))
    parse_errors_total = int(canonical.get("coverage", {}).get("parse_errors", 0) or 0)
    if parse_errors_total > 0 and not source_warnings:
        warnings.append(f"parse_errors: {parse_errors_total} source file(s) had parse or snapshot errors")
    exit_code = (
        EXIT_PARTIAL
        if (png_missing or unsupported or source_warnings or parse_errors_total > 0 or missing_extra or blocked_extra)
        else EXIT_PASS
    )
    status_str = status_label_for_exit(exit_code)

    sibling_included = sum(int(h.get("sibling_profiles_count", 0)) for h in plan.get("harnesses", []))
    sibling_skipped = sum(int(h.get("sibling_profiles_skipped", 0)) for h in plan.get("harnesses", []))
    official_cross_check = [
        {
            "id": o["id"],
            "provider": o["provider"],
            "covers": o["covers"],
            "local_cross_check": o["local_cross_check"],
            "official_value": o["value"],
            "coverage_ratio": o.get("coverage_ratio"),
        }
        for o in canonical.get("hero", {}).get("juxtaposed_official", [])
    ]
    coverage_diagnostics = {
        "earliest_observed_by_harness": canonical.get("coverage", {}).get("earliest_observed_by_harness", {}),
        "unobserved_months": canonical.get("coverage", {}).get("unobserved_months", []),
        "sibling_profiles_included": sibling_included,
        "sibling_profiles_skipped": sibling_skipped,
        "missing_extra_paths_count": len(missing_extra),
        "blocked_extra_roots_count": len(blocked_extra),
        "official_cross_check": official_cross_check,
        "scope_notice": (
            "Measured from collected local and imported logs only. Deleted/rotated logs, unlinked machines, "
            "and web/cloud runs are excluded."
        ),
        "supplement_hints": [
            "Cold storage / moved archives: pass repeatable --extra-root <harness>=<path> (codex, claude_code, opencode, antigravity, pi) or set [paths] in aiyear.toml",
            "Other machines: run `python -m aiyear.probe --offline --no-identity --year <Y> [--extra-root ...] --out ./export/` then `aiyear import ./export/` and `aiyear run --year <Y> [--skip-collect]`",
            "Official web dashboards: add [[official]] snapshots in aiyear.toml for transparent side-by-side cross-check",
            "Multi-account Codex profiles (~/.codex-*): auto-included by default; pass --no-sibling-profiles to exclude",
        ],
    }

    redacted_summary = {
        "year": cfg.year,
        "timezone": cfg.timezone,
        "as_of": canonical["as_of"],
        "sessions": canonical["summary"]["sessions"],
        "tokens_measured": canonical["summary"]["tokens_measured"],
        "headline_tokens": canonical["hero"]["headline_tokens"],
        "hero_mode": canonical["hero"]["mode"],
        "active_days": canonical["summary"]["active_days"],
        "longest_streak": canonical["summary"]["longest_streak"],
        "observed_harnesses": canonical["summary"]["observed_harnesses"],
        "total_projects": canonical["summary"]["total_projects"],
        "coverage_diagnostics": coverage_diagnostics,
        "png_engine": build_res["public_render"].get("png_engine"),
        "public_promoted": True,
        "public_dir": build_res["public_dir"],
        "private_dir": build_res["private_dir"],
    }
    sm.update(
        stage="complete",
        status=status_str,
        exit_code=exit_code,
        next_action="done",
        warnings=warnings,
        summary=redacted_summary,
    )
    _emit(
        {
            "status": status_str,
            "exit_code": exit_code,
            "summary": redacted_summary,
            "verification": {
                "result": ver["result"],
                "common_word_collisions_handled": len(ver.get("common_word_collisions_handled", [])),
                "files_verified": sorted(ver.get("files_sha256", {}).keys()),
            },
            "warnings": warnings,
        },
        args.json,
    )
    return exit_code


def cmd_status(args: argparse.Namespace) -> int:
    try:
        ws = resolve_workspace_home(args.year, args.home, allow_in_repo=args.allow_in_repo)
    except WorkspaceSecurityError as exc:
        _emit({"status": "BLOCKED", "error": str(exc)}, args.json)
        return EXIT_BLOCKED
    sm = StateMachine(ws)
    st = sm.read()
    _emit(st, args.json)
    return int(st.get("exit_code", EXIT_PASS))


def cmd_inspect(args: argparse.Namespace) -> int:
    as_json = bool(getattr(args, "json", True))
    if not args.shape_only:
        _emit({"status": "FAIL", "error": "Raw inspection is forbidden. Pass --shape-only."}, as_json)
        return EXIT_FAIL
    try:
        out = inspect_shape_only(Path(args.path))
    except PermissionError:
        _emit({"status": "BLOCKED", "error": "Target access blocked by safety guard or OS permissions"}, as_json)
        return EXIT_BLOCKED
    except FileNotFoundError:
        _emit({"status": "FAIL", "error": "Target file not found"}, as_json)
        return EXIT_FAIL
    except Exception as exc:
        _emit({"status": "FAIL", "error": f"Shape inspection failed ({type(exc).__name__})"}, as_json)
        return EXIT_FAIL
    _emit({"status": "PASS", **out}, True)
    return EXIT_PASS


def cmd_models(args: argparse.Namespace) -> int:
    try:
        ws = resolve_workspace_home(args.year, args.home, allow_in_repo=args.allow_in_repo)
        canon = load_json(ws / "canonical" / "canonical.PRIVATE.json")
    except Exception as exc:
        _emit({"status": "BLOCKED", "error": str(exc)}, args.json)
        return EXIT_BLOCKED
    mapper = PublicLabelMapper(private_tokens=_host_private_tokens())
    mapped, redacted_raw, top_red = mapper.map_models(canon.get("models", []))
    _emit(
        {
            "status": "PASS",
            "public_models": mapped[:15],
            "redacted_count": len(redacted_raw),
            "top_model_redacted": top_red,
            "hint": "Add safe official model names to [public] allow_models in aiyear.toml if needed.",
        },
        args.json,
    )
    return EXIT_PASS


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aiyear", description="Distributed AI Year-in-Review Compiler")
    p.add_argument("--version", action="version", version=f"aiyear {__version__}")

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--year", type=int, default=2026)
        sub.add_argument("--timezone", type=str, default="Asia/Seoul")
        sub.add_argument("--home", type=str, default=None, help="Override external AIYEAR_HOME")
        sub.add_argument("--allow-in-repo", action="store_true", help="Testing only: allow workspace inside repo")
        sub.add_argument("--json", action="store_true", help="Machine-readable JSON output")

    sub = p.add_subparsers(dest="cmd", required=True)

    p_doc = sub.add_parser("doctor", help="Check Python, tzdata, browsers, and external workspace isolation")
    add_common(p_doc)
    p_doc.set_defaults(func=cmd_doctor)

    p_demo = sub.add_parser("demo", help="Compile zero-PII synthetic annual infographic and verify public gate")
    p_demo.add_argument("--year", type=int, default=2026)
    p_demo.add_argument("--out", type=str, default=None, help="Copy verified public demo bundle to directory")
    p_demo.add_argument("--no-png", action="store_true")
    p_demo.add_argument("--json", action="store_true")
    p_demo.set_defaults(func=cmd_demo)

    p_disc = sub.add_parser("discover", help="Enumerate local/WSL harnesses and remote candidates without connecting")
    add_common(p_disc)
    p_disc.add_argument("--config", type=str, default=None)
    p_disc.add_argument(
        "--extra-root",
        action="append",
        default=[],
        metavar="HARNESS=PATH",
        help="Additional log root (repeatable), e.g. codex=H:/ColdStorage/Codex",
    )
    p_disc.add_argument("--no-sibling-profiles", action="store_true", help="Do not auto-include ~/.codex-* sibling profiles")
    p_disc.add_argument("--no-wsl", action="store_true")
    p_disc.add_argument("--no-remote-enum", action="store_true")
    p_disc.set_defaults(func=cmd_discover)

    p_imp = sub.add_parser("import", help="Import offline shard bundle from another machine")
    add_common(p_imp)
    p_imp.add_argument("path", type=str, help="Directory containing exported shards/ and optional identity/")
    p_imp.set_defaults(func=cmd_import)

    p_run = sub.add_parser("run", help="Run full pipeline: discover -> collect -> reconcile -> dual build -> verify")
    add_common(p_run)
    p_run.add_argument("--config", type=str, default=None)
    p_run.add_argument(
        "--extra-root",
        action="append",
        default=[],
        metavar="HARNESS=PATH",
        help="Additional log root (repeatable), e.g. codex=H:/ColdStorage/Codex",
    )
    p_run.add_argument("--no-sibling-profiles", action="store_true", help="Do not auto-include ~/.codex-* sibling profiles")
    p_run.add_argument("--yes", action="store_true", help="Non-interactive mode")
    p_run.add_argument(
        "--skip-collect",
        action="store_true",
        help="Skip local collection and merge all shards already present in AIYEAR_HOME/shards (use a fresh --home for imported shards only)",
    )
    p_run.add_argument("--no-wsl", action="store_true")
    p_run.add_argument("--no-remote-enum", action="store_true")
    p_run.add_argument("--no-identity", action="store_true")
    p_run.add_argument("--allow-top-other", action="store_true", help="Proceed even if top model maps to OTHER-MODEL-01")
    p_run.add_argument("--format", choices=["all", "html", "png"], default="all")
    p_run.set_defaults(func=cmd_run)

    p_st = sub.add_parser("status", help="Show redacted pipeline state and NEXT command")
    add_common(p_st)
    p_st.set_defaults(func=cmd_status)

    p_nx = sub.add_parser("next", help="Alias for `status --json` for agent state machine loops")
    add_common(p_nx)
    p_nx.set_defaults(func=cmd_status)

    p_ins = sub.add_parser("inspect", help="Inspect unknown log file shape with zero raw values")
    p_ins.add_argument("path", type=str)
    p_ins.add_argument("--shape-only", action="store_true")
    p_ins.add_argument("--json", action="store_true", default=True)
    p_ins.set_defaults(func=cmd_inspect)

    p_mod = sub.add_parser("models", help="Inspect public vs redacted model classifications")
    add_common(p_mod)
    p_mod.set_defaults(func=cmd_models)

    return p


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "next":
        args.json = True
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
