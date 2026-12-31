"""Isolated subprocess rendering, synthetic baseline extraction, non-interference check, and atomic promotion."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from aiyear import CANARY_PREFIX
from aiyear.privacy.projection import build_private_dto, build_public_projection
from aiyear.privacy.verify import _HTMLTokenExtractor, _tokenize_words, verify_public_bundle
from aiyear.render.raster import rasterize_poster

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_KERNEL_MARKER = "/*__KERNEL__*/"


def _load_template(name: str) -> str:
    """Read a template and inline the shared render kernel (DOM-safe builders, i18n, geometry)."""
    raw = (_TEMPLATES_DIR / name).read_text(encoding="utf-8")
    if _KERNEL_MARKER in raw:
        kernel = (_TEMPLATES_DIR / "_kernel.js").read_text(encoding="utf-8")
        if "</script" in kernel.lower():
            raise RuntimeError("render kernel must not contain a closing script tag")
        raw = raw.replace(_KERNEL_MARKER, kernel)
    return raw


def _render_from_json_file(dataset_json: Path, out_dir: Path, *, render_png: bool) -> dict[str, Any]:
    """Render web.html and poster.html strictly from a single JSON dataset file (no access to other files)."""
    data = json.loads(dataset_json.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    edition = str(data.get("edition", "public"))
    is_private = edition == "private"
    canary = str(data.get("canary", "")) if is_private else ""
    canary_comment = f"<!-- {canary} -->" if is_private and canary else ""

    # Escape </script> defensively in embedded JSON
    safe_json = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    poster_tpl = _load_template("poster.html")
    poster_html_str = (
        poster_tpl.replace("<!--__CANARY_COMMENT__-->", canary_comment)
        .replace("__DATA_JSON__", safe_json)
    )
    poster_name = "poster.PRIVATE.html" if is_private else "poster.html"
    poster_html_path = out_dir / poster_name
    poster_html_path.write_text(poster_html_str, encoding="utf-8")

    png_ok = False
    png_engine = "skipped"
    poster_data_uri = ""
    png_name = "poster.PRIVATE.png" if is_private else "poster.png"
    png_path = out_dir / png_name

    if render_png:
        png_ok, png_engine = rasterize_poster(
            poster_html_path,
            png_path,
            width=1600,
            height=2000,
            strip_metadata=not is_private,
        )
        if png_ok and png_path.exists():
            b64 = base64.b64encode(png_path.read_bytes()).decode("ascii")
            poster_data_uri = f"data:image/png;base64,{b64}"

    web_tpl = _load_template("web.html")
    web_html_str = (
        web_tpl.replace("<!--__CANARY_COMMENT__-->", canary_comment)
        .replace("__DATA_JSON__", safe_json)
        .replace("__POSTER_DATA_URI__", poster_data_uri)
    )
    web_name = "index.PRIVATE.html" if is_private else "index.html"
    (out_dir / web_name).write_text(web_html_str, encoding="utf-8")

    return {
        "edition": edition,
        "web": web_name,
        "poster_html": poster_name,
        "poster_png": png_name if png_ok else None,
        "png_engine": png_engine,
    }


def render_isolated_subprocess(dataset: dict[str, Any], out_dir: Path, *, render_png: bool) -> dict[str, Any]:
    """Run renderer in a dedicated subprocess that ONLY receives the serialized dataset JSON path."""
    tmpdir = Path(tempfile.mkdtemp(prefix="aiyear_render_"))
    try:
        ds_file = tmpdir / "dataset.json"
        ds_file.write_text(json.dumps(dataset, ensure_ascii=False), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "aiyear.render.builder",
                "--dataset",
                str(ds_file),
                "--out",
                str(out_dir),
                *(["--png"] if render_png else []),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Isolated renderer failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return json.loads(proc.stdout.strip())
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def extract_template_baseline_tokens() -> set[str]:
    """Extract positive static tokens from the templates themselves (rendered with minimal synthetic payload)."""
    tokens: set[str] = set()
    for tpl_name in ("web.html", "poster.html"):
        raw = _load_template(tpl_name)
        raw = raw.replace("<!--__CANARY_COMMENT__-->", "").replace("__DATA_JSON__", "{}").replace("__POSTER_DATA_URI__", "")
        p = _HTMLTokenExtractor()
        p.feed(raw)
        for chunk in (*p.text_chunks, *p.attr_values):
            tokens.update(_tokenize_words(chunk))
    return tokens


def check_non_interference(
    canonical: dict[str, Any],
    *,
    explicit_allow_models: list[str] | None,
    explicit_allow_skills: list[str] | None = None,
    private_tokens: set[str],
) -> tuple[bool, str]:
    """Verify mutating all project names/internal model strings yields byte-identical public HTML/JSON."""
    pub_a, _ = build_public_projection(
        canonical,
        explicit_allow_models=explicit_allow_models,
        explicit_allow_skills=explicit_allow_skills,
        private_tokens=private_tokens,
    )

    mutated = json.loads(json.dumps(canonical))
    for i, p in enumerate(mutated.get("projects", [])):
        p["display_name"] = f"SecretMutatedName_{i}_{'X' * (i * 5 + 3)}"
        p["project_key"] = f"P-mutated-{i:04d}"
    for i, m in enumerate(mutated.get("models", [])):
        # Mutate only non-public internal models (those that would map to OTHER-MODEL)
        raw = str(m.get("model_raw") or "")
        if "internal" in raw.lower() or "mycorp" in raw.lower():
            m["model_raw"] = f"acme-secret-deploy-{i}"

    pub_b, _ = build_public_projection(
        mutated,
        explicit_allow_models=explicit_allow_models,
        explicit_allow_skills=explicit_allow_skills,
        private_tokens=private_tokens,
    )
    bytes_a = json.dumps(pub_a, sort_keys=True, ensure_ascii=False).encode("utf-8")
    bytes_b = json.dumps(pub_b, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if bytes_a != bytes_b:
        return False, "Non-interference check failed: mutating private project names altered Public Projection!"
    return True, "PASS"


def build_dual_editions(
    canonical: dict[str, Any],
    *,
    workspace: Path,
    canary: str,
    private_denylist: set[str],
    explicit_allow_models: list[str] | None = None,
    explicit_allow_skills: list[str] | None = None,
    render_png: bool = True,
    require_png: bool = False,
) -> dict[str, Any]:
    """Build Private Edition and Public Edition in separate subprocesses, verify Public, and atomically promote."""
    dist_dir = workspace / "dist"
    priv_dir = dist_dir / "private"
    pub_final = dist_dir / "public"
    priv_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build Private Edition (full unredacted + canary)
    priv_dto = build_private_dto(canonical, canary=canary)
    priv_res = render_isolated_subprocess(priv_dto, priv_dir, render_png=render_png)

    # 2. Build Public Projection + Non-Interference check
    pub_dto, pub_meta = build_public_projection(
        canonical,
        explicit_allow_models=explicit_allow_models,
        explicit_allow_skills=explicit_allow_skills,
        private_tokens=private_denylist,
    )
    ni_ok, ni_msg = check_non_interference(
        canonical,
        explicit_allow_models=explicit_allow_models,
        explicit_allow_skills=explicit_allow_skills,
        private_tokens=private_denylist,
    )

    # 3. Render Public Edition into staging temp dir (NEVER overwrite pub_final before verification PASS)
    staging_dir = Path(tempfile.mkdtemp(prefix="aiyear_pub_stage_", dir=str(dist_dir)))
    try:
        pub_render_res = render_isolated_subprocess(pub_dto, staging_dir, render_png=render_png)
        baseline_tokens = extract_template_baseline_tokens()

        # Enrich private denylist with canary and all project display names
        full_denylist = set(private_denylist)
        full_denylist.add(canary)
        for p in canonical.get("projects", []):
            dn = str(p.get("display_name") or "").strip()
            if dn:
                full_denylist.add(dn)

        ver = verify_public_bundle(
            staging_dir,
            baseline_tokens=baseline_tokens,
            private_denylist=full_denylist,
            explicit_allow_models=explicit_allow_models,
            explicit_allow_skills=explicit_allow_skills,
            require_png=require_png,
        )
        if not ni_ok:
            ver["result"] = "FAIL"
            ver["errors"].append(ni_msg)

        if ver["result"] != "PASS":
            return {
                "result": "FAIL",
                "promoted": False,
                "private": priv_res,
                "public_render": pub_render_res,
                "public_meta": pub_meta,
                "verification": ver,
            }

        # Write VERIFIED.json inside staging before atomic promote
        # Never emit raw colliding private project names into public VERIFIED.json
        verified_manifest = {
            "result": "PASS",
            "schema_version": pub_dto["schema_version"],
            "year": pub_dto["year"],
            "non_interference": "PASS",
            "warnings": ver["warnings"],
            "common_word_collisions_count": len(ver["common_word_collisions_handled"]),
            "files_sha256": ver["files_sha256"],
        }
        (staging_dir / "VERIFIED.json").write_text(
            json.dumps(verified_manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        # Atomic promotion: swap staging_dir into pub_final
        backup_old = None
        if pub_final.exists():
            backup_old = dist_dir / f".public_old_{os.getpid()}"
            if backup_old.exists():
                shutil.rmtree(backup_old)
            os.replace(pub_final, backup_old)
        os.replace(staging_dir, pub_final)
        if backup_old and backup_old.exists():
            shutil.rmtree(backup_old, ignore_errors=True)

        return {
            "result": "PASS",
            "promoted": True,
            "private_dir": str(priv_dir),
            "public_dir": str(pub_final),
            "private": priv_res,
            "public_render": pub_render_res,
            "public_meta": pub_meta,
            "verification": ver,
        }
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--png", action="store_true")
    ns = ap.parse_args()
    res = _render_from_json_file(ns.dataset, ns.out, render_png=ns.png)
    print(json.dumps(res, ensure_ascii=False))
