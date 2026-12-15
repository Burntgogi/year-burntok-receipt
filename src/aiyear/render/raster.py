"""Zero-dependency-first PNG rasterizer: System Chrome/Edge CLI -> Installed Playwright -> HTML fallback."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from aiyear.privacy.verify import strip_png_metadata, verify_png_clean


def find_system_browser() -> Path | None:
    """Locate an already-installed Chrome, Chromium, or Edge binary without downloading anything."""
    env_override = os.environ.get("AIYEAR_BROWSER")
    if env_override and Path(env_override).exists():
        return Path(env_override)

    candidates: list[Path] = []
    if os.name == "nt":
        for root in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), os.environ.get("LOCALAPPDATA")):
            if not root:
                continue
            r = Path(root)
            candidates.extend(
                [
                    r / "Google/Chrome/Application/chrome.exe",
                    r / "Microsoft/Edge/Application/msedge.exe",
                    r / "Chromium/Application/chrome.exe",
                ]
            )
    else:
        for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
        mac_chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        mac_edge = Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
        candidates.extend([mac_chrome, mac_edge])

    for c in candidates:
        if c.exists():
            return c
    return None


def _raster_via_browser_cli(browser: Path, poster_html: Path, out_png: Path, width: int, height: int) -> bool:
    tmpdir = Path(tempfile.mkdtemp(prefix="aiyear_chrome_"))
    try:
        uri = poster_html.resolve().as_uri()
        cmd = [
            str(browser),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--hide-scrollbars",
            f"--user-data-dir={tmpdir}",
            f"--window-size={width},{height}",
            "--force-device-scale-factor=1",
            "--virtual-time-budget=2500",
            f"--screenshot={out_png.resolve()}",
            uri,
        ]
        proc = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
        if proc.returncode == 0 and out_png.exists() and out_png.stat().st_size > 5000:
            return True
        return False
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _raster_via_playwright(poster_html: Path, out_png: Path, width: int, height: int) -> bool:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": width, "height": height}, device_scale_factor=1)
            page.goto(poster_html.resolve().as_uri(), wait_until="load")
            page.screenshot(path=str(out_png.resolve()), full_page=False)
            browser.close()
        return out_png.exists() and out_png.stat().st_size > 5000
    except Exception:
        return False


def rasterize_poster(
    poster_html: Path,
    out_png: Path,
    *,
    width: int = 1600,
    height: int = 2000,
    strip_metadata: bool = True,
) -> tuple[bool, str]:
    """Rasterize poster.html to PNG using Chrome/Edge CLI first, then installed Playwright, else fallback."""
    browser = find_system_browser()
    engine = "none"
    ok = False

    if browser is not None:
        ok = _raster_via_browser_cli(browser, poster_html, out_png, width, height)
        if ok:
            engine = f"system-browser:{browser.name}"

    if not ok:
        ok = _raster_via_playwright(poster_html, out_png, width, height)
        if ok:
            engine = "playwright"

    if not ok:
        if out_png.exists():
            out_png.unlink(missing_ok=True)
        return False, "none"

    if strip_metadata:
        strip_png_metadata(out_png)
        errs = verify_png_clean(out_png, expected_width=width, expected_height=height)
        if errs:
            return False, f"{engine}:verify_failed:{'; '.join(errs)}"

    return True, engine
