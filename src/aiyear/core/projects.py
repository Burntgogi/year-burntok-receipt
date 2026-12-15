"""Project attribution, OS home/temp exclusion, WSL path canonicalization, and git remote normalization."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any

from aiyear.crypto import KeyRing

_WSL_MNT_RE = re.compile(r"^/mnt/([a-zA-Z])(?:/(.*))?$")
_WIN_DRIVE_RE = re.compile(r"^([a-zA-Z]):[\\/](.*)$")
_WSL_UNC_RE = re.compile(r"^[\\/]{2}wsl(?:\.localhost|\$)[\\/]([^\\/]+)[\\/](.*)$", re.IGNORECASE)
_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_NUMERIC_SEG_RE = re.compile(r"^[0-9]+$")
_TEMP_NAMES = {
    "tmp",
    "temp",
    "var",
    "private",
    "sandbox",
    "worktree",
    "worktrees",
    "scratch",
    "appdata",
    "local",
    "roaming",
    "system32",
    "windows",
    "users",
    "home",
    "root",
}


def canonicalize_path_str(raw_path: str | None) -> str | None:
    """Normalize Windows, POSIX, and WSL /mnt/<drive> paths into a consistent canonical string."""
    if not raw_path:
        return None
    s = raw_path.strip().replace("\\", "/")
    if not s:
        return None

    # Remove trailing slashes except root
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]

    # Normalize /mnt/c/foo -> c:/foo so WSL and Windows produce identical keys
    m_wsl = _WSL_MNT_RE.match(s)
    if m_wsl:
        drive = m_wsl.group(1).lower()
        rest = (m_wsl.group(2) or "").strip("/")
        return f"{drive}:/{rest}" if rest else f"{drive}:/"

    m_win = _WIN_DRIVE_RE.match(s)
    if m_win:
        drive = m_win.group(1).lower()
        rest = m_win.group(2).strip("/")
        return f"{drive}:/{rest}" if rest else f"{drive}:/"

    return s


def is_home_or_non_project_path(raw_path: str | None) -> bool:
    """Reject OS home roots, drive roots, temp dirs, UUID/numeric dirs as non-projects."""
    canon = canonicalize_path_str(raw_path)
    if not canon:
        return True
    low = canon.lower()

    # Drive roots or POSIX root
    if low == "/" or re.fullmatch(r"[a-z]:/", low):
        return True

    # OS home roots: C:/Users/<user>, /Users/<user>, /home/<user>, /root
    if re.fullmatch(r"[a-z]:/users/[^/]+", low):
        return True
    if re.fullmatch(r"/(?:users|home)/[^/]+", low):
        return True
    if low == "/root" or low == "~":
        return True

    # Check against current user's actual home directory
    cur_home = canonicalize_path_str(str(Path.home()))
    if cur_home and low == cur_home.lower():
        return True

    # Reject temp / system directories
    if "/temp/" in low or "/tmp/" in low or low.endswith("/temp") or low.endswith("/tmp"):
        return True
    if "/appdata/" in low or "/.t3/userdata" in low or "/.gemini/antigravity" in low:
        return True

    parts = [p for p in canon.split("/") if p and not re.fullmatch(r"[a-z]:", p, re.IGNORECASE)]
    if not parts:
        return True
    leaf = parts[-1]
    if leaf.lower() in _TEMP_NAMES:
        return True
    if _UUID_SEG_RE.match(leaf) or _HEX_SEG_RE.match(leaf) or _NUMERIC_SEG_RE.match(leaf):
        return True
    if leaf.startswith(".") and len(parts) <= 3:
        return True
    return False


def normalize_git_remote(url: str) -> str:
    """Normalize SSH/HTTPS git remote URLs to host/owner/repo lowercase form."""
    s = url.strip()
    if s.startswith("git@"):
        s = s[4:].replace(":", "/", 1)
    else:
        s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
        if "@" in s.split("/", 1)[0]:
            s = s.split("@", 1)[1]
    s = s.rstrip("/")
    if s.endswith(".git"):
        s = s[:-4]
    return s.lower()


def find_git_remote_for_path(raw_path: str | None) -> str | None:
    """Read .git/config directly (no subprocess) to extract normalized origin URL if local."""
    if not raw_path:
        return None
    try:
        p = Path(raw_path)
        if not p.exists():
            return None
        cur = p if p.is_dir() else p.parent
        for parent in (cur, *list(cur.parents)[:4]):
            git_entry = parent / ".git"
            if git_entry.is_dir():
                cfg = git_entry / "config"
            elif git_entry.is_file():
                # Worktree pointer: gitdir: <path>
                txt = git_entry.read_text(encoding="utf-8", errors="ignore").strip()
                if txt.startswith("gitdir:"):
                    gd = Path(txt.split(":", 1)[1].strip())
                    if not gd.is_absolute():
                        gd = (parent / gd).resolve()
                    commondir = gd / "commondir"
                    if commondir.exists():
                        rel = commondir.read_text(encoding="utf-8", errors="ignore").strip()
                        gd = (gd / rel).resolve()
                    cfg = gd / "config"
                else:
                    continue
            else:
                continue
            if cfg.exists():
                in_origin = False
                for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("["):
                        in_origin = stripped.lower() == '[remote "origin"]'
                    elif in_origin and stripped.lower().startswith("url"):
                        parts = stripped.split("=", 1)
                        if len(parts) == 2 and parts[1].strip():
                            return normalize_git_remote(parts[1].strip())
                return None
    except OSError:
        return None
    return None


def attribute_project(
    raw_cwd: str | None,
    host_ref: str,
    keyring: KeyRing,
    *,
    resolve_local_git: bool = True,
) -> tuple[str | None, str | None, str | None]:
    """Return (project_key, display_basename, canonical_key) or (None, None, None) if unassigned."""
    if is_home_or_non_project_path(raw_cwd):
        return None, None, None

    canon = canonicalize_path_str(raw_cwd)
    assert canon is not None
    parts = [p for p in canon.split("/") if p and not re.fullmatch(r"[a-z]:", p, re.IGNORECASE)]
    basename = parts[-1] if parts else None
    if not basename:
        return None, None, None

    git_remote = find_git_remote_for_path(raw_cwd) if resolve_local_git else None
    if git_remote:
        canonical_key = f"git:{git_remote}"
    else:
        canonical_key = f"path:{host_ref}:{canon.lower()}"

    pkey = keyring.project_key(canonical_key)
    return pkey, basename, canonical_key


def load_projects_overrides(workspace: Path) -> dict[str, dict[str, Any]]:
    """Load optional AIYEAR_HOME/projects.toml user rename/merge/hide overrides."""
    path = workspace / "projects.toml"
    if not path.exists():
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for key, val in data.get("projects", {}).items():
        if isinstance(val, dict):
            out[str(key)] = dict(val)
    return out
