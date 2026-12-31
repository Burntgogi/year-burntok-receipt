"""Zero-connect discovery for local harnesses, WSL filesystems, and remote config candidates."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiyear.config import AiyearConfig

BUILTIN_ADAPTER_NAMES = ("codex", "claude_code", "opencode", "gemini_cli", "cursor", "antigravity", "pi")
EXTENDED_KNOWN_HARNESSES = (
    "aider",
    "continue",
    "windsurf",
    "cline",
    "roo_code",
    "goose",
    "amp",
    "omp",
    "vibe",
)
WEB_EXPORT_HARNESSES = {"chatgpt_web", "claude_web", "chatgpt", "claude.ai"}
FORBIDDEN_DISCOVERY_SEGMENTS = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".env",
        "keychain",
        "keychains",
        "keyrings",
        "cookies",
        "login data",
        "bravesoftware",
        "brave-browser",
        "google-chrome",
        "microsoft-edge",
        "microsoft edge",
        "firefox",
        "chromium",
    }
)
FORBIDDEN_DISCOVERY_PAIRS = frozenset(
    {
        ("google", "chrome"),
        ("microsoft", "edge"),
        ("application support", "google"),
        ("application support", "microsoft edge"),
        ("application support", "firefox"),
        ("application support", "brave-browser"),
        ("chrome", "user data"),
        ("edge", "user data"),
        ("chromium", "user data"),
        ("brave-browser", "user data"),
        ("arc", "user data"),
        ("mozilla", "firefox"),
        ("library", "safari"),
        ("library", "keychains"),
    }
)


FORBIDDEN_DISCOVERY_PREFIXES = (
    "google-chrome",
    "microsoft-edge",
    "microsoft edge",
    "chrome ",
    "edge ",
    "brave-browser",
    "firefox",
)


def is_symlink_or_junction(path: Path) -> bool:
    """True if path itself is a symlink or Windows NTFS junction (without following it)."""
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
    except OSError:
        return True
    return False


def has_symlink_ancestor(path: Path) -> bool:
    """True if `path` or any of its parent path components is a symlink or NTFS junction."""
    cur = path
    while True:
        if is_symlink_or_junction(cur):
            return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def _path_hits_forbidden_segment(path: Path) -> bool:
    low_parts = [part.lower() for part in path.parts]
    if set(low_parts) & FORBIDDEN_DISCOVERY_SEGMENTS:
        return True
    for part in low_parts:
        if part == ".env" or part.startswith(".env."):
            return True
        if any(part.startswith(pref) for pref in FORBIDDEN_DISCOVERY_PREFIXES):
            return True
    for a, b in zip(low_parts, low_parts[1:]):
        if (a, b) in FORBIDDEN_DISCOVERY_PAIRS:
            return True
    return False


def is_forbidden_discovery_path(path: Path) -> bool:
    """Hard-block credential, key, browser-profile, and secret directories (raw and resolved)."""
    if _path_hits_forbidden_segment(path):
        return True
    try:
        resolved = path.resolve()
    except OSError:
        return True
    return _path_hits_forbidden_segment(resolved)


def is_unsafe_extra_root(path: Path, home: Path | None = None) -> str | None:
    """Reject overly broad explicit roots (filesystem root or user home root itself)."""
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return "unresolvable"
    if resolved == resolved.parent:
        return "filesystem_root"
    if home is not None:
        try:
            if resolved == home.expanduser().resolve():
                return "home_root"
        except OSError:
            pass
    return None


def safe_walk_files(root: Path, predicate) -> list[Path]:
    """Walk files under `root` without following directory or file symlinks, pruning forbidden paths."""
    found: list[Path] = []
    if has_symlink_ancestor(root):
        return found
    if is_forbidden_discovery_path(root):
        return found
    if root.is_file():
        if predicate(root):
            found.append(root)
        return found
    if not root.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        if is_forbidden_discovery_path(dp):
            dirnames[:] = []
            continue
        # Prune forbidden subdirs and symlinked subdirs
        kept: list[str] = []
        for dn in sorted(dirnames):
            sub = dp / dn
            is_link = sub.is_symlink() or (hasattr(sub, "is_junction") and sub.is_junction())
            if is_link or is_forbidden_discovery_path(sub):
                continue
            kept.append(dn)
        dirnames[:] = kept
        for fn in sorted(filenames):
            fp = dp / fn
            if fp.is_symlink() or (hasattr(fp, "is_junction") and fp.is_junction()):
                continue
            if not predicate(fp):
                continue
            if is_forbidden_discovery_path(fp):
                continue
            found.append(fp)
    return found


def _codex_sibling_profile_roots(home: Path, existing_bases: set[Path]) -> tuple[list[Path], int]:
    """Find direct-child ~/.codex-* / ~/.codex_* profile dirs containing sessions or archived_sessions."""
    roots: list[Path] = []
    profile_count = 0
    seen_bases = set(existing_bases)
    try:
        entries = sorted(home.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return roots, profile_count

    for entry in entries:
        low = entry.name.lower()
        if not (low.startswith(".codex-") or low.startswith(".codex_")):
            continue
        if is_forbidden_discovery_path(entry):
            continue
        try:
            if not entry.is_dir():
                continue
            resolved_base = entry.resolve()
        except OSError:
            continue
        if resolved_base in seen_bases:
            continue

        sub_roots: list[Path] = []
        for sub_name in ("sessions", "archived_sessions"):
            sub = entry / sub_name
            try:
                if sub.is_dir() and not is_forbidden_discovery_path(sub):
                    sub_roots.append(sub)
            except OSError:
                continue
        if sub_roots:
            seen_bases.add(resolved_base)
            profile_count += 1
            roots.extend(sub_roots)
    return roots, profile_count


@dataclass
class DiscoveredHarness:
    harness: str
    evidence_state: str  # installed|configured|observed|collected|excluded|unreachable|unsupported
    roots: list[str] = field(default_factory=list)
    source_kinds: list[str] = field(default_factory=list)
    supported_builtin: bool = True
    note: str = ""


@dataclass
class DiscoveredRemote:
    alias: str
    kind: str  # ssh|tailscale|t3
    approved: bool = False
    note: str = ""


def _default_harness_roots(home: Path, appdata: Path | None = None, *, use_env: bool = True) -> dict[str, list[Path]]:
    codex_base = Path(os.environ["CODEX_HOME"]).expanduser() if (use_env and os.environ.get("CODEX_HOME")) else (home / ".codex")
    codex_roots = [codex_base / "sessions", codex_base / "archived_sessions"]
    if codex_base != (home / ".codex"):
        codex_roots.extend([home / ".codex" / "sessions", home / ".codex" / "archived_sessions"])

    claude_roots = [home / ".claude" / "projects"]
    if use_env and os.environ.get("CLAUDE_CONFIG_DIR"):
        claude_cfg = Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser() / "projects"
        if claude_cfg != claude_roots[0]:
            claude_roots.insert(0, claude_cfg)

    pi_roots = [home / ".pi" / "agent" / "sessions"]
    if use_env and os.environ.get("PI_CODING_AGENT_DIR"):
        pi_cfg = Path(os.environ["PI_CODING_AGENT_DIR"]).expanduser() / "sessions"
        if pi_cfg != pi_roots[0]:
            pi_roots.insert(0, pi_cfg)

    out: dict[str, list[Path]] = {
        "codex": codex_roots,
        "claude_code": claude_roots,
        "opencode": [home / ".local" / "share" / "opencode"],
        "gemini_cli": [home / ".gemini" / "tmp"],
        "cursor": [home / ".cursor"],
        "antigravity": [
            home / ".gemini" / "antigravity" / "conversations",
            home / ".gemini" / "antigravity-cli" / "conversations",
            home / ".gemini" / "antigravity" / "brain",
        ],
        "pi": pi_roots,
        # Extended known AI coding harnesses (metadata/existence trace only; never read transcripts)
        "aider": [home / ".aider", home / ".aider.chat.history.md"],
        "continue": [home / ".continue"],
        "windsurf": [home / ".codeium" / "windsurf"],
        "cline": [home / ".cline"],
        "roo_code": [home / ".roo-code", home / ".roo"],
        "goose": [home / ".config" / "goose"],
        "amp": [home / ".config" / "amp", home / ".amp"],
        "omp": [home / ".omp"],
        "vibe": [home / ".vibe"],
    }
    if appdata:
        out["cursor"].append(appdata / "Cursor")
        out["windsurf"].append(appdata / "Windsurf")
    return out


def _binary_candidates() -> dict[str, list[str]]:
    return {
        "codex": ["codex"],
        "claude_code": ["claude"],
        "opencode": ["opencode"],
        "gemini_cli": ["gemini"],
        "cursor": ["cursor"],
        "antigravity": ["agy", "antigravity"],
        "aider": ["aider"],
        "continue": ["cn"],
        "windsurf": ["windsurf"],
        "goose": ["goose"],
        "amp": ["amp"],
        "omp": ["omp"],
        "pi": ["pi"],
        "vibe": ["vibe"],
    }


def _enumerate_wsl_homes() -> list[tuple[str, Path]]:
    """Enumerate WSL distros via `wsl -l -q` and map to \\\\wsl$\\<distro>\\home\\* without executing in WSL."""
    if os.name != "nt" or not shutil.which("wsl"):
        return []
    homes: list[tuple[str, Path]] = []
    try:
        proc = subprocess.run(
            ["wsl", "-l", "-q"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        raw = proc.stdout
        text = raw.decode("utf-16-le", errors="ignore") if b"\x00" in raw else raw.decode("utf-8", errors="ignore")
        for line in text.splitlines():
            distro = line.strip().lstrip("\ufeff")
            if not distro:
                continue
            wsl_home_root = Path(f"//wsl$/{distro}/home")
            try:
                if wsl_home_root.is_dir():
                    for udir in wsl_home_root.iterdir():
                        if udir.is_dir():
                            homes.append((distro, udir))
            except OSError:
                continue
    except (OSError, subprocess.SubprocessError):
        return []
    return homes


def _enumerate_ssh_aliases(home: Path) -> list[DiscoveredRemote]:
    """Enumerate explicit Host aliases from ~/.ssh/config without connecting or scanning networks."""
    cfg = home / ".ssh" / "config"
    if not cfg.exists():
        return []
    remotes: list[DiscoveredRemote] = []
    seen: set[str] = set()
    try:
        for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            low = s.lower()
            if low.startswith("host "):
                for tok in s.split()[1:]:
                    if any(ch in tok for ch in ("*", "?", "!")):
                        continue
                    if tok not in seen:
                        seen.add(tok)
                        remotes.append(DiscoveredRemote(alias=tok, kind="ssh", approved=False))
    except OSError:
        return []
    return remotes


def _enumerate_tailscale_self_owned() -> list[DiscoveredRemote]:
    """Enumerate only self-owned Tailscale peers from local status (never connects or scans)."""
    ts_bin = shutil.which("tailscale")
    if not ts_bin:
        return []
    try:
        proc = subprocess.run([ts_bin, "status", "--json"], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        data = json.loads(proc.stdout)
        self_node = data.get("Self") or {}
        self_uid = self_node.get("UserID")
        peers = data.get("Peer") or {}
        out: list[DiscoveredRemote] = []
        for peer in peers.values():
            if not isinstance(peer, dict):
                continue
            # Strictly include only peers owned by the exact same Tailscale user
            if self_uid is not None and peer.get("UserID") != self_uid:
                continue
            name = str(peer.get("HostName") or "").strip()
            if name:
                out.append(
                    DiscoveredRemote(
                        alias=name,
                        kind="tailscale",
                        approved=False,
                        note="online" if peer.get("Online") else "offline",
                    )
                )
        return out
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def build_collection_plan(
    cfg: AiyearConfig,
    *,
    include_wsl: bool = True,
    include_remote_enum: bool = True,
    include_sibling_profiles: bool = True,
    home_override: Path | None = None,
) -> dict[str, Any]:
    """Unify explicit config and auto-discovery into a single deterministic Collection Plan."""
    home = home_override.expanduser().resolve() if home_override else Path.home()
    appdata = None if home_override else (Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else None)
    local_defaults = _default_harness_roots(home, appdata)
    bins = _binary_candidates()

    wsl_homes = _enumerate_wsl_homes() if (include_wsl and cfg.discovery != "only" and home_override is None) else []

    exclude_set = set(cfg.harnesses_exclude)
    include_set = set(cfg.harnesses_include)

    # Determine candidate harness universe
    if cfg.discovery == "only":
        target_harnesses = list(dict.fromkeys(cfg.harnesses_include or list(cfg.extra_paths.keys())))
    else:
        target_harnesses = list(
            dict.fromkeys([*BUILTIN_ADAPTER_NAMES, *EXTENDED_KNOWN_HARNESSES, *cfg.harnesses_include, *cfg.extra_paths.keys()])
        )

    harnesses_plan: list[dict[str, Any]] = []
    missing_extra_paths: list[dict[str, str]] = []
    blocked_extra_roots: list[dict[str, str]] = []
    for h in target_harnesses:
        if h in exclude_set:
            harnesses_plan.append(
                {
                    "harness": h,
                    "evidence_state": "excluded",
                    "roots": [],
                    "source_kinds": [],
                    "supported_builtin": h in BUILTIN_ADAPTER_NAMES,
                    "note": "Excluded by config",
                }
            )
            continue

        if h in WEB_EXPORT_HARNESSES:
            harnesses_plan.append(
                {
                    "harness": h,
                    "evidence_state": "unsupported",
                    "roots": [],
                    "source_kinds": ["export_required"],
                    "supported_builtin": False,
                    "note": "Web service requires official Export ZIP import",
                }
            )
            continue

        roots: list[str] = []
        kinds: list[str] = []
        sibling_profiles_count = 0
        sibling_profiles_skipped = 0

        # Explicit extra paths first (hard-block credential/secret dirs, symlinks & overly broad roots; diagnose missing paths)
        for ep in cfg.extra_paths.get(h, []):
            p = Path(ep).expanduser()
            if has_symlink_ancestor(p):
                blocked_extra_roots.append({"harness": h, "reason": "symlink_blocked"})
                continue
            if is_forbidden_discovery_path(p):
                blocked_extra_roots.append({"harness": h, "reason": "forbidden_path"})
                continue
            unsafe_reason = is_unsafe_extra_root(p, home=home)
            if unsafe_reason is not None:
                blocked_extra_roots.append({"harness": h, "reason": unsafe_reason})
                continue
            try:
                exists = p.exists()
            except OSError:
                exists = False
            if not exists:
                missing_extra_paths.append({"harness": h, "reason": "path_not_found"})
                continue
            rp = str(p.resolve())
            if rp not in roots:
                roots.append(rp)
                kinds.append("explicit")

        # Local default roots (if discovery != only OR no explicit paths provided for an included harness)
        if cfg.discovery != "only" or (h in include_set and not roots):
            for dp in local_defaults.get(h, []):
                if has_symlink_ancestor(dp) or is_forbidden_discovery_path(dp):
                    continue
                if dp.exists():
                    rp = str(dp.resolve())
                    if rp not in roots:
                        roots.append(rp)
                        kinds.append("local")

        # Multi-account Codex sibling profiles (~/.codex-*, ~/.codex_*) containing sessions/ or archived_sessions/
        if h == "codex" and cfg.discovery != "only":
            existing_codex_bases: set[Path] = set()
            for dp in local_defaults.get("codex", []):
                try:
                    existing_codex_bases.add(dp.parent.resolve())
                except OSError:
                    pass
            sib_roots, sib_count = _codex_sibling_profile_roots(home, existing_codex_bases)
            if include_sibling_profiles:
                for sr in sib_roots:
                    if is_symlink_or_junction(sr) or is_symlink_or_junction(sr.parent):
                        continue
                    rp = str(sr.resolve())
                    if rp not in roots:
                        roots.append(rp)
                        kinds.append("sibling_profile")
                sibling_profiles_count += sib_count
            else:
                sibling_profiles_skipped += sib_count

        # WSL filesystem roots
        if wsl_homes and h in local_defaults:
            for distro, w_home in wsl_homes:
                w_defaults = _default_harness_roots(w_home, use_env=False)
                for wp in w_defaults.get(h, []):
                    try:
                        if wp.exists() and not is_symlink_or_junction(wp) and not is_forbidden_discovery_path(wp):
                            rp = str(wp)
                            if rp not in roots:
                                roots.append(rp)
                                kinds.append(f"wsl:{distro}")
                    except OSError:
                        continue
                if h == "codex" and cfg.discovery != "only":
                    w_bases = set()
                    try:
                        w_bases.add((w_home / ".codex").resolve())
                    except OSError:
                        pass
                    wsib_roots, wsib_count = _codex_sibling_profile_roots(w_home, w_bases)
                    if include_sibling_profiles:
                        for sr in wsib_roots:
                            rp = str(sr)
                            if rp not in roots:
                                roots.append(rp)
                                kinds.append(f"wsl:{distro}:sibling_profile")
                        sibling_profiles_count += wsib_count
                    else:
                        sibling_profiles_skipped += wsib_count

        has_bin = any(shutil.which(b) is not None for b in bins.get(h, []))
        supported = h in BUILTIN_ADAPTER_NAMES

        if roots:
            state = "configured" if supported else "unsupported"
        elif any(m["harness"] == h for m in missing_extra_paths):
            state = "unreachable"
        elif has_bin:
            state = "installed"
        elif h in include_set:
            state = "unreachable"
        else:
            continue

        entry_dict: dict[str, Any] = {
            "harness": h,
            "evidence_state": state,
            "roots": roots,
            "source_kinds": sorted(set(kinds)),
            "supported_builtin": supported,
            "note": "" if supported else "Detected without built-in adapter (T1 manifest or PR required)",
        }
        if sibling_profiles_count:
            entry_dict["sibling_profiles_count"] = sibling_profiles_count
        if sibling_profiles_skipped:
            entry_dict["sibling_profiles_skipped"] = sibling_profiles_skipped
        harnesses_plan.append(entry_dict)

    # Enumerate remote candidates (ZERO connections made)
    remotes_plan: list[dict[str, Any]] = []
    if include_remote_enum:
        seen_rem: set[tuple[str, str]] = set()
        for rc in cfg.remotes:
            seen_rem.add((rc.kind, rc.alias))
            remotes_plan.append(
                {
                    "alias": rc.alias,
                    "kind": rc.kind,
                    "approved": rc.enabled,
                    "with_labels": rc.with_labels,
                    "note": "configured",
                }
            )
        if cfg.discovery != "only":
            for cand in (*_enumerate_ssh_aliases(home), *_enumerate_tailscale_self_owned()):
                if (cand.kind, cand.alias) not in seen_rem:
                    seen_rem.add((cand.kind, cand.alias))
                    remotes_plan.append(
                        {
                            "alias": cand.alias,
                            "kind": cand.kind,
                            "approved": False,
                            "with_labels": False,
                            "note": cand.note or "enumerated (requires explicit approval or offline export)",
                        }
                    )

    return {
        "schema": "aiyear.plan/1.0",
        "year": cfg.year,
        "timezone": cfg.timezone,
        "discovery": cfg.discovery,
        "platform": platform.system(),
        "include_sibling_profiles": include_sibling_profiles,
        "harnesses": harnesses_plan,
        "missing_extra_paths": missing_extra_paths,
        "blocked_extra_roots": blocked_extra_roots,
        "remotes": remotes_plan,
        "official_snapshots": len(cfg.official),
    }
