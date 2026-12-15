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

BUILTIN_ADAPTER_NAMES = ("codex", "claude_code", "opencode", "gemini_cli", "cursor", "antigravity")
EXTENDED_KNOWN_HARNESSES = (
    "aider",
    "continue",
    "windsurf",
    "cline",
    "roo_code",
    "goose",
    "amp",
    "omp",
    "pi",
    "dsh",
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
        "keyrings",
        "cookies",
        "login data",
    }
)


def is_forbidden_discovery_path(path: Path) -> bool:
    """Hard-block credential, key, browser-profile, and secret directories from discovery."""
    parts = {part.lower() for part in path.parts}
    if parts & FORBIDDEN_DISCOVERY_SEGMENTS:
        return True
    name = path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    return False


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

    out: dict[str, list[Path]] = {
        "codex": codex_roots,
        "claude_code": [home / ".claude" / "projects"],
        "opencode": [home / ".local" / "share" / "opencode"],
        "gemini_cli": [home / ".gemini" / "tmp"],
        "cursor": [home / ".cursor"],
        "antigravity": [home / ".gemini" / "antigravity" / "brain"],
        # Extended known AI coding harnesses (metadata/existence trace only; never read transcripts)
        "aider": [home / ".aider", home / ".aider.chat.history.md"],
        "continue": [home / ".continue"],
        "windsurf": [home / ".codeium" / "windsurf"],
        "cline": [home / ".cline"],
        "roo_code": [home / ".roo-code", home / ".roo"],
        "goose": [home / ".config" / "goose"],
        "amp": [home / ".config" / "amp", home / ".amp"],
        "omp": [home / ".omp"],
        "pi": [home / ".pi"],
        "dsh": [home / ".dsh", home / ".config" / "dsh"],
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
        "dsh": ["dsh"],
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

        # Explicit extra paths first (hard-block credential/secret dirs)
        for ep in cfg.extra_paths.get(h, []):
            p = Path(ep).expanduser()
            if is_forbidden_discovery_path(p):
                continue
            if p.exists():
                roots.append(str(p.resolve()))
                kinds.append("explicit")

        # Local default roots (if discovery != only OR no explicit paths provided for an included harness)
        if cfg.discovery != "only" or (h in include_set and not roots):
            for dp in local_defaults.get(h, []):
                if is_forbidden_discovery_path(dp):
                    continue
                if dp.exists():
                    rp = str(dp.resolve())
                    if rp not in roots:
                        roots.append(rp)
                        kinds.append("local")

        # WSL filesystem roots
        if wsl_homes and h in local_defaults:
            for distro, w_home in wsl_homes:
                w_defaults = _default_harness_roots(w_home, use_env=False)
                for wp in w_defaults.get(h, []):
                    try:
                        if wp.exists():
                            roots.append(str(wp))
                            kinds.append(f"wsl:{distro}")
                    except OSError:
                        continue

        has_bin = any(shutil.which(b) is not None for b in bins.get(h, []))
        supported = h in BUILTIN_ADAPTER_NAMES

        if roots:
            state = "configured" if supported else "unsupported"
        elif has_bin:
            state = "installed"
        elif h in include_set:
            state = "unreachable"
        else:
            continue

        harnesses_plan.append(
            {
                "harness": h,
                "evidence_state": state,
                "roots": roots,
                "source_kinds": sorted(set(kinds)),
                "supported_builtin": supported,
                "note": "" if supported else "Detected without built-in adapter (T1 manifest or PR required)",
            }
        )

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
        "harnesses": harnesses_plan,
        "remotes": remotes_plan,
        "official_snapshots": len(cfg.official),
    }
