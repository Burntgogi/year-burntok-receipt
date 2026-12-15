"""Configuration loader uniting explicit aiyear.toml and auto-discovery modes."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ProfileConfig:
    display_name: str = "Developer"
    handle: str = "@developer"
    tagline: str = "Annual AI workflow ledger"


@dataclass
class OfficialSnapshot:
    id: str
    provider: str
    harness: str
    metric: str
    value: int
    display: str
    precision: str = "rounded"  # "exact" | "rounded"
    unit_step: int | None = None
    covers_harnesses: list[str] = field(default_factory=list)
    disjoint_from_local: bool = False
    as_of: str = ""


@dataclass
class RemoteConfig:
    alias: str
    kind: str = "ssh"
    enabled: bool = False
    with_labels: bool = False


@dataclass
class AiyearConfig:
    year: int = 2026
    timezone: str = "Asia/Seoul"
    discovery: str = "auto"  # "auto" | "augment" | "only"
    profile: ProfileConfig = field(default_factory=ProfileConfig)
    harnesses_include: list[str] = field(default_factory=list)
    harnesses_exclude: list[str] = field(default_factory=list)
    extra_paths: dict[str, list[str]] = field(default_factory=dict)
    remotes: list[RemoteConfig] = field(default_factory=list)
    official: list[OfficialSnapshot] = field(default_factory=list)
    public_allow_models: list[str] = field(default_factory=list)
    config_path: str | None = None

    @classmethod
    def load(cls, path: Path | None, year_override: int | None = None, tz_override: str | None = None) -> "AiyearConfig":
        cfg = cls()
        if path and path.exists():
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            cfg.config_path = str(path.resolve())
            cfg.year = int(data.get("year", cfg.year))
            cfg.timezone = str(data.get("timezone", cfg.timezone))
            disc = str(data.get("discovery", "augment")).lower()
            if disc not in ("auto", "augment", "only"):
                raise ValueError(f"Invalid discovery mode: {disc}")
            cfg.discovery = disc

            prof = data.get("profile", {})
            if isinstance(prof, dict):
                cfg.profile = ProfileConfig(
                    display_name=str(prof.get("display_name", cfg.profile.display_name))[:40],
                    handle=str(prof.get("handle", cfg.profile.handle))[:40],
                    tagline=str(prof.get("tagline", cfg.profile.tagline))[:80],
                )

            har = data.get("harnesses", {})
            if isinstance(har, dict):
                cfg.harnesses_include = [str(x).strip().lower() for x in har.get("include", []) if str(x).strip()]
                cfg.harnesses_exclude = [str(x).strip().lower() for x in har.get("exclude", []) if str(x).strip()]

            paths = data.get("paths", {})
            if isinstance(paths, dict):
                for k, v in paths.items():
                    if isinstance(v, list):
                        cfg.extra_paths[str(k).lower()] = [str(p) for p in v]
                    elif isinstance(v, str):
                        cfg.extra_paths[str(k).lower()] = [v]

            for rem in data.get("remotes", []):
                if isinstance(rem, dict) and rem.get("alias"):
                    cfg.remotes.append(
                        RemoteConfig(
                            alias=str(rem["alias"]),
                            kind=str(rem.get("kind", "ssh")),
                            enabled=bool(rem.get("enabled", False)),
                            with_labels=bool(rem.get("with_labels", False)),
                        )
                    )

            for off in data.get("official", []):
                if isinstance(off, dict) and off.get("id") and off.get("value") is not None:
                    covers = off.get("covers_harnesses") or ([off["harness"]] if off.get("harness") else [])
                    cfg.official.append(
                        OfficialSnapshot(
                            id=str(off["id"]),
                            provider=str(off.get("provider", "unknown")),
                            harness=str(off.get("harness", "")),
                            metric=str(off.get("metric", "total_tokens")),
                            value=int(off["value"]),
                            display=str(off.get("display", str(off["value"]))),
                            precision=str(off.get("precision", "rounded")),
                            unit_step=int(off["unit_step"]) if off.get("unit_step") is not None else None,
                            covers_harnesses=[str(c).lower() for c in covers],
                            disjoint_from_local=bool(off.get("disjoint_from_local", False)),
                            as_of=str(off.get("as_of", "")),
                        )
                    )

            pub = data.get("public", {})
            if isinstance(pub, dict):
                cfg.public_allow_models = [str(x).strip() for x in pub.get("allow_models", []) if str(x).strip()]

        if year_override is not None:
            cfg.year = year_override
        if tz_override:
            cfg.timezone = tz_override
        return cfg

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "year": self.year,
            "timezone": self.timezone,
            "discovery": self.discovery,
            "harnesses_include": self.harnesses_include,
            "harnesses_exclude": self.harnesses_exclude,
            "remotes_configured": len(self.remotes),
            "official_snapshots": len(self.official),
        }
