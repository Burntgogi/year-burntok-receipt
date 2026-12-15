"""T0 Built-in Adapter: Antigravity (~/.gemini/antigravity/brain/* conversation metadata)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from aiyear.adapters.base import (
    AdapterCapabilities,
    AdapterResult,
    IdentityCollector,
    ShardWriter,
    in_buffered_year_window,
)
from aiyear.core.projects import canonicalize_path_str
from aiyear.crypto import KeyRing


class AntigravityAdapter:
    harness = "antigravity"
    adapter_ver = "1.0.0"
    origin = "builtin"
    capabilities = AdapterCapabilities(tokens=False, models=False, skills=False, tools=False, projects=False)

    def collect(
        self,
        roots: list[Path],
        *,
        year: int,
        host_ref: str,
        keyring: KeyRing,
        writer: ShardWriter,
        identity: IdentityCollector,
        seen_realpaths: set[str],
    ) -> AdapterResult:
        conv_dirs: list[Path] = []
        for root in roots:
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir()):
                if child.is_dir() and not child.name.startswith("."):
                    canon = (canonicalize_path_str(str(child.resolve())) or str(child.resolve())).lower()
                    if canon not in seen_realpaths:
                        seen_realpaths.add(canon)
                        conv_dirs.append(child)

        res = AdapterResult(
            harness=self.harness,
            adapter_ver=self.adapter_ver,
            origin=self.origin,
            evidence_state="configured" if conv_dirs else "installed",
            files_seen=len(conv_dirs),
            sources_bytes=0,
        )
        source_id = f"src_{self.harness}_01"
        observed = False

        for d in conv_dirs:
            try:
                st = d.stat()
            except OSError:
                res.parse_errors += 1
                continue
            res.files_parsed += 1
            ts = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if not in_buffered_year_window(ts, year):
                continue
            observed = True
            sid = keyring.session_uid(self.harness, d.name)
            writer.write_session(
                session_uid=sid,
                project_key=None,
                source_id=source_id,
                first_t=ts,
                last_t=ts,
            )
            res.sessions += 1

        if observed:
            res.evidence_state = "collected"
        writer.write_source(
            source_id=source_id,
            bytes_total=0,
            files_seen=res.files_seen,
            files_parsed=res.files_parsed,
            parse_errors=res.parse_errors,
            evidence_state=res.evidence_state,
        )
        return res
