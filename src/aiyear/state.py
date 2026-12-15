"""Resumable CLI state machine and machine-readable NEXT JSON contract."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aiyear import EXIT_BLOCKED, EXIT_CONFIRM, EXIT_FAIL, EXIT_PARTIAL, EXIT_PASS
from aiyear.crypto import ensure_private_dir, write_private_file


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_json_atomic(path: Path, payload: dict[str, Any], private: bool = True) -> None:
    raw = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")
    if private:
        write_private_file(path, raw)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(raw)
        tmp.replace(path)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


class StateMachine:
    """Tracks pipeline stage in AIYEAR_HOME/state.json and emits NEXT directives."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = ensure_private_dir(workspace)
        self.state_file = self.workspace / "state.json"

    def read(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {
                "stage": "init",
                "updated_utc": utc_now_iso(),
                "status": "IDLE",
                "exit_code": EXIT_PASS,
                "next_action": "discover",
                "next_command": "aiyear discover",
                "warnings": [],
            }
        return load_json(self.state_file)

    def update(
        self,
        *,
        stage: str,
        status: str,
        exit_code: int,
        next_action: str,
        next_command: str | None = None,
        prompt_summary: str | None = None,
        warnings: list[str] | None = None,
        summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "stage": stage,
            "updated_utc": utc_now_iso(),
            "status": status,
            "exit_code": exit_code,
            "next_action": next_action,
            "next_command": next_command,
            "prompt_summary": prompt_summary,
            "warnings": warnings or [],
            "summary": summary or {},
        }
        save_json_atomic(self.state_file, payload, private=True)
        return payload


def status_label_for_exit(code: int) -> str:
    return {
        EXIT_PASS: "PASS",
        EXIT_CONFIRM: "CONFIRM_REQUIRED",
        EXIT_PARTIAL: "PARTIAL",
        EXIT_FAIL: "FAIL",
        EXIT_BLOCKED: "BLOCKED",
    }.get(code, "FAIL")
