"""External workspace isolation, 256-bit root key, purpose-scoped HMAC derivation, and canaries."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from aiyear import CANARY_PREFIX


class WorkspaceSecurityError(RuntimeError):
    """Raised when workspace isolation invariants are violated."""


def is_inside_git_repo(path: Path) -> bool:
    """Return True if path resides inside a Git repository working tree."""
    cur = path.resolve()
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return True
    return False


def resolve_workspace_home(year: int, override: str | Path | None = None, allow_in_repo: bool = False) -> Path:
    """Resolve external AIYEAR_HOME (<home>/.aiyear/<year>) and enforce repo-external isolation."""
    if override:
        base = Path(override).expanduser().resolve()
    elif os.environ.get("AIYEAR_HOME"):
        base = Path(os.environ["AIYEAR_HOME"]).expanduser().resolve()
    else:
        base = (Path.home() / ".aiyear" / str(year)).resolve()

    if not allow_in_repo and is_inside_git_repo(base):
        raise WorkspaceSecurityError(
            f"Refusing to place private AIYEAR_HOME inside a Git repository: {base}. "
            "Use the default ~/.aiyear/<year> or set AIYEAR_HOME outside any repo."
        )
    return base


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, stat.S_IRWXU)
        except OSError:
            pass
    return path


def write_private_file(path: Path, data: bytes) -> None:
    ensure_private_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    if os.name != "nt":
        try:
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    os.replace(tmp, path)


@dataclass(frozen=True)
class KeyRing:
    """Purpose-derived HMAC keys; root_key never leaves AIYEAR_HOME."""

    k_dedup: bytes
    k_project: bytes
    k_host: bytes
    k_session: bytes
    salt_scope: str  # "workspace" | "ephemeral"
    canary: str

    @staticmethod
    def _derive(root_key: bytes, purpose: str) -> bytes:
        return hmac.new(root_key, f"aiyear:v1:{purpose}".encode("utf-8"), hashlib.sha256).digest()

    @classmethod
    def from_root_key(cls, root_key: bytes, salt_scope: str = "workspace") -> "KeyRing":
        canary_hex = cls._derive(root_key, "canary").hex()[:16]
        return cls(
            k_dedup=cls._derive(root_key, "dedup"),
            k_project=cls._derive(root_key, "project"),
            k_host=cls._derive(root_key, "host"),
            k_session=cls._derive(root_key, "session"),
            salt_scope=salt_scope,
            canary=f"{CANARY_PREFIX}{canary_hex}",
        )

    @classmethod
    def load_or_create(cls, workspace: Path) -> "KeyRing":
        key_file = workspace / "keys" / "root.key"
        if key_file.exists():
            raw = bytes.fromhex(key_file.read_text(encoding="utf-8").strip())
            if len(raw) != 32:
                raise WorkspaceSecurityError("Corrupted root.key (expected 32 bytes).")
        else:
            raw = secrets.token_bytes(32)
            write_private_file(key_file, raw.hex().encode("ascii"))
        return cls.from_root_key(raw, salt_scope="workspace")

    @classmethod
    def ephemeral(cls) -> "KeyRing":
        return cls.from_root_key(secrets.token_bytes(32), salt_scope="ephemeral")

    def hmac_hex(self, key: bytes, value: str, length: int = 24) -> str:
        return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:length]

    def host_ref(self, hostname: str) -> str:
        return f"H-{self.hmac_hex(self.k_host, hostname.strip().lower(), 12)}"

    def session_uid(self, harness: str, native_sid: str) -> str:
        return f"S-{self.hmac_hex(self.k_session, f'{harness}|{native_sid}', 20)}"

    def event_key(self, harness: str, native_id: str) -> str:
        return f"E-{self.hmac_hex(self.k_dedup, f'{harness}|{native_id}', 24)}"

    def act_key(self, harness: str, native_id: str) -> str:
        return f"A-{self.hmac_hex(self.k_dedup, f'{harness}|act|{native_id}', 24)}"

    def project_key(self, canonical_key: str) -> str:
        return f"P-{self.hmac_hex(self.k_project, canonical_key, 16)}"
