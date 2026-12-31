"""Closed provider-scoped public registry + strict account-ID & private-token guard for models and harnesses."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

_REGISTRY_PATH = Path(__file__).resolve().parent.parent / "data" / "public_registry.toml"

_BEDROCK_ARN_RE = re.compile(
    r"^arn:aws[^:]*:bedrock:[^:]*:[^:]*:(?:foundation-model|inference-profile)/(.+)$",
    re.IGNORECASE,
)
_REGION_PREFIX_RE = re.compile(
    r"^(?:us|eu|ap|global|anthropic|openai|google|deepseek|qwen|xai|mistral|meta|vercel)[./:]",
    re.IGNORECASE,
)
# Tight numeric/version token grammar: at most 4 digits per numeric segment (blocks 6+ digit account IDs like v123456789012 or 6.123456789012)
_VERSION_TOKEN_RE = re.compile(
    r"^(?:v?\d{1,3}(?:\.\d{1,3}){0,2}|\d{1,3}[bk]|a\d{1,3}b)$",
    re.IGNORECASE,
)
_VALID_SNAPSHOT_DATE_RE = re.compile(r"^(?:20\d{2})(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")
_TRAILING_DATE_RE = re.compile(r"-(?:20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|20\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))$")
_SAFE_ALLOW_MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,40}$")
_SAFE_ALLOW_SKILL_RE = re.compile(r"^[a-z0-9][a-z0-9._:/\-]{0,60}$", re.IGNORECASE)
_SIX_DIGITS_RE = re.compile(r"\d{6,}")


def load_public_registry() -> dict[str, Any]:
    return tomllib.loads(_REGISTRY_PATH.read_text(encoding="utf-8"))


def normalize_model_raw(raw: str | None) -> str:
    """Strip Bedrock ARN account/region segments and provider prefixes without inventing names."""
    if not raw:
        return ""
    s = raw.strip()
    m_arn = _BEDROCK_ARN_RE.match(s)
    if m_arn:
        s = m_arn.group(1)
    # Strip trailing Bedrock :0 version suffix
    s = re.sub(r":\d+$", "", s)
    # Strip leading region/provider namespaces repeatedly (e.g. us.anthropic.claude-...)
    for _ in range(3):
        nxt = _REGION_PREFIX_RE.sub("", s)
        if nxt == s:
            break
        s = nxt
    if "/" in s:
        s = s.rsplit("/", 1)[-1]
    return s.strip().lower()


def _collides_with_private_tokens(candidate: str, private_tokens: set[str]) -> bool:
    c = candidate.strip().lower()
    c_parts = set(re.split(r"[^a-z0-9]+", c))
    for pt in private_tokens:
        p = pt.strip().lower()
        if len(p) >= 2 and (p == c or p in c_parts):
            return True
        if len(p) >= 3 and p in c:
            return True
    return False


def validate_explicit_allow_model(candidate: str, private_tokens: set[str]) -> tuple[bool, str]:
    """Validate user-supplied --public-allow-model string against safety grammar & private token collision."""
    c = candidate.strip().lower()
    if "--" in c or not _SAFE_ALLOW_MODEL_RE.match(c):
        return False, f"Invalid format for public allow-model: {candidate!r}"
    if _SIX_DIGITS_RE.search(c):
        return False, f"Rejected allow-model containing >=6 consecutive digits (account ID guard): {candidate!r}"
    if _collides_with_private_tokens(c, private_tokens):
        return False, f"Rejected allow-model overlapping private token: {candidate!r}"
    return True, c


def validate_explicit_allow_skill(candidate: str, private_tokens: set[str]) -> tuple[bool, str]:
    """Validate user-supplied public allow-skill string against safety grammar & private token collision."""
    c = candidate.strip()
    if not _SAFE_ALLOW_SKILL_RE.match(c):
        return False, f"Invalid format for public allow-skill: {candidate!r}"
    if _SIX_DIGITS_RE.search(c):
        return False, f"Rejected allow-skill containing >=6 consecutive digits: {candidate!r}"
    if _collides_with_private_tokens(c, private_tokens):
        return False, f"Rejected allow-skill overlapping private token: {candidate!r}"
    return True, c


def _provider_grammar_maps(registry: dict[str, Any]) -> tuple[set[str], dict[str, set[str]]]:
    models_cfg = registry.get("models", {})
    grammar = models_cfg.get("grammar", {})
    shared = set(grammar.get("shared_tokens", [])) | set(grammar.get("allowed_tokens", []))
    provider_tokens: dict[str, set[str]] = {}
    raw_pt = models_cfg.get("provider_tokens", {})
    if isinstance(raw_pt, dict) and raw_pt:
        for pref, extras in raw_pt.items():
            provider_tokens[str(pref).lower()] = shared | {str(t).lower() for t in extras}
    else:
        for pref in grammar.get("prefixes", []):
            provider_tokens[str(pref).lower()] = set(shared)
    return shared, provider_tokens


def is_closed_vocab_public_model(
    norm: str,
    registry: dict[str, Any],
    *,
    private_tokens: set[str] | None = None,
) -> str | None:
    """Return canonical public model label if allowed by exact catalog or provider-scoped grammar; else None.

    Closed-vocabulary matches consist strictly of static public registry tokens and version numbers,
    so common-word project names (e.g. a folder named `claude` or `codex`) never cause false redaction
    of official public models.
    """
    _ = private_tokens
    if not norm or norm == "unknown":
        return None
    if "--" in norm or ".." in norm:
        return None

    exact: dict[str, str] = registry.get("models", {}).get("exact", {})
    if norm in exact:
        return exact[norm]

    no_date = _TRAILING_DATE_RE.sub("", norm)
    if no_date in exact:
        return exact[no_date]

    if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,48}", norm):
        return None

    _, provider_tokens = _provider_grammar_maps(registry)
    # Strip valid trailing snapshot date (-YYYYMMDD or -YYYY-MM-DD) before token validation
    base = no_date or norm
    tokens = base.split("-")
    if any(not t for t in tokens):
        return None

    prefix = tokens[0]
    allowed_for_prefix = provider_tokens.get(prefix)
    if allowed_for_prefix is None:
        return None

    for idx, tok in enumerate(tokens[1:], start=1):
        is_last = idx == len(tokens) - 1
        if tok in allowed_for_prefix:
            continue
        if is_last and _VALID_SNAPSHOT_DATE_RE.match(tok):
            continue
        if _SIX_DIGITS_RE.search(tok):
            return None
        if _VERSION_TOKEN_RE.match(tok):
            continue
        return None

    return base


class PublicLabelMapper:
    """Deterministic rank-ordered public label mapper for models and harnesses."""

    def __init__(
        self,
        *,
        registry: dict[str, Any] | None = None,
        explicit_allow_models: list[str] | None = None,
        private_tokens: set[str] | None = None,
    ) -> None:
        self.registry = registry or load_public_registry()
        self.allowed_harnesses = set(self.registry.get("harnesses", {}).get("allowed", []))
        self.harness_labels: dict[str, str] = dict(self.registry.get("harness_labels", {}))
        self.private_tokens: set[str] = set(private_tokens or set())
        self.explicit_allowed: set[str] = set()
        for m in explicit_allow_models or []:
            ok, val = validate_explicit_allow_model(m, self.private_tokens)
            if ok:
                self.explicit_allowed.add(val)

    def map_harnesses(self, harnesses: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
        out: list[dict[str, Any]] = []
        other_idx = 0
        for row in harnesses:
            h = str(row["harness"]).lower()
            if h in self.allowed_harnesses:
                label = self.harness_labels.get(h, h)
                key = h
            else:
                other_idx += 1
                key = f"other_harness_{other_idx:02d}"
                label = f"OTHER-HARNESS-{other_idx:02d}"
            out.append(
                {
                    "harness": key,
                    "label": label,
                    "sessions": int(row["sessions"]),
                    "main_sessions": int(row["main_sessions"]),
                    "subagent_sessions": int(row["subagent_sessions"]),
                    "tokens": int(row["tokens"]),
                    "tokens_input": int(row.get("tokens_input", 0)),
                    "tokens_cached": int(row.get("tokens_cached", 0)),
                    "tokens_output": int(row.get("tokens_output", 0)),
                    "tokens_reasoning": int(row.get("tokens_reasoning", 0)),
                    "events": int(row["events"]),
                }
            )
        return out, other_idx

    def map_models(self, models: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], bool]:
        """Return (mapped_models, redacted_raw_models, top_model_is_redacted)."""
        merged: dict[str, dict[str, int]] = {}
        redacted_raw: list[str] = []
        other_idx = 0

        for row in models:
            raw = str(row.get("model_raw") or "")
            norm = normalize_model_raw(raw)
            pub = is_closed_vocab_public_model(norm, self.registry, private_tokens=self.private_tokens)
            if pub is None and norm in self.explicit_allowed:
                pub = norm
            if pub is None:
                other_idx += 1
                pub = f"OTHER-MODEL-{other_idx:02d}"
                if raw and raw != "unknown":
                    redacted_raw.append(raw)

            if pub not in merged:
                merged[pub] = {"tokens": 0, "events": 0, "sessions": 0}
            merged[pub]["tokens"] += int(row["tokens"])
            merged[pub]["events"] += int(row["events"])
            merged[pub]["sessions"] += int(row["sessions"])

        ranked = sorted(
            [{"model": k, **v} for k, v in merged.items()],
            key=lambda x: (-x["tokens"], -x["events"], x["model"]),
        )
        top_is_redacted = bool(ranked and ranked[0]["model"].startswith("OTHER-MODEL-"))
        return ranked, redacted_raw, top_is_redacted
