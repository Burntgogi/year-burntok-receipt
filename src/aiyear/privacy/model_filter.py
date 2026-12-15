"""Closed public registry + closed-vocabulary grammar filter for models and harnesses."""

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
_REGION_PREFIX_RE = re.compile(r"^(?:us|eu|ap|global|anthropic|openai|google|deepseek|qwen|xai|mistral|meta)[./:]", re.IGNORECASE)
_VERSION_TOKEN_RE = re.compile(r"^(?:v?\d+(?:\.\d+)*|\d{8}|\d{4}-\d{2}-\d{2}|\d+b|\d+k|a\d+b)$", re.IGNORECASE)
_SAFE_ALLOW_MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,40}$")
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


def validate_explicit_allow_model(candidate: str, private_tokens: set[str]) -> tuple[bool, str]:
    """Validate user-supplied --public-allow-model string against safety grammar & private token collision."""
    c = candidate.strip().lower()
    if not _SAFE_ALLOW_MODEL_RE.match(c):
        return False, f"Invalid format for public allow-model: {candidate!r}"
    if _SIX_DIGITS_RE.search(c):
        return False, f"Rejected allow-model containing >=6 consecutive digits (account ID guard): {candidate!r}"
    c_parts = set(re.split(r"[^a-z0-9]+", c))
    for pt in private_tokens:
        p = pt.strip().lower()
        if len(p) >= 4 and (p == c or p in c_parts):
            return False, f"Rejected allow-model overlapping private token: {candidate!r}"
    return True, c


def is_closed_vocab_public_model(norm: str, registry: dict[str, Any]) -> str | None:
    """Return canonical public model label if allowed by exact catalog or closed vocabulary grammar; else None."""
    if not norm or norm == "unknown":
        return None
    exact: dict[str, str] = registry.get("models", {}).get("exact", {})
    if norm in exact:
        return exact[norm]

    # Strip trailing -YYYYMMDD snapshot date for exact lookup
    no_date = re.sub(r"-(?:20\d{6}|20\d{2}-\d{2}-\d{2})$", "", norm)
    if no_date in exact:
        return exact[no_date]

    grammar = registry.get("models", {}).get("grammar", {})
    prefixes = set(grammar.get("prefixes", []))
    allowed_tokens = set(grammar.get("allowed_tokens", []))

    # Must contain only lowercase alnum, hyphen, dot; reject >=6 consecutive digits unless valid 8-digit date
    if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,48}", norm):
        return None

    tokens = [t for t in norm.split("-") if t]
    if not tokens:
        return None
    if tokens[0] not in prefixes:
        return None

    for tok in tokens[1:]:
        if tok in allowed_tokens:
            continue
        if _VERSION_TOKEN_RE.match(tok):
            # Allow 8-digit date 2020xxxx..2039xxxx, block arbitrary long numeric IDs
            if len(tok) >= 6 and tok.isdigit():
                if not (len(tok) == 8 and tok.startswith("20")):
                    return None
            continue
        return None

    return no_date or norm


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
        self.explicit_allowed: set[str] = set()
        ptoks = private_tokens or set()
        for m in explicit_allow_models or []:
            ok, val = validate_explicit_allow_model(m, ptoks)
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
                    "events": int(row["events"]),
                    "tokens_input": int(row.get("tokens_input", 0) or 0),
                    "tokens_cached": int(row.get("tokens_cached", 0) or 0),
                    "tokens_output": int(row.get("tokens_output", 0) or 0),
                    "tokens_reasoning": int(row.get("tokens_reasoning", 0) or 0),
                }
            )
        return out, other_idx

    def map_models(self, models: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], bool]:
        """Return (mapped_models, redacted_raw_models, top_model_is_redacted)."""
        # Aggregate first by mapped public label so aliases merge cleanly
        merged: dict[str, dict[str, int]] = {}
        order: list[str] = []
        redacted_raw: list[str] = []
        other_idx = 0

        for row in models:
            raw = str(row.get("model_raw") or "")
            norm = normalize_model_raw(raw)
            pub = is_closed_vocab_public_model(norm, self.registry)
            if pub is None and norm in self.explicit_allowed:
                pub = norm
            if pub is None:
                other_idx += 1
                pub = f"OTHER-MODEL-{other_idx:02d}"
                if raw and raw != "unknown":
                    redacted_raw.append(raw)

            if pub not in merged:
                merged[pub] = {"tokens": 0, "events": 0, "sessions": 0}
                order.append(pub)
            merged[pub]["tokens"] += int(row["tokens"])
            merged[pub]["events"] += int(row["events"])
            merged[pub]["sessions"] += int(row["sessions"])

        ranked = sorted(
            [{"model": k, **v} for k, v in merged.items()],
            key=lambda x: (-x["tokens"], -x["events"], x["model"]),
        )
        top_is_redacted = bool(ranked and ranked[0]["model"].startswith("OTHER-MODEL-"))
        return ranked, redacted_raw, top_is_redacted
