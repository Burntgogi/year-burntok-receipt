"""Figure provenance type and coverage-disjointness guard for combining local & official dashboard numbers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from aiyear.config import OfficialSnapshot


@dataclass(frozen=True)
class Figure:
    value: int
    provenance: str  # "measured" | "official_rounded"
    precision: str  # "exact" | "rounded"
    metric_def: str  # e.g. "total_tokens"
    covers: frozenset[str]
    display: str
    lo: int | None = None
    hi: int | None = None
    as_of: str = ""
    source_label: str = ""


class FigureCombineError(ValueError):
    """Raised when attempting to sum overlapping or incompatible figures."""


def build_official_figure(snap: OfficialSnapshot) -> Figure:
    lo = hi = None
    if snap.precision == "rounded" and snap.unit_step and snap.unit_step > 0:
        half = snap.unit_step // 2
        lo = max(0, snap.value - half)
        hi = snap.value + half
    return Figure(
        value=snap.value,
        provenance="official_rounded" if snap.precision == "rounded" else "official_exact",
        precision=snap.precision,
        metric_def=snap.metric,
        covers=frozenset(snap.covers_harnesses or [snap.harness]),
        display=snap.display,
        lo=lo,
        hi=hi,
        as_of=snap.as_of,
        source_label=f"{snap.provider} official ({snap.id})",
    )


def reconcile_hero_tokens(
    *,
    local_by_harness: dict[str, int],
    official_snapshots: list[OfficialSnapshot],
) -> dict[str, Any]:
    """Decide whether official figures can be disjointly combined with non-covered local totals or juxtaposed."""
    local_total = sum(local_by_harness.values())
    token_snaps = [s for s in official_snapshots if s.metric == "total_tokens"]

    if not token_snaps:
        return {
            "mode": "measured_only",
            "headline_tokens": local_total,
            "is_approximate": False,
            "local_measured_tokens": local_total,
            "official_tokens": 0,
            "non_overlapping_local_tokens": local_total,
            "segments": [
                {"label": "Local measured", "tokens": local_total, "style": "solid", "provenance": "measured"}
            ],
            "juxtaposed_official": [],
            "note": "All tokens directly measured from local/imported logs.",
        }

    # Check if all official snapshots are explicitly declared disjoint or replace covered harnesses cleanly
    covered_harnesses: set[str] = set()
    official_sum = 0
    any_rounded = False
    disjoint_all = True
    juxtaposed: list[dict[str, Any]] = []

    for snap in token_snaps:
        fig = build_official_figure(snap)
        official_sum += fig.value
        if fig.precision == "rounded":
            any_rounded = True
        local_for_covered = sum(local_by_harness.get(h, 0) for h in fig.covers)
        coverage_ratio = round(local_for_covered / fig.value, 4) if fig.value > 0 else None
        juxtaposed.append(
            {
                "id": snap.id,
                "provider": snap.provider,
                "display": fig.display,
                "value": fig.value,
                "precision": fig.precision,
                "lo": fig.lo,
                "hi": fig.hi,
                "covers": sorted(fig.covers),
                "local_cross_check": local_for_covered,
                "coverage_ratio": coverage_ratio,
                "disjoint_from_local": snap.disjoint_from_local,
                "as_of": snap.as_of,
            }
        )
        if snap.disjoint_from_local:
            covered_harnesses.update(fig.covers)
        else:
            disjoint_all = False

    if disjoint_all:
        non_covered_local = sum(v for h, v in local_by_harness.items() if h not in covered_harnesses)
        combined = official_sum + non_covered_local
        return {
            "mode": "disjoint_combined",
            "headline_tokens": combined,
            "is_approximate": any_rounded,
            "local_measured_tokens": local_total,
            "official_tokens": official_sum,
            "non_overlapping_local_tokens": non_covered_local,
            "segments": [
                {
                    "label": "Official dashboard (rounded)" if any_rounded else "Official dashboard",
                    "tokens": official_sum,
                    "style": "hatched",
                    "provenance": "official_rounded" if any_rounded else "official_exact",
                },
                {
                    "label": "Non-overlapping local measured",
                    "tokens": non_covered_local,
                    "style": "solid",
                    "provenance": "measured",
                },
            ],
            "juxtaposed_official": juxtaposed,
            "note": "Official dashboard covers disjoint harness scope; overlapping local logs excluded from sum.",
        }

    # Default safe behavior: Juxtapose without summing overlapping scopes
    return {
        "mode": "juxtaposed",
        "headline_tokens": local_total,
        "is_approximate": False,
        "local_measured_tokens": local_total,
        "official_tokens": official_sum,
        "non_overlapping_local_tokens": local_total,
        "segments": [
            {"label": "Local measured", "tokens": local_total, "style": "solid", "provenance": "measured"}
        ],
        "juxtaposed_official": juxtaposed,
        "note": "Official dashboard figures displayed side-by-side because overlap with local logs is not provably zero.",
    }
