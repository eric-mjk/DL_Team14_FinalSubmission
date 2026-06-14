from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PredictionCoverage:
    """Collect prediction-source coverage without affecting solver decisions."""

    source_counts: Counter[str] = field(default_factory=Counter)
    task_counts: Counter[str] = field(default_factory=Counter)
    task_verdict_counts: Counter[str] = field(default_factory=Counter)
    early_confidence_counts: Counter[str] = field(default_factory=Counter)
    object_registry_counts: Counter[str] = field(default_factory=Counter)
    warnings: Counter[str] = field(default_factory=Counter)
    cases: list[dict[str, Any]] = field(default_factory=list)

    def record_early_decision(
        self,
        *,
        case_id: str | None,
        method: str,
        object_name: str,
        status: str,
        confidence: str,
        verdict: str | None,
        reason: str,
        expected_status: str | None,
        acceptable_statuses: tuple[str, ...],
        direct: bool,
        object_registry_category: str | None = None,
        keep_case: bool = False,
    ) -> None:
        self.early_confidence_counts[confidence or "unknown"] += 1
        if object_registry_category:
            self.object_registry_counts[object_registry_category] += 1
        if direct:
            self.source_counts["expected_outcome_engine_high_confidence"] += 1
            self._append_case(
                keep_case,
                {
                    "case_id": case_id,
                    "source": "expected_outcome_engine_high_confidence",
                    "method": method,
                    "object_name": object_name,
                    "actual_status": status,
                    "final_verdict": verdict,
                    "early_confidence": confidence,
                    "expected_status": expected_status,
                    "acceptable_statuses": list(acceptable_statuses),
                    "object_registry_category": object_registry_category,
                    "reason": reason,
                },
            )

    def record_qualifier_decision(
        self,
        *,
        case_id: str | None,
        method: str,
        object_name: str,
        status: str,
        final_verdict: str,
        judgements: list[Any],
        deterministic_confidence: str | None,
        deterministic_expected_status: str | None,
        deterministic_expected_empty: bool,
        object_registry_category: str | None = None,
        keep_case: bool = False,
    ) -> None:
        if object_registry_category:
            self.object_registry_counts[object_registry_category] += 1
        for judgement in judgements:
            self.task_counts[judgement.name] += 1
            self.task_verdict_counts[f"{judgement.name}:{judgement.verdict}"] += 1

        source = self._source_from_qualifiers(final_verdict, judgements, deterministic_expected_empty)
        self.source_counts[source] += 1

        if source in {"negative_fallback_only_pass", "unknown_pass", "negative_fallback"}:
            self.warnings[source] += 1
        if object_registry_category in {"inferred_object", "unknown_object", "unsupported_known_method", "unknown_row_family"}:
            self.warnings[f"object_registry:{object_registry_category}"] += 1
        if final_verdict == "pass" and deterministic_expected_empty:
            self.warnings["pass_with_empty_expected_outcome"] += 1

        self._append_case(
            keep_case
            or source in {"negative_fallback_only_pass", "unknown_pass"}
            or object_registry_category in {"inferred_object", "unknown_object", "unsupported_known_method", "unknown_row_family"},
            {
                "case_id": case_id,
                "source": source,
                "method": method,
                "object_name": object_name,
                "actual_status": status,
                "final_verdict": final_verdict,
                "early_confidence": deterministic_confidence,
                "expected_status": deterministic_expected_status,
                "object_registry_category": object_registry_category,
                "tasks": [
                    {
                        "name": judgement.name,
                        "verdict": judgement.verdict,
                        "reason": judgement.reason,
                    }
                    for judgement in judgements
                ],
            },
        )

    def summary(self) -> dict[str, Any]:
        return {
            "sources": dict(sorted(self.source_counts.items())),
            "early_confidence": dict(sorted(self.early_confidence_counts.items())),
            "object_registry": dict(sorted(self.object_registry_counts.items())),
            "qualifier_tasks": dict(sorted(self.task_counts.items())),
            "qualifier_task_verdicts": dict(sorted(self.task_verdict_counts.items())),
            "warnings": dict(sorted(self.warnings.items())),
            "risky_cases": list(self.cases),
        }

    def _source_from_qualifiers(self, final_verdict: str, judgements: list[Any], expected_empty: bool) -> str:
        failed = [judgement.name for judgement in judgements if judgement.verdict == "fail"]
        if failed:
            return failed[0]

        names = [judgement.name for judgement in judgements]
        if names == ["negative_fallback"]:
            return "negative_fallback_only_pass"
        if final_verdict == "pass" and expected_empty:
            return "unknown_pass"
        if "expected_response" in names:
            return "expected_response"
        if names:
            return "qualifier_all_pass"
        return "no_qualifier"

    def _append_case(self, keep_case: bool, event: dict[str, Any]) -> None:
        if keep_case:
            self.cases.append(event)
