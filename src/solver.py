from __future__ import annotations

import json
import os
from typing import Any

from .debug.prediction_coverage import PredictionCoverage
from .rule_core.llm_parse_fallback import (
    LLMParseFallback,
    apply_state_patch,
    merge_event_patch,
    should_judge_with_llm,
    should_repair_event,
)
from .rule_core.normalizer import normalize_trajectory
from .rule_core.oracle import RuleResult, judge_final
from .rule_core.state import apply_event, initial_state


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _stable_text_sort_key(value: Any) -> tuple[str, str]:
    return type(value).__name__, repr(value)


def _state_summary(state: dict[str, Any]) -> str:
    session = state["session"]
    authorities = ",".join(str(value) for value in sorted(session.get("authorities") or [], key=_stable_text_sort_key)) or "none"
    ranges = []
    for name, entry in sorted(state.get("locking_ranges", {}).items(), key=lambda item: _stable_text_sort_key(item[0])):
        ranges.append(
            f"{name}:start={entry.get('range_start')} len={entry.get('range_length')} "
            f"r={int(bool(entry.get('read_lock_enabled')))}:{int(bool(entry.get('read_locked')))} "
            f"w={int(bool(entry.get('write_lock_enabled')))}:{int(bool(entry.get('write_locked')))}"
        )
    range_text = "; ".join(ranges) if ranges else "none"
    return (
        f"session=open={session.get('open')} sp={session.get('sp')} "
        f"write={session.get('write')} auth={authorities} "
        f"active_locking_sp={state.get('locking_sp_active')} ranges=[{range_text}]"
    )


class Solver:
    """Submission-facing facade for the refactored deterministic rule core.

    The old skeleton modules remain available in ``legacy_solver.py`` for reference,
    but the default path is now a compact normalize -> track_state -> judge pipeline.
    """

    def __init__(self) -> None:
        self.debug = _env_flag("SOLVER_DEBUG") or _env_flag("DEBUG_SOLVER")
        self.coverage_enabled = _env_flag("DEBUG_COVERAGE") or _env_flag("SOLVER_COVERAGE")
        self.coverage = PredictionCoverage()
        self.last_results: dict[str, RuleResult] = {}
        self.llm_parse_fallback = LLMParseFallback()

    def predict(self, dataset: list[dict[str, Any]]) -> dict[str, str]:
        predictions: dict[str, str] = {}
        for item in dataset:
            case_id = item["id"]
            prediction, result = self._predict_with_result(item.get("steps") or [])
            predictions[case_id] = prediction
            if result is not None:
                self.last_results[case_id] = result
                self._record_coverage(case_id, result)
        return predictions

    def predict_one(self, steps: list[dict[str, Any]], case_id: str | None = None) -> str:
        prediction, result = self._predict_with_result(steps)
        if case_id and result is not None:
            self.last_results[case_id] = result
            self._record_coverage(case_id, result)
        return prediction

    def coverage_summary(self) -> dict[str, Any]:
        if hasattr(self.coverage, "summary"):
            return self.coverage.summary()
        return {}

    def print_coverage_summary(self) -> None:
        print(json.dumps(self.coverage_summary(), indent=2, sort_keys=True))

    def _predict_with_result(self, steps: list[dict[str, Any]]) -> tuple[str, RuleResult | None]:
        if not steps:
            return "fail", None
        try:
            events = normalize_trajectory(steps)
            state = self._track_state_with_parser_fallback(steps, events)
            final = self._stateful_disambiguate_method(
                self._repair_target_event(steps[-1], events[-1], state),
                state,
            )
            result = judge_final(state, final)
            result = self._maybe_llm_target_verdict(steps[-1], final, state, result)
            if self.debug:
                self._print_debug(state, final, result)
            return result.verdict, result
        except Exception as exc:  # noqa: BLE001
            if self.debug:
                print(f"[solver] fallback=fail reason={type(exc).__name__}: {exc}")
            return "fail", None

    def _track_state_with_parser_fallback(
        self,
        raw_steps: list[dict[str, Any]],
        events: list[dict[str, Any]],
    ) -> dict[str, Any]:
        state = initial_state()
        for raw_step, event in zip(raw_steps[:-1], events[:-1]):
            repaired, decision = self._repair_pre_target_event(raw_step, event, state)
            repaired = self._stateful_disambiguate_method(repaired, state)
            apply_event(state, repaired)
            self._apply_pre_target_state_patch(decision, state)
        return state

    def _stateful_disambiguate_method(
        self,
        event: dict[str, Any],
        state: dict[str, Any],
    ) -> dict[str, Any]:
        if not event.get("method_inferred"):
            return event
        if (
            event.get("method") == "Activate"
            and event.get("object") == "LockingSP"
            and state.get("locking_sp_active") is True
            and not event.get("required_parameters")
            and not event.get("optional_parameters")
        ):
            updated = dict(event)
            updated["method"] = "RevertSP"
            updated["method_inferred_from_state"] = True
            if self.debug:
                print("[parser] inferred no-arg LockingSP method as RevertSP because LockingSP is already active")
            return updated
        return event

    def _repair_pre_target_event(
        self,
        raw_step: dict[str, Any],
        event: dict[str, Any],
        state: dict[str, Any],
    ) -> tuple[dict[str, Any], Any]:
        if not should_repair_event(event):
            return event, None
        decision = self.llm_parse_fallback.repair_event(
            raw_step=raw_step,
            normalized_event=event,
            state=state,
            is_target=False,
        )
        if decision.usable:
            if self.debug:
                print(f"[llm-parse] repaired pre-target event confidence={decision.confidence} reason={decision.reason}")
            return merge_event_patch(event, decision.normalized_event), decision
        return event, decision

    def _apply_pre_target_state_patch(
        self,
        decision: Any,
        state: dict[str, Any],
    ) -> None:
        if decision is not None and decision.usable and decision.state_patch:
            if self.debug:
                print(f"[llm-parse] applying state patch confidence={decision.confidence} reason={decision.reason}")
            apply_state_patch(state, decision.state_patch)

    def _repair_target_event(
        self,
        raw_step: dict[str, Any],
        event: dict[str, Any],
        state: dict[str, Any],
    ) -> dict[str, Any]:
        if not should_repair_event(event):
            return event
        decision = self.llm_parse_fallback.repair_event(
            raw_step=raw_step,
            normalized_event=event,
            state=state,
            is_target=True,
        )
        if decision.usable:
            if self.debug:
                print(f"[llm-parse] repaired target event confidence={decision.confidence} reason={decision.reason}")
            return merge_event_patch(event, decision.normalized_event)
        return event

    def _maybe_llm_target_verdict(
        self,
        raw_step: dict[str, Any],
        event: dict[str, Any],
        state: dict[str, Any],
        result: RuleResult,
    ) -> RuleResult:
        if not should_judge_with_llm(event, result):
            return result
        decision = self.llm_parse_fallback.judge_target(
            raw_step=raw_step,
            normalized_event=event,
            state=state,
            rule_result=result,
        )
        if not decision.usable or decision.verdict not in {"pass", "fail"}:
            return result
        if self.debug:
            print(f"[llm-parse] target verdict={decision.verdict} confidence={decision.confidence} reason={decision.reason}")
        return RuleResult(
            verdict=decision.verdict,
            confidence=decision.confidence,
            reason=f"LLM parser fallback: {decision.reason}",
            expected_status=result.expected_status,
            actual_status=result.actual_status,
            spec_refs=result.spec_refs,
            policy_source="llm_parse_fallback",
            coverage_status="llm_fallback",
        )

    def _record_coverage(self, case_id: str, result: RuleResult) -> None:
        if not self.coverage_enabled:
            return
        source = result.policy_source or result.reason or "rule_core"
        self.coverage.source_counts[f"rule_core:{source}"] += 1
        if result.coverage_status:
            self.coverage.task_counts[result.coverage_status] += 1
        if result.verdict == "fail":
            self.coverage.warnings[f"rule_core_fail:{source}"] += 1

    def _print_debug(self, state: dict[str, Any], final: dict[str, Any], result: RuleResult) -> None:
        refs = ",".join(result.spec_refs) if result.spec_refs else "none"
        print(
            f"final={final.get('kind')}:{final.get('method') or final.get('command')} "
            f"object={final.get('object')} family={final.get('object_family')} "
            f"status={final.get('status')} expected={result.expected_status} "
            f"actual={result.actual_status} verdict={result.verdict} "
            f"policy={result.policy_source} coverage={result.coverage_status} "
            f"refs={refs} state=({_state_summary(state)}) reason={result.reason}"
        )
