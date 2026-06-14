from __future__ import annotations

import os
import json
import re
from typing import Any
from transformers import AutoModelForCausalLM, AutoTokenizer
import torch
from .utils import ExpectedOutcome, format_spid, get_path, normalize_uid
from .expected_outcome_engine import ExpectedOutcomeEngine
from .protocol_facts import ProtocolFacts
from .debug.prediction_coverage import PredictionCoverage
from .spec_tables import (
    ADMIN_SP,
    AUTHORITY_NAMES,
    AUTHORITY_CREDENTIAL_UIDS,
    CREDENTIAL_NAMES,
    OBJECT_SEMANTICS,
    SP_NAMES,
    CommandPolicy,
)
from .state import ProtocolState
from .state_simulator import StateSimulator
from .qualifier import Judgement, QualifierPipeline, SearchResult


def _env_flag(
    name: str,
    default: bool,
    fallback: str | None = None,
    aliases: tuple[str, ...] = (),
) -> bool:
    raw_value = os.environ.get(name)
    if raw_value is None:
        for alias in aliases:
            raw_value = os.environ.get(alias)
            if raw_value is not None:
                break
    if raw_value is None:
        raw_value = fallback
    if raw_value is None:
        return default
    return raw_value.strip().lower() in {"1", "true", "yes", "on"}


class Solver:
    def __init__(self):
        self.debug_enabled = os.environ.get("DEBUG_SOLVER", "").strip().lower() in {"1", "true"}
        
        # Flags
        legacy_deterministic = os.environ.get("USE_DETERMINISTIC")
        self.use_expected_outcome_engine = _env_flag(
            "USE_EXPECTED_OUTCOME_ENGINE",
            default=False,
            fallback=legacy_deterministic,
            aliases=("USE_EARLY_RESOLVER", "USER_EARLY_RESOLVER"),
        )
        self.use_evidence_builder = _env_flag(
            "USE_EVIDENCE_BUILDER",
            default=True,
            fallback=legacy_deterministic,
            aliases=("USER_EVIDENCE_BUILDER",),
        )
        self.use_expected_response = _env_flag("USE_EXPECTED_RESPONSE", default=True)
        self.use_hard_judger = _env_flag("USE_HARD_JUDGER", default=True)
        self.use_llm_judger = _env_flag("USE_LLM_JUDGER", default=True)

        # Coverages
        self.coverage_enabled = _env_flag("DEBUG_COVERAGE", default=False, aliases=("SOLVER_COVERAGE",))
        self.coverage_keep_all_cases = _env_flag("DEBUG_COVERAGE_CASES", default=False)
        self.coverage = PredictionCoverage()
        
        # Preps
        self._reset_state()
        self.tokenizer = None
        self.model = None
        if self.use_llm_judger:
            model_id = os.environ.get("MODEL_NAME", "Qwen/Qwen3.5-35B-A3B-FP8")
            self.tokenizer = AutoTokenizer.from_pretrained(model_id)
            self.model = AutoModelForCausalLM.from_pretrained(
                model_id,
                device_map="auto",
                torch_dtype=torch.float16,
            )

    def _reset_state(self) -> None:
        self.state = ProtocolState()
        self.facts = ProtocolFacts(self.state)
        self.simulator = StateSimulator(self.state, self.facts, self._debug)
        self.expected_outcome_engine = ExpectedOutcomeEngine(self.state, self.facts)
        self.qualifier_pipeline = QualifierPipeline(
            self.state,
            self.facts,
            generate_text=self._generate_text,
            parse_verdict=self._parse_verdict,
            use_llm_judger=self.use_llm_judger,
            use_hard_judger=self.use_hard_judger,
            include_expected_response=self.use_expected_response and self.use_evidence_builder,
        )
        self.debug_events: list[str] = []

    def predict(self, dataset):
        predictions = {}
        for item in dataset:
            predictions[item["id"]] = self.predict_one(item["steps"], case_id=item.get("id"))
        return predictions

    def predict_one(self, steps, case_id: str | None = None):
        if not steps:
            return "fail"

        self._reset_state()
        for step in steps[:-1]:
            self.simulator.ingest_step(step)

        target_step = steps[-1]
        self.simulator.select_session_for_step(target_step)

        decision = self.expected_outcome_engine.decision(target_step)
        if self.use_expected_outcome_engine:
            deterministic_verdict = decision.verdict if decision.can_return_directly else None
            self._record_early_coverage(case_id, target_step, decision, deterministic_verdict is not None)
            if deterministic_verdict is not None:
                self._debug(
                    "final verdict decided by high-confidence deterministic rules: "
                    f"{deterministic_verdict} reason={decision.reason}"
                )
                return deterministic_verdict

        final_verdict, judgements, search_results = self.qualifier_pipeline.run(steps, target_step, decision)
        self._record_qualifier_coverage(case_id, target_step, decision, judgements, final_verdict)
        self._emit_qualifier_debug_trace(target_step, judgements, search_results, final_verdict)
        return final_verdict

    def coverage_summary(self) -> dict[str, Any]:
        return self.coverage.summary()

    def print_coverage_summary(self) -> None:
        print(json.dumps(self.coverage_summary(), indent=2, sort_keys=True))

    def _generate_text(self, prompt: str) -> str:
        if self.tokenizer is None or self.model is None:
            return ""
        max_prompt_length = int(os.environ.get("PROMPT_MAX_LENGTH", "65536"))
        tokenized = self.tokenizer(prompt, return_tensors="pt", truncation=False)
        prompt_tokens = tokenized.input_ids.shape[-1]
        if self.debug_enabled:
            self._debug(f"prompt token length={prompt_tokens} max_prompt_length={max_prompt_length}")
        inputs = self.tokenizer(prompt, return_tensors="pt", truncation=True, max_length=max_prompt_length).to(self.model.device)
        with torch.inference_mode():
            outputs = self.model.generate(
                **inputs,
                max_new_tokens=int(os.environ.get("MAX_NEW_TOKENS", "128")),
                do_sample=False,
                pad_token_id=self.tokenizer.eos_token_id,
            )
        response_ids = outputs[0, inputs.input_ids.shape[-1]:]
        return self.tokenizer.decode(response_ids, skip_special_tokens=True).strip()

    def _parse_verdict(self, text: str) -> str | None:
        normalized = text.strip().lower()
        normalized = re.sub(r"<think>.*?</think>", " ", normalized, flags=re.DOTALL)
        final_matches = re.findall(r"final\s+verdict\s*:\s*(pass|fail)\b", normalized)
        if final_matches:
            return final_matches[-1]
        leading = re.match(r"^\s*[:\-]?\s*(pass|fail)\b", normalized)
        if leading:
            return leading.group(1)
        explicit = re.findall(r"\b(?:verdict|answer|decision)\s*(?:is|=|:)\s*(pass|fail)\b", normalized)
        if explicit:
            return explicit[-1]
        return None

    def _build_validation_context(self, steps: list[dict[str, Any]], target_step: dict[str, Any]) -> dict[str, Any]:
        policy = self.facts.command_policy(self.facts.method_name(target_step), self.facts.object_name(target_step))
        semantic = OBJECT_SEMANTICS.get(self.facts.object_name(target_step))
        start_col, end_col = self.facts.cellblock_range(target_step)
        expected = self.expected_outcome_engine.expected_outcome(target_step) if self.use_evidence_builder else None
        return {
            "target": self._step_summary(target_step),
            "target_step": target_step,
            "policy": self._policy_snapshot(policy),
            "object_semantic": self._semantic_snapshot(semantic),
            "expected_by_rules": self._expected_snapshot(expected),
            "source_policy": self._source_policy_snapshot(),
            "derived": {
                "session_gate": self._session_gate_snapshot(target_step, policy),
                "pin_gate": self._pin_gate_snapshot(target_step),
                "credential_key": self.facts.credential_key(target_step),
                "resolved_credential_for_target": self.facts.resolved_credential_for_target(target_step),
                "cellblock_range": [start_col, end_col],
                "set_values": self.facts.extract_set_values(target_step),
                "return_values": self.facts.extract_return_values(target_step),
            },
        }

    def _session_gate_snapshot(
        self,
        target_step: dict[str, Any],
        policy: CommandPolicy | None,
    ) -> dict[str, Any]:
        method = self.facts.method_name(target_step)
        required_spid = policy.session_spid if policy is not None else None
        requires_existing_session = method == "ENDSESSION" or required_spid is not None
        session_open = bool(
            self.state.session.spid
            and self.state.session.host_session_id
            and self.state.session.sp_session_id
        )
        current_matches_required = required_spid is None or self.state.session.spid == required_spid
        route_valid = not requires_existing_session or (session_open and current_matches_required)
        target_status = self.facts.output_status(target_step)
        fail_only_if = (
            "target returned SUCCESS while an existing session on the required SP was missing or mismatched"
        )
        return {
            "method": method,
            "target_status": target_status,
            "requires_existing_session": requires_existing_session,
            "required_spid": format_spid(required_spid),
            "required_sp_name": SP_NAMES.get(required_spid, required_spid),
            "current_spid": format_spid(self.state.session.spid),
            "current_sp_name": SP_NAMES.get(self.state.session.spid, self.state.session.spid),
            "has_host_session_id": self.state.session.host_session_id is not None,
            "has_sp_session_id": self.state.session.sp_session_id is not None,
            "session_open": session_open,
            "current_matches_required": current_matches_required,
            "route_valid_for_session_state": route_valid,
            "session_aspect_expected_verdict": "fail"
            if requires_existing_session and not route_valid and target_status == "SUCCESS"
            else "pass",
            "fail_only_if": fail_only_if,
            "ignore_for_session_state": [
                "authenticated flag",
                "authority allow-list",
                "password or HostChallenge correctness",
                "protected object semantics",
                "Locking SP activation",
                "column validity",
                "returned values",
            ],
        }

    def _pin_gate_snapshot(self, target_step: dict[str, Any]) -> dict[str, Any]:
        method = self.facts.method_name(target_step)
        object_name = self.facts.object_name(target_step)
        object_uid = normalize_uid(get_path(target_step, "input", "invoking_id", "uid"))
        status = self.facts.output_status(target_step)
        authority = normalize_uid(
            self.facts.method_arg(target_step, "optional", "HostSigningAuthority")
        )
        mapped_credential_uid = AUTHORITY_CREDENTIAL_UIDS.get(authority)
        host_challenge = self.facts.method_arg(target_step, "optional", "HostChallenge")
        resolved_credential = self.facts.resolved_credential_for_target(target_step)
        return_values = self.facts.extract_return_values(target_step)
        set_values = self.facts.extract_set_values(target_step)
        route_valid = self.state.session.spid == ADMIN_SP and self.state.session.host_session_id is not None
        challenge_matches = (
            host_challenge is not None
            and resolved_credential is not None
            and str(host_challenge) == str(resolved_credential)
        )

        expected_status = None
        expected_verdict = "pass"
        reason = "PIN aspect is not relevant."
        if object_name == "C_PIN" and method == "GET" and route_valid:
            expected_status = "SUCCESS"
            has_pin_value = "3" in return_values and return_values.get("3") not in {None, ""}
            expected_verdict = "pass" if status == "SUCCESS" and has_pin_value else "fail"
            reason = "C_PIN Get on a valid AdminSP session should return SUCCESS with column 3."
        elif object_name == "C_PIN" and method == "SET" and route_valid:
            expected_status = "SUCCESS" if self.state.session.authenticated and "3" in set_values else "NOT_AUTHORIZED"
            expected_verdict = "pass" if status == expected_status else "fail"
            reason = "C_PIN Set writes column 3 and requires an authenticated AdminSP session."
        elif method == "STARTSESSION" and authority is not None:
            expected_status = "SUCCESS" if challenge_matches else "NOT_AUTHORIZED"
            expected_verdict = "pass" if status == expected_status else "fail"
            reason = "Authenticated StartSession status follows HostChallenge versus resolved PIN credential."

        return {
            "method": method,
            "object_name": object_name,
            "object_uid": object_uid,
            "object_label": CREDENTIAL_NAMES.get(object_uid, object_name),
            "target_status": status,
            "session_on_admin_sp": self.state.session.spid == ADMIN_SP,
            "admin_sp_route_valid": route_valid,
            "session_authenticated": self.state.session.authenticated,
            "host_signing_authority": authority,
            "host_signing_authority_name": AUTHORITY_NAMES.get(authority, authority),
            "mapped_credential_uid": mapped_credential_uid,
            "mapped_credential_name": CREDENTIAL_NAMES.get(mapped_credential_uid, mapped_credential_uid),
            "latest_credential": self.state.latest_credential,
            "host_challenge": host_challenge,
            "resolved_credential": resolved_credential,
            "challenge_matches_resolved_credential": challenge_matches,
            "return_values": return_values,
            "set_values": set_values,
            "expected_status_for_pin_aspect": expected_status,
            "pin_aspect_expected_verdict": expected_verdict,
            "reason": reason,
        }

    def _state_snapshot(self) -> dict[str, Any]:
        return {
            "session": {
                "spid": format_spid(self.state.session.spid),
                "sp_name": SP_NAMES.get(self.state.session.spid, self.state.session.spid),
                "authority": self.state.session.authority,
                "authority_name": AUTHORITY_NAMES.get(self.state.session.authority, self.state.session.authority),
                "authenticated": self.state.session.authenticated,
                "host_session_id": self.state.session.host_session_id,
                "sp_session_id": self.state.session.sp_session_id,
            },
            "latest_credential": self.state.latest_credential,
            "activated_sps": [format_spid(spid) for spid in sorted(self.state.activated_sps)],
            "max_sessions": self.state.max_sessions,
            "active_session_count": self.state.session_registry.active_session_count(),
            "ata_security": dict(self.state.ata_security),
            "last_sp_uid_read": self.state.last_sp_uid_read,
            "pre_genkey_read_result": self.state.pre_genkey_read_result,
            "genkey_effective": self.state.genkey_effective,
            "last_genkey_attempt_status": self.state.last_genkey_attempt_status,
            "locking_ranges": {
                uid: {
                    "range_start": item.range_start,
                    "range_length": item.range_length,
                    "read_lock_enabled": item.read_lock_enabled,
                    "write_lock_enabled": item.write_lock_enabled,
                    "read_locked": item.read_locked,
                    "write_locked": item.write_locked,
                    "key_uid": item.key_uid,
                    "next_key_uid": item.next_key_uid,
                    "re_encrypt_state": item.re_encrypt_state,
                }
                for uid, item in sorted(self.state.locking_ranges.items())
            },
            "media_key_epochs": dict(sorted(self.state.media_key_epochs.items())),
        }

    def _step_summary(self, step: dict[str, Any]) -> dict[str, Any]:
        return {
            "index": step.get("index"),
            "method": self.facts.method_name(step),
            "object_name": self.facts.object_name(step),
            "object_uid": normalize_uid(get_path(step, "input", "invoking_id", "uid")),
            "status": self.facts.output_status(step),
            "input_required_args": self._format_step_args(
                get_path(step, "input", "method", "args", "required", default={})
            ),
            "input_optional_args": self._format_step_args(
                get_path(step, "input", "method", "args", "optional", default={})
            ),
            "return_values": self.facts.extract_return_values(step),
            "read_result": get_path(step, "output", "args", "result"),
        }

    def _format_step_args(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: format_spid(item) if key == "SPID" else self._format_step_args(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._format_step_args(item) for item in value]
        return value

    def _policy_snapshot(self, policy: CommandPolicy | None) -> dict[str, Any] | None:
        if policy is None:
            return None
        return {
            "session_spid": format_spid(policy.session_spid),
            "session_sp_name": SP_NAMES.get(policy.session_spid, policy.session_spid),
            "require_authenticated": policy.require_authenticated,
            "allowed_authorities": list(policy.allowed_authorities),
            "allowed_authority_names": [
                AUTHORITY_NAMES.get(authority, authority) for authority in policy.allowed_authorities
            ],
            "require_activated_sp": format_spid(policy.require_activated_sp),
            "failure_status": policy.failure_status,
        }

    def _semantic_snapshot(self, semantic: Any) -> dict[str, Any] | None:
        if semantic is None:
            return None
        return {
            "name": semantic.name,
            "spid": format_spid(semantic.spid),
            "sp_name": SP_NAMES.get(semantic.spid, semantic.spid),
            "readable_column_sets": {
                f"{start}:{end}": list(columns)
                for (start, end), columns in semantic.readable_column_sets.items()
            },
            "writable_columns": list(semantic.writable_columns),
            "authority_update_columns": list(semantic.authority_update_columns),
            "notes": list(semantic.notes),
        }

    def _expected_snapshot(self, expected: ExpectedOutcome | None) -> dict[str, Any]:
        if expected is None:
            return {"enabled": False}
        return {
            "enabled": True,
            "status": expected.status,
            "acceptable_statuses": list(expected.acceptable_statuses),
            "read_result_equals_previous": expected.read_result_equals_previous,
            "read_result_differs_previous": expected.read_result_differs_previous,
            "reference_read_result": expected.reference_read_result,
            "media_result_should_succeed": expected.media_result_should_succeed,
            "media_result_should_fail": expected.media_result_should_fail,
            "required_values": expected.required_values,
            "requires_nonempty_values": expected.requires_nonempty_values,
        }

    def _record_early_coverage(
        self,
        case_id: str | None,
        target_step: dict[str, Any],
        decision: Any,
        direct: bool,
    ) -> None:
        if not self.coverage_enabled:
            return
        expected = decision.expected
        self.coverage.record_early_decision(
            case_id=case_id,
            method=self.facts.method_name(target_step),
            object_name=self.facts.object_name(target_step),
            status=self.facts.output_status(target_step),
            confidence=decision.confidence,
            verdict=decision.verdict,
            reason=decision.reason,
            expected_status=expected.status,
            acceptable_statuses=expected.acceptable_statuses,
            direct=direct,
            object_registry_category=self.facts.object_registry_category(target_step),
            keep_case=self.coverage_keep_all_cases,
        )

    def _record_qualifier_coverage(
        self,
        case_id: str | None,
        target_step: dict[str, Any],
        decision: Any,
        judgements: list[Judgement],
        final_verdict: str,
    ) -> None:
        if not self.coverage_enabled:
            return
        expected = decision.expected if decision is not None else self.expected_outcome_engine.expected_outcome(target_step)
        expected_empty = not (
            expected.status is not None
            or expected.acceptable_statuses
            or expected.required_values
            or expected.requires_nonempty_values
            or expected.media_result_should_succeed
            or expected.media_result_should_fail
            or expected.read_result_equals_previous
            or expected.read_result_differs_previous
        )
        self.coverage.record_qualifier_decision(
            case_id=case_id,
            method=self.facts.method_name(target_step),
            object_name=self.facts.object_name(target_step),
            status=self.facts.output_status(target_step),
            final_verdict=final_verdict,
            judgements=judgements,
            deterministic_confidence=decision.confidence if decision is not None else None,
            deterministic_expected_status=expected.status,
            deterministic_expected_empty=expected_empty,
            object_registry_category=self.facts.object_registry_category(target_step),
            keep_case=self.coverage_keep_all_cases,
        )

    def _source_policy_snapshot(self) -> dict[str, Any]:
        return {
            "primary_semantics": "TCG Opal SSC and project specification",
            "vendor_documentation_role": "feature-support evidence only",
            "vendor_status_semantics": "do not infer method-level expected statuses from vendor docs alone",
            "vendor_specific_guard": "only explicit structured evidence in the testcase may affect deterministic status rules",
        }

    def _emit_debug_trace(self, final_step: dict[str, Any], expected: ExpectedOutcome, verdict: bool) -> None:
        if not self.debug_enabled:
            return
        method = self.facts.method_name(final_step)
        object_name = self.facts.object_name(final_step)
        actual_status = self.facts.output_status(final_step)
        result = get_path(final_step, "output", "args", "result")
        summary = (
            f"final step {final_step.get('index')}: method={method} object={object_name} "
            f"expected_status={expected.status} actual_status={actual_status} "
            f"expected_values={expected.required_values or '{}'} actual_result={result} verdict={'pass' if verdict else 'fail'}"
        )
        print("DEBUG_SOLVER TRACE START")
        for event in self.debug_events:
            print(event)
        print(summary)
        print(
            "state snapshot:",
            {
                "session_spid": format_spid(self.state.session.spid),
                "session_sp_name": SP_NAMES.get(self.state.session.spid, self.state.session.spid),
                "session_authority": AUTHORITY_NAMES.get(self.state.session.authority, self.state.session.authority),
                "session_authenticated": self.state.session.authenticated,
                "host_session_id": self.state.session.host_session_id,
                "sp_session_id": self.state.session.sp_session_id,
                "latest_credential": CREDENTIAL_NAMES.get(self.state.latest_credential, self.state.latest_credential),
                "last_sp_uid_read": self.state.last_sp_uid_read,
                "genkey_effective": self.state.genkey_effective,
                "last_genkey_attempt_status": self.state.last_genkey_attempt_status,
                "pre_genkey_read_result": self.state.pre_genkey_read_result,
            },
        )
        print("DEBUG_SOLVER TRACE END")

    def _emit_qualifier_debug_trace(
        self,
        final_step: dict[str, Any],
        judgements: list[Judgement],
        search_results: list[SearchResult],
        final_verdict: str,
    ) -> None:
        if not self.debug_enabled:
            return
        print("DEBUG_SOLVER QUALIFIER TRACE START")
        print(
            "target:",
            {
                "index": final_step.get("index"),
                "method": self.facts.method_name(final_step),
                "object": self.facts.object_name(final_step),
                "status": self.facts.output_status(final_step),
            },
        )
        for event in self.debug_events:
            print(event)
        search_counts = {result.task.name: len(result.hits) for result in search_results}
        for judgement in judgements:
            print(
                "qualifier:",
                {
                    "name": judgement.name,
                    "verdict": judgement.verdict,
                    "reason": judgement.reason,
                    "search_hits": search_counts.get(judgement.name, 0),
                },
            )
        print("final_verdict:", final_verdict)
        print("DEBUG_SOLVER QUALIFIER TRACE END")

    def _debug(self, message: str) -> None:
        if self.debug_enabled:
            self.debug_events.append(message)
