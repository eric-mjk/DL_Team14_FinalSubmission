from __future__ import annotations

import json
import os
import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any


@dataclass
class LLMParseDecision:
    usable: bool = False
    confidence: float = 0.0
    reason: str = ""
    normalized_event: dict[str, Any] | None = None
    state_patch: dict[str, Any] | None = None
    verdict: str | None = None


def env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def should_repair_event(event: dict[str, Any]) -> bool:
    if event.get("kind") == "unknown":
        return True
    if event.get("kind") == "command" and event.get("command") not in {"read", "write"}:
        return True
    if event.get("kind") != "method":
        return False
    return not event.get("method") or event.get("object_family") is None


def should_judge_with_llm(event: dict[str, Any], result: Any) -> bool:
    if should_repair_event(event):
        return True
    policy_source = getattr(result, "policy_source", "") or ""
    coverage_status = getattr(result, "coverage_status", "") or ""
    confidence = float(getattr(result, "confidence", 1.0) or 0.0)
    return policy_source == "fallback" or coverage_status == "partial" or confidence <= 0.60


def merge_event_patch(event: dict[str, Any], patch: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(patch, dict):
        return event
    merged = dict(event)
    allowed = {
        "kind",
        "command",
        "method",
        "method_uid",
        "object",
        "object_family",
        "object_name",
        "object_uid",
        "spid",
        "sp",
        "write",
        "authority",
        "authority_uid",
        "challenge",
        "proof",
        "parameters",
        "required_parameters",
        "optional_parameters",
        "where",
        "count",
        "values",
        "value_columns",
        "return_columns",
        "cellblock_start",
        "cellblock_end",
        "cellblock_columns",
        "locking_range",
        "key_range",
        "lba",
        "pattern",
        "result",
        "status",
    }
    for key in allowed:
        if key in patch and patch[key] is not None:
            merged[key] = patch[key]
    merged["raw"] = event.get("raw")
    return merged


def apply_state_patch(state: dict[str, Any], patch: dict[str, Any] | None) -> None:
    if not isinstance(patch, dict):
        return

    if isinstance(patch.get("locking_sp_active"), bool):
        state["locking_sp_active"] = patch["locking_sp_active"]

    for top in ("credentials", "sp_lifecycle", "trylimit_by_authority", "failed_auth_counts"):
        values = patch.get(top)
        if isinstance(values, dict) and isinstance(state.get(top), dict):
            for key, value in values.items():
                if isinstance(key, str):
                    state[top][key] = value

    session = patch.get("session")
    if isinstance(session, dict) and isinstance(state.get("session"), dict):
        for key in ("open", "sp", "authority", "write", "had_failure", "trusted", "host_session_id", "sp_session_id"):
            if key in session:
                state["session"][key] = session[key]
        authorities = session.get("authorities")
        if isinstance(authorities, list):
            state["session"]["authorities"] = {str(value) for value in authorities}

    ranges = patch.get("locking_ranges")
    if isinstance(ranges, dict):
        allowed_range_keys = {
            "range_start",
            "range_length",
            "read_lock_enabled",
            "write_lock_enabled",
            "read_locked",
            "write_locked",
            "lock_on_reset",
            "active_key",
            "next_key",
            "reencrypt_state",
            "reencrypt_request",
        }
        for name, values in ranges.items():
            if not isinstance(name, str) or not isinstance(values, dict):
                continue
            entry = state.setdefault("locking_ranges", {}).setdefault(name, {})
            for key in allowed_range_keys:
                if key in values:
                    entry[key] = values[key]

    mbr = patch.get("mbr")
    if isinstance(mbr, dict) and isinstance(state.get("mbr"), dict):
        for key in ("enable", "done", "done_on_reset"):
            if key in mbr:
                state["mbr"][key] = mbr[key]

    writes = patch.get("writes")
    if isinstance(writes, list):
        for record in writes:
            if not isinstance(record, dict) or "lba" not in record:
                continue
            key = tuple(record["lba"]) if isinstance(record["lba"], list) else record["lba"]
            state.setdefault("writes", {})[key] = record
            state.setdefault("write_records", []).append(record)


class LLMParseFallback:
    def __init__(self) -> None:
        self.enabled = env_flag("USE_LLM_PARSE_FALLBACK", True)
        self.model_name = os.environ.get("LLM_PARSE_MODEL") or os.environ.get("MODEL_NAME") or "Qwen/Qwen3.5-9B"
        self.min_confidence = float(os.environ.get("LLM_PARSE_MIN_CONFIDENCE", "0.82"))
        self.max_new_tokens = int(os.environ.get("LLM_PARSE_MAX_NEW_TOKENS", "384"))
        self._llm: Any = None
        self._tokenizer: Any = None
        self._available: bool | None = None

    def repair_event(
        self,
        *,
        raw_step: dict[str, Any],
        normalized_event: dict[str, Any],
        state: dict[str, Any],
        is_target: bool,
    ) -> LLMParseDecision:
        return self._ask_llm(
            task="target" if is_target else "pre_target",
            raw_step=raw_step,
            normalized_event=normalized_event,
            state=state,
            rule_result=None,
        )

    def judge_target(
        self,
        *,
        raw_step: dict[str, Any],
        normalized_event: dict[str, Any],
        state: dict[str, Any],
        rule_result: Any,
    ) -> LLMParseDecision:
        return self._ask_llm(
            task="judge_target",
            raw_step=raw_step,
            normalized_event=normalized_event,
            state=state,
            rule_result=rule_result,
        )

    def _is_available(self) -> bool:
        if not self.enabled:
            return False
        if self._available is not None:
            return self._available
        try:
            import vllm  # noqa: F401
            import transformers  # noqa: F401
            if not self._has_gpu_memory_for_vllm():
                self._available = False
                return self._available
            self._available = True
        except Exception:
            self._available = False
        return self._available

    def _has_gpu_memory_for_vllm(self) -> bool:
        if env_flag("LLM_PARSE_SKIP_MEMORY_PREFLIGHT", False):
            return True
        try:
            import torch

            if not torch.cuda.is_available():
                return False
            free_bytes, total_bytes = torch.cuda.mem_get_info()
            requested_ratio = float(os.environ.get("LLM_PARSE_GPU_MEMORY", "0.85"))
            return free_bytes >= total_bytes * requested_ratio
        except Exception:
            return False

    def _ask_llm(
        self,
        *,
        task: str,
        raw_step: dict[str, Any],
        normalized_event: dict[str, Any],
        state: dict[str, Any],
        rule_result: Any,
    ) -> LLMParseDecision:
        if not self._is_available():
            return LLMParseDecision()
        try:
            prompt = self._build_prompt(task, raw_step, normalized_event, state, rule_result)
            text = self._generate(prompt)
            decision = self._parse_output(text)
            if decision.confidence < self.min_confidence:
                decision.usable = False
            return decision
        except Exception as exc:  # noqa: BLE001
            self._available = False
            self._llm = None
            return LLMParseDecision(reason=str(exc)[:200])

    def _generate(self, prompt: str) -> str:
        from vllm import LLM, SamplingParams
        from transformers import AutoTokenizer

        os.environ.setdefault("HF_HOME", "/workspace/cache/hf_cache")
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        if self._tokenizer is None:
            self._tokenizer = AutoTokenizer.from_pretrained(
                self.model_name,
                trust_remote_code=True,
                local_files_only=env_flag("LLM_PARSE_LOCAL_FILES_ONLY", True),
            )
        if self._llm is None:
            self._llm = LLM(
                model=self.model_name,
                trust_remote_code=True,
                dtype=os.environ.get("LLM_PARSE_DTYPE", "bfloat16"),
                gpu_memory_utilization=float(os.environ.get("LLM_PARSE_GPU_MEMORY", "0.85")),
                max_model_len=int(os.environ.get("LLM_PARSE_MAX_MODEL_LEN", "4096")),
                disable_log_stats=True,
            )
        messages = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ]
        try:
            rendered = self._tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        except Exception:
            rendered = f"{_SYSTEM_PROMPT}\n\n{prompt}\n\nJSON:"
        outputs = self._llm.generate(
            [rendered],
            SamplingParams(temperature=0.0, max_tokens=self.max_new_tokens, stop=["```"]),
        )
        if not outputs or not outputs[0].outputs:
            return ""
        return outputs[0].outputs[0].text

    def _build_prompt(
        self,
        task: str,
        raw_step: dict[str, Any],
        normalized_event: dict[str, Any],
        state: dict[str, Any],
        rule_result: Any,
    ) -> str:
        payload = {
            "task": task,
            "raw_step": _compact(raw_step, 5000),
            "current_normalized_event": _compact(normalized_event, 3000),
            "state_before_step": _state_snapshot(state),
            "rule_result": None
            if rule_result is None
            else {
                "verdict": getattr(rule_result, "verdict", None),
                "confidence": getattr(rule_result, "confidence", None),
                "reason": getattr(rule_result, "reason", None),
                "expected_status": getattr(rule_result, "expected_status", None),
                "actual_status": getattr(rule_result, "actual_status", None),
                "policy_source": getattr(rule_result, "policy_source", None),
            },
        }
        return (
            "Analyze this SSD protocol step. If the deterministic parser missed a protocol "
            "object/method, infer the canonical event and any state mutation caused by a "
            "successful pre-target step. For target judging, decide whether the observed "
            "response is compliant.\n\n"
            "Return JSON only with this schema:\n"
            "{"
            "\"usable\": true|false, "
            "\"confidence\": 0.0-1.0, "
            "\"reason\": \"short\", "
            "\"normalized_event\": object|null, "
            "\"state_patch\": object|null, "
            "\"verdict\": \"pass\"|\"fail\"|null"
            "}\n\n"
            "Allowed state_patch keys: session, credentials, sp_lifecycle, locking_sp_active, "
            "locking_ranges, mbr, trylimit_by_authority, failed_auth_counts, writes.\n\n"
            f"INPUT:\n{json.dumps(_json_safe(payload), ensure_ascii=True, sort_keys=True)}"
        )

    def _parse_output(self, text: str) -> LLMParseDecision:
        obj = _extract_json_object(text)
        if not isinstance(obj, dict):
            return LLMParseDecision(reason=text[:200])
        verdict = obj.get("verdict")
        if verdict not in {"pass", "fail", None}:
            verdict = None
        try:
            confidence = float(obj.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        return LLMParseDecision(
            usable=bool(obj.get("usable")) and 0.0 <= confidence <= 1.0,
            confidence=confidence,
            reason=str(obj.get("reason") or "")[:300],
            normalized_event=obj.get("normalized_event") if isinstance(obj.get("normalized_event"), dict) else None,
            state_patch=obj.get("state_patch") if isinstance(obj.get("state_patch"), dict) else None,
            verdict=verdict,
        )


_SYSTEM_PROMPT = """\
You are an expert parser for TCG Storage Core and Opal SSC traces.
The deterministic parser may fail on new hidden protocol objects.
Infer only conservative canonical fields and state mutations supported by the raw step.
Never invent unrelated state. Failed commands do not mutate state.
Return one JSON object and no prose.
""".strip()


def _extract_json_object(text: str) -> dict[str, Any] | None:
    text = text.strip()
    candidates = []
    if text.startswith("{") and text.endswith("}"):
        candidates.append(text)
    candidates.extend(match.group(0) for match in re.finditer(r"\{.*\}", text, re.DOTALL))
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _compact(value: Any, max_chars: int) -> Any:
    safe_value = _json_safe(value)
    text = json.dumps(safe_value, ensure_ascii=True, sort_keys=True)
    if len(text) <= max_chars:
        return safe_value
    return {"truncated_json": text[:max_chars]}


def _stable_sort_key(value: Any) -> tuple[str, str]:
    return type(value).__name__, repr(value)


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _json_safe(item)
            for key, item in sorted(value.items(), key=lambda entry: _stable_sort_key(entry[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, set):
        return [_json_safe(item) for item in sorted(value, key=_stable_sort_key)]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _state_snapshot(state: dict[str, Any]) -> dict[str, Any]:
    snapshot = {
        "session": deepcopy(state.get("session")),
        "credentials": deepcopy(state.get("credentials")),
        "sp_lifecycle": deepcopy(state.get("sp_lifecycle")),
        "locking_sp_active": state.get("locking_sp_active"),
        "locking_ranges": deepcopy(state.get("locking_ranges")),
        "mbr": deepcopy(state.get("mbr")),
        "key_generations_by_range": deepcopy(state.get("key_generations_by_range")),
        "recent_history": deepcopy((state.get("history") or [])[-8:]),
    }
    session = snapshot.get("session")
    if isinstance(session, dict) and isinstance(session.get("authorities"), set):
        session["authorities"] = [str(value) for value in sorted(session["authorities"], key=_stable_sort_key)]
    return _json_safe(snapshot)
