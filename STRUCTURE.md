# Refactored Structure

The submission path is now a deterministic rule engine with a small public facade.
It keeps the grader contract (`src.solver.Solver`) while moving protocol reasoning
into a cohesive core.

## Runtime Flow

1. `evaluate.py` loads testcase JSON and creates `src.solver.Solver`.
2. `Solver.predict()` iterates cases and calls `_predict_with_result()`.
3. `rule_core.normalizer.normalize_trajectory()` converts raw testcase steps into
   compact protocol events.
4. `Solver` ingests pre-target events one by one. If an event has an unknown
   method/object shape, `rule_core.llm_parse_fallback` may ask a local LLM for a
   conservative normalized event and whitelisted state patch.
5. `rule_core.oracle.judge_final()` evaluates the target event against the tracked
   state and returns a `RuleResult`.
6. If the target remains low-confidence/fallback-only, the same LLM fallback may
   supply a high-confidence final verdict.
7. `Solver` returns only `pass` or `fail`, preserving the expected interface.

## Directory Roles

```text
src/
├── solver.py             # Thin submission facade and debug/coverage adapter
├── legacy_solver.py      # Previous skeleton implementation kept for reference
└── rule_core/
    ├── normalizer.py     # Raw testcase -> canonical event normalization
    ├── state.py          # Protocol state tracker and state mutation logic
    ├── oracle.py         # Deterministic final-step decision rules
    ├── llm_parse_fallback.py # Optional parser/state fallback for unknown protocols
    ├── spec_docs.py      # Spec-derived tables, references, and policy helpers
    └── spec_tables.py    # Static IDs and policy data

artifacts/
└── spec_index.json       # Spec-derived policy/index data consumed by spec_docs
```

## Source Fusion

- Eric v6 contributed the proven deterministic `normalizer/state/oracle/spec_docs`
  core and bundled spec index. It is fast and scored 100.00 on the public local set.
- Kyungchan's submission contributed the architectural lesson that the oracle should
  be an isolated baseline-safe decision layer. Its runtime self-editing agent is not
  used by default because it loads a large model and increases evaluation risk.
- The previous Myeongseok skeleton is preserved as `legacy_solver.py`; its coverage
  helper remains available for debug summaries.

## Debugging

Set `SOLVER_DEBUG=1` or `DEBUG_SOLVER=1` to print the normalized target, expected
status class, actual status class, rule source, spec references, and state summary.

Set `DEBUG_COVERAGE=1` to collect rule-source counts in the existing coverage
summary format.

## LLM Parser Fallback

`USE_LLM_PARSE_FALLBACK=1` is enabled by default, but it is lazy: the model is
only touched when the parser sees an unknown command/method/object or the target
falls through to a low-confidence deterministic fallback.

Environment variables:

- `LLM_PARSE_MODEL`: local model name; defaults to `MODEL_NAME` or `Qwen/Qwen3.5-9B`.
- `LLM_PARSE_MIN_CONFIDENCE`: minimum confidence for accepting event/state/verdict
  output; default `0.82`.
- `LLM_PARSE_LOCAL_FILES_ONLY`: defaults to `1`, so hidden evaluation does not
  block on network access if the model is absent from cache.
