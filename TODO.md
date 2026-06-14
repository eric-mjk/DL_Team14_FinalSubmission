# TODO

## Eric v4 코드 구조 비교

Eric 코드 위치:
- `/workspace/Eric/ws/v4/src/normalizer.py`
- `/workspace/Eric/ws/v4/src/state.py`
- `/workspace/Eric/ws/v4/src/oracle.py`
- `/workspace/Eric/ws/v4/src/spec_docs.py`

Eric 구조:
- `normalizer.py`
  - public JSON을 `event` 형태로 평탄화한다.
  - method, object family, status, authority, cellblock, values, return columns, media LBA를 한 번에 canonical field로 만든다.
  - argument lookup이 case-insensitive이고 alias 폭이 넓다.
- `state.py`
  - session, credentials, authority rows, ACL rows, locking ranges, MBR, writes/reads, TryLimit/failed-auth count를 단순 dict state로 추적한다.
  - successful `StartSession`/`Authenticate`가 failed auth count를 reset한다.
  - failed `StartSession`/`Authenticate`가 failed auth count를 올린다.
- `oracle.py`
  - LLM 없이 deterministic oracle로 final event를 판정한다.
  - exact status string보다 `success`, `auth_error`, `invalid_parameter`, `resource_error`, `error`, `data_success`, `data_error` class로 비교한다.
  - `Authenticate`, `Random`, `SyncSession`, `CloseSession`, `Next`, Core/Crypto/Clock method preflight가 명시적이다.

우리 코드의 장점:
- TCG/Opal simulator 범위가 더 넓다.
  - ACL/ACE, namespace/LUN, Revert/RevertSP, Discovery descriptor, transaction rollback, byte table, package/log/table rows, media range/key epoch 모델이 더 많이 들어가 있다.
- LLM/qualifier pipeline이 있어 deterministic ambiguity를 완화할 수 있다.
- public/mutation/synthetic regression이 Eric보다 많이 구축되어 있다.

Eric 코드의 장점:
- event normalization이 명확해서 schema variation에 강하다.
- status class 비교가 있어 vendor-specific status 표현 차이에 덜 취약하다.
- Core/Credential lifecycle의 얇은 규칙을 놓치지 않는다.
  - `Authenticate`
  - `Random`
  - Authority `Enabled`
  - Authority `IsClass`
  - C_PIN `TryLimit`/`Tries`
  - successful auth의 failed-attempt reset
  - failed auth의 failed-attempt increment

## 이번에 반영한 내용

- [done] `src/utils.py`
  - `status_class()`, `status_matches_any()` 추가.
  - deterministic/qualifier의 `acceptable_statuses` 비교에 status class alias를 반영.
  - exact single-status 판정은 그대로 엄격하게 유지.

- [done] `src/protocol_facts.py`
  - `method_arg()` fallback lookup을 case-insensitive key lookup으로 보강.
  - `Random` method UID/name normalization 추가.
  - Authority/C_PIN named columns 추가:
    - `IsClass -> 3`
    - `Class`/`AuthorityClass -> 4`
    - `Enabled`/`TryLimit -> 5`
    - `Tries -> 6`
    - `Credential -> a`
  - `authentication_authority()`, `authentication_proof()`, `authenticate_result_success()` 추가.
  - `authority_disabled()`, `authority_locked_out()` 추가.

- [done] `src/state/protocol.py`
  - Authority lifecycle state 추가:
    - `authority_enabled`
    - `authority_try_limits`
    - `authority_failed_attempts`
    - `authority_classes`
    - `authority_is_class`

- [done] `src/state_simulator.py`
  - successful `StartSession`이 authority failed-attempt count를 reset.
  - failed `StartSession`이 authority failed-attempt count를 증가.
  - successful `Authenticate`가 session authority/authenticated state를 갱신하고 failed-attempt count를 reset.
  - failed `Authenticate`가 failed-attempt count를 증가.
  - successful `Set C_PIN`에서 credential, `TryLimit`, `Tries`를 학습.
  - successful `Set Authority`에서 `Enabled`, `IsClass`, `Class`를 학습.

- [done] `src/expected_status_resolver.py`
  - `StartSession`에서 disabled/locked-out authority를 먼저 반영.
  - `Authenticate`/`Random` no-session failure를 명시적으로 처리.
  - broad Core method no-session preflight는 적용하지 않음.
    - `Next`, `GetFreeRows`, `AddLog`, `GetPackage` 등은 현재 public/synthetic schema에서 session 없이도 성공으로 표현되는 케이스가 있어 회귀 위험이 컸음.

- [done] `src/expected_outcome_engine.py`
  - `Authenticate` expected behavior 추가.
    - no session
    - missing authority
    - class authority 직접 인증
    - disabled authority
    - locked-out authority
    - tracked proof match/mismatch
    - `SUCCESS` status with `Success=False` style result
  - `Random` expected behavior 추가.
    - no session
    - malformed/negative `Count`
    - successful random response는 nonempty return values 요구
  - `acceptable_statuses`는 status class comparator로 비교.

- [done] `src/qualifier.py`
  - hard judger의 expected-response/C_PIN acceptable-status 비교도 status class comparator를 사용하도록 보강.

- [done] `src/spec_tables.py`
  - Core method catalog에 `Random` 추가.

- [done] `tools/full_prediction_synthetic_check.py`
  - Eric 비교에서 나온 Credential/Core regression 추가:
    - `Authenticate without an open session rejects success`
    - `Random without an open session rejects success`
    - `Random accepts vendor failure status class`
    - `Authenticate with tracked proof succeeds`
    - `Authenticate cannot target an Authority class row directly`

## 검증 결과

- `python -m py_compile src/*.py src/state/*.py src/debug/*.py tools/*.py`: pass
- `uv run python tools/full_prediction_synthetic_check.py`: 93 passed
- `uv run python tools/synthetic_hidden_check.py`: 8 passed
- `DEBUG_COVERAGE=1 uv run python evaluate.py`: public score 100.00
- `uv run python tools/mutation_check.py`: 40/40

## Hidden 점수가 낮게 유지되는 구조적 원인 분석

현재 hidden 76점 정체의 가능성이 큰 원인:

1. Hidden은 public보다 schema variation이 넓을 가능성이 높다.
   - 우리 코드는 아직 `ProtocolEvent` 같은 독립 event layer가 없다.
   - 대부분의 규칙이 원본 public-style JSON을 직접 `ProtocolFacts`로 읽는다.
   - Eric은 event normalization을 먼저 수행하므로, JSON shape가 바뀌어도 rule이 같은 field를 본다.

2. Deterministic simulator가 넓지만, rule audit이 어렵다.
   - namespace, revert, discovery, ACL, transaction 등 많은 기능이 들어가 있지만, 각 rule이 어떤 normalized event를 소비하는지 한눈에 보기 어렵다.
   - hidden에서 빠지는 1~2점은 큰 spec 영역보다 작은 argument alias/status alias/required argument 처리에서 날 가능성이 있다.

3. LLM path는 상태 누락을 복구하지 못한다.
   - LLM은 prompt에 들어간 facts 안에서만 판단한다.
   - parser/state simulator가 놓친 authority, credential, cellblock, status alias는 LLM이 안정적으로 복구하기 어렵다.

4. Status exactness는 아직 일부 경로에 남아 있다.
   - 이번에 `acceptable_statuses` 경로는 class-aware로 바꿨다.
   - 하지만 exact `expected.status`를 쓰는 high/medium confidence rule은 여전히 vendor-specific status choice에 민감할 수 있다.
   - exact rule을 너무 완화하면 public/mutation false positive가 생길 수 있어, rule별 confidence와 status class 허용 범위를 더 정교하게 나눠야 한다.

5. Core method universe가 아직 완전한 event-preflight matrix가 아니다.
   - broad session-required rule은 public/synthetic을 깨서 폐기했다.
   - 대신 method별 target family, required args, write-session requirement, allowed status class를 별도 matrix로 두고 profile/schema별 예외를 명시하는 구조가 필요하다.

6. Eric식 event-normalization layer 도입이 다음 구조 개선 후보다.
   - 기존 simulator를 즉시 갈아엎기보다는, `ProtocolFacts` 앞단에 `ProtocolEvent`를 만들고 `ProtocolFacts`가 event field를 우선 읽게 하는 방식이 안전하다.
   - 이렇게 하면 hidden schema variation 대응과 rule coverage audit을 동시에 개선할 수 있다.

다음 우선순위:
1. `ProtocolEvent` normalization layer를 별도 파일로 추가.
2. `ProtocolFacts`가 원본 step보다 normalized event를 우선 참조하도록 점진 전환.
3. method preflight matrix를 broad rule이 아니라 method별/target별로 좁게 작성.
4. status class 허용 범위를 exact rule과 ambiguous rule로 분리해 더 명시화.
5. hidden-like schema fuzz tester를 만들어 현재 `ProtocolFacts`가 놓치는 key/alias를 자동으로 찾기.
