# 훅 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-15에 정했다. 실행기와 대화 연결, 실행 기록 훅까지 만들었다 |
| 관련 이슈 | #37, #45 |
| 관련 요구사항 | [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [AGT-04](../requirements/AGT-04-model-check-limits.md), [AGT-05](../requirements/AGT-05-automatic-checks.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md) |

## 무엇인가

- **prehook**: 작업을 시작하기 전에 생기는 이벤트. 모델을 부르거나 검증 스크립트를 돌릴 수 있고, 작업을 멈출 수 있다.
- **posthook**: 작업이 끝날 때 생기는 이벤트. 기록하고 검증한다.
- **작업**: 에이전트가 한 번 일하는 단위다. 대화 한 턴, 자동 점검 작성 한 건(AGT-05), 이벤트 분류 한 건(#32). 작업 종류는 `ModelTask`를 같이 쓴다.

## 실행기

미들웨어의 `after_agent`는 활성화 요청으로 멈출 때와 예외가 날 때 돌지 않는다. 그래서 작업을 감싸는 `TaskRunner`에 훅을 단다.

1. prehook을 등록된 순서로 부른다. 하나라도 멈추라고 하면 작업을 하지 않는다.
2. 작업을 한다.
3. 어떻게 끝났든(답, 활성화 요청, 멈춤, 실패) posthook을 모두 부른다. 작업이 낸 오류는 posthook 뒤에 다시 올려 보낸다.

`Assistant`의 `ask`, `retry`, `resume`이 이 실행기를 쓴다. 자동 작업도 같은 실행기를 쓰면 된다.

- 대화 턴은 DB를 읽는 일(지난 메시지, 답변 설정)을 작업 안에서 한다. 그래서 DB 오류로 턴이 실패해도 posthook이 `TaskEnd`(실패, 오류 `DatabaseError`)를 받는다 (#88). 끝날 때 대화를 다시 읽지 못하면 도구와 사용량 없이 기록한다.
- 사용자의 입력을 가리는 일은 작업 전에 한다. `TaskStart`에 가린 입력을 넣어야 하기 때문이다. 이어 가기(`resume`)에서 기다리는 요청을 읽어 답을 짝짓는 일도 작업 전에 한다. 여기서 DB 오류가 나면 작업이 시작되지 않은 것이라 기록도 없다.

## 훅이 받는 것

| 훅 | 받는 것 |
|---|---|
| `PreHook.before` | `TaskStart`(작업 종류, 대화 번호, 모델, 가린 입력), `HookModel` |
| `PostHook.after` | `TaskEnd`(끝난 방식, 모델이 부른 도구, 도구가 낸 판정, 모델 사용량, 멈춘 이유, 실패 종류), `HookModel` |

- `HookModel`은 그 작업의 모델(사용자나 관리자가 고른 것)을 부른다. 보내기 전에 가리고(SEC-04), 거부나 오류는 `ModelFailureError`로 내며 다른 모델로 넘기지 않는다 (MDL-04). 쓴 토큰은 그 작업의 실행 기록에 더한다. 압축 요약(#51)도 이것으로 부른다.
- 훅은 저장소를 받지 않는다. 활성화, 억제, 사실 목록, root 허용으로 가는 길이 없다 (AGT-04, SEC-06).
- 훅은 판정을 바꾸지 않는다 (AGT-03).

## 훅이 실패하면

| 훅 | 실패하면 |
|---|---|
| 필수 prehook (`required = True`, 기본값) | 작업을 멈춘다. 멈춘 이유는 "훅 이름 failed: 오류 종류". 확인하지 못한 것을 통과로 치지 않는다 (CHK-04와 같은 원칙) |
| 선택 prehook | 건너뛰고 계속한다 |
| 필수 posthook | 다른 posthook을 모두 부른 뒤 `HookError`를 낸다 |
| 선택 posthook (`required = False`, 기본값) | 건너뛴다 |

건너뛸 때는 오류의 종류 이름만 남긴다. 오류 메시지에는 비밀이 섞일 수 있다.

## 판정 붙이기

- `scan_server`, `run_check`는 모델에게 보낼 글과 함께 `ServerReport`를 돌려준다 (`content_and_artifact`).
- `VerdictMiddleware`가 그 보고서를 도구 결과에서 떼어 실행 정보(`TaskContext`)에 모은다. 모델은 글만 본다.
  - 보고서를 대화 기록에 두면 체크포인트에 저장된다. 다시 읽을 때 dict로 바뀌고, 우리 enum은 LangGraph의 직렬화 허용 목록에 없어서 나중에는 막힌다. 그래서 실행 정보에만 둔다.
- 실행기가 `TaskEnd.reports`에, `Assistant`가 `Reply.reports`에 붙인다. 화면은 이것을 모델의 글과 나눠 보여 준다. 모델이 "양호"라고 써도 도구가 낸 판정이 그대로 보인다.
- 설계 댓글에서는 이것을 posthook으로 제안했다. 선택 훅이 실패하면 판정이 빠질 수 있어서, 훅이 아니라 실행기가 늘 붙이게 했다.

## 등록된 훅

`src/agent/assistant/registry.py`의 `PRE_HOOKS`, `POST_HOOKS`에 작업 종류별로 등록한다.

| 작업 | 훅 | 종류 | 하는 일 |
|---|---|---|---|
| `chat` | `RunLogHook` | 선택 posthook | 가린 입력, 부른 도구, 판정과 근거(스냅숏 시각, 점검 판, 취약점 번호), 끝난 방식이나 멈춘 이유, 모델 사용량을 `agent.runs` 로거에 JSON 한 줄로 남긴다. LangSmith는 본문을 가리므로(SEC-05) 이 기록으로 따라간다 |

## 나중에 넣을 것

- **중복 멈춤, 비용 상한 prehook**: 자동 점검 작성(AGT-05)의 작업 코드가 생길 때 같이 넣는다. 이미 다룬 취약점 목록과 오늘 쓴 토큰을 읽을 곳이 그때 생긴다.
- **실행 기록 저장 위치**: #38의 `model_calls`, `tool_calls` 테이블이 생기면 로거 대신 그쪽에 쓴다.
- **모델을 부르는 prehook**: 예를 들어 #32 분류를 자동 작업의 prehook으로 붙일 수 있다. #32 담당자와 정한다.
