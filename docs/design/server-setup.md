# 서버 구성 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-15에 정했다. 답 흘려보내기, 대화 묶음, 동시 실행 막기를 만들었다 |
| 관련 이슈 | #37, #48, #29 |
| 관련 요구사항 | [WEB-01](../requirements/WEB-01-web-interface.md), [MDL-01](../requirements/MDL-01-model-selection.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [SRV-04](../requirements/SRV-04-check-activation.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md) |

## 범위

"서버 구성"은 웹 서버가 에이전트를 쓰는 데 필요한 **에이전트 쪽 기능**이다. [웹 구조](web.md)는 FastAPI + React + SSE이고, LangGraph Agent Server는 쓰지 않는다.

| 맡는 곳 | 하는 일 |
|---|---|
| #29 웹 화면 | FastAPI 경로, SSE 형식, CSRF, React 화면, 서버가 켜지고 꺼질 때(lifespan) 부품을 열고 닫는 일 |
| #48 서버 구성 (이 문서) | 경로가 부를 기능: 답 흘려보내기, 모델별 `Assistant` 묶음, 같은 대화 동시 실행 막기 |

정기 작업(OPS-01, AGT-05)은 요청이 없어도 저절로 돌아서 여기에 넣지 않는다.

## 답 흘려보내기

`Assistant`에 `stream_ask`, `stream_retry`, `stream_resume`을 더했다. 기존 `ask`, `retry`, `resume`과 같은 일을 하고, 사건(`StreamEvent`)을 하나씩 낸다. 기존 메서드의 형태는 그대로다.

| 사건 (`EventKind`) | 담는 것 |
|---|---|
| `text` | 모델이 만든 글자 조각 |
| `thinking` | 모델이 생각을 요약한 글자 조각. 제공사가 줄 때만 온다. 답도 판정도 아니라서 기다리는 동안 화면에만 보이고, 대화를 다시 열면 없다 |
| `tool_start`, `tool_end` | 도구 이름만. `tool_end`는 어떻게 끝났는지(`outcome`: `done`, `empty`, `failed`)도 담는다([도구 결과 구분](hooks.md#도구-결과-구분)). 인자와 결과에는 서버에서 온 글이 있을 수 있어서 담지 않는다 (SEC-04, SEC-06) |
| `activation_request` | `Reply.activation_requests`와 같은 값. 요청마다 답할 때 쓰는 `id`와 종류(`type`)가 있고, 모델의 질문(`question`)도 여기 온다. 점검 내용은 모델이 쓴 글이라 화면에서 HTML로 해석하지 않는다 (SEC-06) |
| `model_failure` | 거부와 오류 구분, 이유. 다른 모델로 넘기지 않는다 (MDL-04). 거부는 LangChain이 제공사마다 맞춘 `refusal` 블록과 정규화된 종료 이유(`normalized_finish_reason`)로 판별하고, 내용 필터로 멈춘 답도 거부로 본다. 이유는 제공사가 준 설명과 분류(Claude의 `cyber` 등)다 |
| `end` | 항상 마지막. 도구가 만든 판정(`reports`)과 prehook이 멈춘 이유(`stop_reason`) |

- LangGraph의 `astream`을 `messages`, `updates` 두 모드로 돌려 만든다.
  - 글자는 `model` 단계에서 나온 것만 보낸다. 압축 요약(#51)은 다른 단계에서 만들어서 섞이지 않는다.
  - 도구 시작은 모델이 도구를 부른 때, 끝은 도구 결과가 나온 때 보낸다.
- 판정은 `end`에 객체로 담는다. 모델이 글로 뭐라고 하든 화면은 이 값을 보여 준다 (AGT-03).
- 모델이 실패하면 오류를 던지지 않고 `model_failure` 다음에 `end`를 보낸다. 화면은 다른 모델을 고르게 하고 `retry`로 다시 보낸다.
- 글자가 몇 조각 나온 뒤에 `model_failure`가 올 수 있다. 화면은 그 턴의 글자를 실패로 표시한다.
- 예상하지 못한 오류(저장소 오류 등)는 사건이 아니라 오류로 던진다. 이때는 `end`가 오지 않으므로 웹 경로가 오류로 처리한다. 도구 안의 오류는 예외다. 그 도구 호출만 실패로 끝나고 턴은 이어진다.
- 사건을 받던 쪽이 중간에 닫으면(브라우저가 연결을 끊으면) 그 턴을 멈추고, 멈출 때까지 기다린다. 다음 턴이 멈추는 중인 턴과 겹치지 않는다.

## 대화 묶음 (`Conversations`)

서버가 켜질 때 하나 만든다. `Application.conversations(checkpointer)`로 만든다.

- 모델과 추론 노력은 사용자가 요청마다 고른다 (MDL-01). `Assistant`는 모델과 노력의 짝마다 한 번 만들고 다시 쓴다. 도구, 가림, 체크포인터가 모두 같기 때문이다.
- 대화 번호는 `Conversations.new_thread()`로 서버가 만든다. 브라우저가 정한 번호는 새 대화에 쓰지 않는다.
- 위치는 `assistant` 모듈이다. 설계 댓글에서는 `application` 모듈을 예로 들었지만, `Conversations`는 `Assistant`를 만드는 함수만 받으면 되어서 `assistant`에 두었다. `application.py`는 클래스 하나짜리 파일이라 거기에 더하지 않았다.

## 같은 대화를 동시에 돌리지 않기

- `Conversations.start(model, thread_id, effort)`가 그 대화를 한 턴 동안 잡고 `Turn`을 돌려준다. `Turn`의 `ask`, `retry`, `resume(answers)` 중 하나로 사건을 받는다. `answers`는 질문의 답을 요청 `id`별로 담는다.
- 그 대화의 턴이 아직 돌고 있으면 `ConversationBusyError`를 바로 던진다. 웹 경로는 SSE를 열기 전에 "진행 중"으로 거절할 수 있다.
- 대화를 지울 때는 `Conversations.held(thread_id)`로 같은 방식으로 잡는다. 턴이 돌고 있으면 `ConversationBusyError`라서 웹은 409로 거절하고, 지우는 동안에는 그 대화의 턴이 시작하지 않는다 (#46).
- 확인과 잡기 사이에 `await`가 없어서 두 요청이 함께 통과하지 못한다. 서버 프로세스 하나 안에서만 막는다.
- 사건이 끝나거나, 받던 쪽이 닫거나, 오류가 나면 대화를 놓는다. 사건을 하나도 받지 않을 때는 `Turn.close()`를 부른다.

## 아직 하지 않은 것

- 서버가 켜질 때 부품을 열고 닫는 일(lifespan)은 #29에서 한다. 대화 기록 체크포인터는 지금 `vuln-agent web`이 서버를 띄우기 전에 열고 끝난 뒤 닫는다 ([대화 기록 저장](conversation-history.md), #46). 답변 설정과 대화 기록은 `Conversations.start(..., user=...)`로 넘긴 사용자의 것이다. 로그인을 정하기 전까지 웹 서버는 첫 관리자를 넘긴다 ([답변 설정 기억](memory.md), [대화 기록](conversation-history.md#대화-기록-69), #47, #69).
- 웹 서버를 여러 프로세스로 띄우면 프로세스 사이에서는 동시 실행을 막지 못한다. 그때는 Postgres 잠금 같은 방법이 필요하다.
