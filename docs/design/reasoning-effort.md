# 추론 강도 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-15에 정했다. 같은 날 대화의 강도는 사용자가 웹 화면에서 고르기로 바꿨다 |
| 관련 이슈 | #36, #41, #42, #43 |
| 관련 요구사항 | [MDL-01](../requirements/MDL-01-model-selection.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md) |

## 원칙

- 강도는 사용자가 고른 모델 안에서만 바꾼다. 모델은 바꾸지 않는다 (MDL-01).
- 실패해도 강도를 올리거나 다른 모델로 다시 보내지 않는다. `ModelFailureError`로 알리고 사용자가 다시 시도한다 (MDL-04).
- 모델이 그 강도를 지원하는지 모르면 보내지 않고 모델의 기본값으로 부른다. 모르는 옵션 때문에 오류가 나면 대화가 멈추기 때문이다.
- 대화의 강도는 사용자가 웹 화면에서 모델과 함께 고른다 (MDL-01). 대화 밖 호출의 강도는 작업별 기본값을 쓰고, 사용자가 바꾸지 않는다.

## 강도 단계

작업별 기본값은 공통 단계 `low`, `medium`, `high` 세 가지에서 고른다 (`ReasoningEffort`). 대화에서 사용자는 그 모델의 LangChain 프로필에 있는 단계를 모두 고를 수 있다. 예를 들어 `none`, `xhigh`, `max`도 고를 수 있다.

| 제공사 | 지원하는 값 (설치된 버전에서 확인) |
|---|---|
| Anthropic (langchain-anthropic 1.9.1) | `low`, `medium`, `high`, `xhigh`, `max` |
| OpenAI (langchain-openai 1.8.9) | `minimal`, `low`, `medium`, `high` |
| Google (langchain-google-genai 4.6.0) | `minimal`, `low`, `medium`, `high`, `xhigh` |

작업별 기본값은 세 곳 모두 있는 값만 쓴다.

## 작업별 기본값

대화 밖 호출에만 쓴다. `ModelTask`에 두고, 다른 모듈(분류, 점검 작성)도 불러올 수 있게 가장 앞 모듈인 `models`에 둔다.

`ModelTask`에는 대화(`chat`)도 있다. 대화의 훅(#45)과 실행 기록을 묶는 이름이고, 기본 강도는 없다(`None`). 대화의 강도는 사용자가 고르고, 고르지 않으면 보내지 않는다. 훅이 대화 중에 모델을 부를 때도 사용자가 고른 강도를 쓴다.

| 작업 | `ModelTask` | 강도 | 이유 |
|---|---|---|---|
| 이벤트 분류 (#32) | `classify` | `low` | 정해진 세 가지 중 하나를 고르고 자주 돈다. 판정은 코드가 한다 (AGT-03) |
| 점검 작성과 예시 (#33) | `write_check` | `high` | 점검 언어로 정확히 써야 하고 예시를 모두 맞혀야 저장된다 (AGT-04) |
| 결과 설명 (AGT-02) | `explain` | `medium` | 판정은 이미 나와 있고 설명만 한다 |
| 긴 대화 요약 (#51) | `summarize` | `low` | 요청, 서버 이름, 진행 상태만 옮기고 판정은 옮기지 않는다 |

영향 분석(#34)은 모델을 쓰기로 정해지면 더한다.

## 제공사마다 다른 옵션

세 제공사 모두 같은 이름 `reasoning_effort`를 호출할 때마다 받고, 각자의 옵션으로 바꾼다. 그래서 변환 표는 두지 않는다.

| 제공사 | `reasoning_effort="low"`가 바뀌는 옵션 |
|---|---|
| Anthropic | `output_config.effort = "low"`, `thinking = {"type": "adaptive"}` |
| OpenAI | `reasoning_effort = "low"` (Responses API에서는 `reasoning.effort`) |
| Google | `thinking_config.thinking_level = LOW` |

남는 일은 그 모델이 그 강도를 지원하는지 보는 것이다. `ModelProvider.effort_settings()`가 한다.

- `HostedProvider`: 모델 프로필(`model.profile["reasoning_effort_levels"]`)에 그 강도가 있을 때만 보낸다. 프로필에 강도가 없는 모델(예: `gpt-4.1`)과 일부 단계만 있는 모델(예: `gemini-3-pro-preview`는 `low`, `high`만)은 없는 단계를 보내지 않는다.
- `OpenAICompatibleProvider`: vLLM, Ollama 같은 서버는 이 옵션을 모를 수 있다. `OPENAI_COMPATIBLE_REASONING_EFFORT=true`일 때만 보낸다.
- 새 제공사는 기본 구현(`{}`)을 그대로 두면 강도 없이 불린다.

## 생각 요약

대화에서는 답을 기다리는 동안 보일 생각 요약도 청한다(`ModelProvider.thinking_settings()`). 호출이 실패할 수 있으면 청하지 않는다.

- Anthropic: `xhigh`가 있는 모델에 `thinking = {"type": "adaptive", "display": "summarized"}`. LangChain이 강도를 정했을 때 스스로 보내는 값과 같다.
- Google: 강도 단계가 있는 모델에 `include_thoughts = True`.
- OpenAI: `OPENAI_REASONING_SUMMARY=true`일 때만 `reasoning.summary = "auto"`. 인증하지 않은 조직의 요청은 거부될 수 있어서 관리자가 켠다.
- 호환 서버: 청하지 않는다.

요약은 판정에 쓰지 않는다 (AGT-03).

## 부르는 방법

- **대화 안:** 사용자가 고른 강도를 `ReasoningEffortMiddleware`가 모델을 부를 때마다 `model_settings`에 더한다. LangChain은 `request.model.bind(**request.model_settings)`(도구가 있으면 `bind_tools(..., **model_settings)`)로 부르므로 모델 객체는 그대로이고 설정만 붙는다.
  - 설정은 `chosen_effort_settings()`가 만든다. 고르지 않았으면 보내지 않으므로 모델의 기본값으로 불린다. 화면은 이 기본값을 프로필에서 읽어 보여 준다.
  - 모델의 프로필에 없는 단계를 고르면 빼고 부르지 않고 `ValueError`로 거부한다. 사용자가 본 강도와 다른 강도로 부르지 않기 위해서다. 화면은 프로필에 있는 단계만 보여 주므로 보통은 생기지 않는다.
  - 사용자가 대화 중에 강도를 바꾸면 프롬프트 캐시가 깨질 수 있다. 사용자가 고른 것이므로 그대로 따른다.
- **미들웨어 순서:** 가림 → 강도 → 실패 처리. 가림이 가장 먼저 돈다 (SEC-04).
- **대화 밖:** `create_task_model(spec, task)`가 같은 설정을 붙인 모델을 돌려준다. 분류(#32), 점검 작성(#33)처럼 따로 한 번 부르는 호출 중 **도구가 없는 것**에 쓴다. 대화 밖 작업에 쓸 모델은 관리자가 설정에서 고른다 (AGT-05).
  - 도구나 답 형식을 붙일 때는 쓰지 않는다. 그 결과에 `bind_tools()`나 `with_structured_output()`을 부르면, LangChain이 강도를 붙이기 전의 모델에 다시 묶어서 강도가 사라진다 (#90에서 찾음).
  - 대신 `create_model(spec)`로 만든 모델에 도구와 강도를 한 번에 붙인다: `model.bind_tools(tools, **effort_settings(spec, model, task))`.
  - `create_agent`로 부를 때는 대화 안처럼 미들웨어가 강도를 `model_settings`에 넣는다. LangChain이 `bind_tools(..., **model_settings)`로 한 번에 묶으므로 사라지지 않는다 (#78).
