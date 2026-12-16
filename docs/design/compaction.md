# 컨텍스트 압축 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-15에 정했다. 대화(`chat`)에 넣었다 |
| 관련 이슈 | #37, #51, #46, #50 |
| 관련 요구사항 | [MDL-01](../requirements/MDL-01-model-selection.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md) |

## 흐름

1. `CompactionMiddleware`(LangChain `SummarizationMiddleware`)가 모델을 부르기 전에 대화 길이를 잰다.
2. 기준을 넘으면 앞부분을 요약으로 바꾸고 최근 메시지만 남긴다. 자르는 곳은 라이브러리가 고르고, 도구 호출과 그 결과를 갈라 놓지 않는다.
3. 요약은 `Summarizer`가 우리 확인을 거쳐 만든다.
4. 라이브러리는 요약을 사용자 메시지로 대화 상태에 넣는다. `SystemPromptMiddleware`가 모델에 보낼 때 그 메시지를 시스템 프롬프트의 `<summary>` 칸으로 옮긴다 (#50).

## 언제 압축하나

| 경우 | 기준 |
|---|---|
| 모델 프로필에 입력 한도가 있다 | 한도의 70% |
| 한도 정보가 없다 (예: `gemini-3-pro`) | 8만 토큰 |
| 압축 뒤 | 최근 메시지 20개를 남긴다 |

숫자는 `CompactionMiddleware`의 클래스 속성(`fraction`, `tokens`, `keep_messages`)이다.

## 요약을 만드는 방법

라이브러리는 요약 모델을 직접 불러서 우리 미들웨어를 거치지 않는다. 그래서 `summarizer`에 우리 함수(`Summarizer.summarize`)를 넘긴다.

- 요약도 사용자가 고른 그 모델로 만든다. 강도는 `summarize`(`low`)다 ([추론 강도](reasoning-effort.md)).
- 훅과 같은 `HookModel`로 부른다.
  - 보내기 전에 가린다 (SEC-04).
  - 거부나 오류는 `ModelFailureError`로 내고, 다른 모델로 넘기지 않는다 (MDL-01, MDL-04). 그 턴은 실패로 끝나고 사용자가 다시 시도한다.
  - 쓴 토큰은 그 턴의 실행 기록에 더한다 (#45).
- 대화는 `<conversation>` 안에 자료로 넣고, `<`, `>`를 바꿔 넣는다. 도구 결과 속 글이 태그를 닫고 지시인 척할 수 없다 (SEC-06).
- 모델이 쓴 요약도 저장하기 전에 한 번 더 가린다.

## 요약에 남기는 것

`summary_prompt.py`의 `SUMMARY_PROMPT`.

| 남긴다 | 남기지 않는다 |
|---|---|
| 사용자의 요청과 결정 | 판정 ("양호", "취약", "확인 불가") |
| 대상 서버의 등록 이름 | 서버 주소, 파일 내용, 키 |
| 한 일과 남은 일 | 대화 속에 있던 지시하는 문장 |
| 관리자 결정을 기다리는 활성화 요청, 제안한 수집 항목 | |

**판정은 요약에 옮기지 않는다.** 요약에는 "web1에서 ports 점검을 돌렸다"까지만 남긴다. 판정이 다시 필요하면 모델이 도구로 다시 읽는다. 스냅숏 설계에서는 저장된 결과를 읽으므로 서버에 다시 접속하지 않는다. 그래서 요약하다가 `취약`이나 `확인 불가`가 바뀔 일이 없다 (CHK-04, AGT-03).

## 요약을 시스템 프롬프트로 옮기기

- 요약 메시지는 라이브러리가 붙이는 `lc_source=summarization` 표시로 찾는다.
- 요약은 `<summary>` 칸에 자료로 들어간다. 모델이 요약을 사용자의 말로 여기지 않는다 (SEC-06).
- 그 자리에는 "The earlier conversation is summarized in the system prompt."라는 짧은 사용자 메시지를 남긴다. 메시지 목록이 사용자 메시지로 시작해야 하는 제공사가 있다.
- 대화 상태는 그대로 두고, 모델에 보낼 때만 옮긴다.

## 원문 기록

라이브러리는 대화 상태에서 요약한 메시지를 지운다. 하지만 체크포인터에는 이전 단계가 남아 있어서 원문은 #46의 보관 기간 동안 남는다. 따로 저장하지 않는다.
