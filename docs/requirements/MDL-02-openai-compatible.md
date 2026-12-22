# MDL-02 OpenAI API 호환 서버 지원

| 항목 | 값 |
|---|---|
| 종류 | 기능 |
| 상태 | 확정 |
| 구현 단계 | 0 |
| 구현 상황 | 완료. 실제 호환 서버로는 사용자가 확인함(2026-12-22) |

## 요구사항

vLLM, Ollama, OpenRouter처럼 OpenAI API와 호환되는 서버의 모델을 쓸 수 있어야 한다.

## 이유

점검 결과를 밖으로 보낼 수 없을 때 내부 모델을 쓸 수 있다.

## 세부 조건

- 서버 주소와 키는 `OPENAI_COMPATIBLE_BASE_URL`과 `OPENAI_COMPATIBLE_API_KEY`로 설정한다.
- 모델 선택 목록에 보일 모델은 `OPENAI_COMPATIBLE_MODELS`에 쉼표로 나누어 적는다.
- 실제 OpenAI 키를 호환 서버로 보내지 않는다.

## 인수 기준

- [x] 설정한 주소로 요청이 전송된다.
- [x] 호환 서버용 키를 비워도 `OPENAI_API_KEY`가 전송되지 않는다.
- [x] 콜론이 들어간 모델 ID(예: `qwen3:8b`)가 그대로 전달된다.
- [x] 실제 호환 서버에서 응답과 도구 호출이 동작한다.

## 미정 사항

없음

## 관련 요구사항

- [MDL-01](MDL-01-model-selection.md): 모델 선택
