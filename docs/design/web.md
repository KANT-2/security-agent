# 웹 화면 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-15에 기술 스택을 정했다. 코드는 아직 없다 |
| 관련 요구사항 | [WEB-01](../requirements/WEB-01-web-interface.md), [WEB-02](../requirements/WEB-02-chat-delivery.md), [AGT-05](../requirements/AGT-05-automatic-checks.md) |

## 기술 스택

| 영역 | 선택 |
|---|---|
| 웹 서버 | FastAPI, uvicorn |
| 화면 | React, TypeScript, Vite |
| 대화 스트리밍, 결과 알림 | SSE (Server-Sent Events) |
| API 타입 | FastAPI가 만든 OpenAPI에서 `openapi-typescript`로 생성 |
| 서버 데이터 조회 | TanStack Query |
| 모델 답 표시 | `react-markdown`, HTML 해석은 끈다 |
| 테스트 | pytest와 httpx, Vitest와 Testing Library |

## 왜 이렇게 정했나

- **FastAPI:** 기존 `Application`과 `Assistant`가 비동기라서 그대로 호출할 수 있다. 입력 검증과 OpenAPI 생성이 기본으로 들어 있다.
- **React:** 사용자가 정했다.
- **LangGraph Agent Server는 쓰지 않는다.**
  - 라이브러리는 MIT지만 서버는 Elastic License 2.0이다. 직접 운영하려면 Enterprise 라이선스 키가 필요하고, 서버가 시작할 때와 그 뒤 주기적으로 LangChain의 라이선스 서비스에 키를 확인한다. 내부망에서 쓰는 보안 도구가 외부 서비스에 기대게 된다.
  - 서버의 API가 브라우저에 스레드 상태 수정과 임의 값으로 재개하는 기능을 열어 둔다. 지금 설계는 활성화 결정을 모델의 재개 값이 아니라 저장소에서 읽는다 (SRV-04).
  - 요청마다 모델을 고르는 방식(MDL-01)과 실패 처리(MDL-04)를 서버 방식에 다시 맞춰야 한다.
- **`@langchain/react`의 `useStream`도 쓰지 않는다.** 우리 서버에 붙이려면 Agent Streaming Protocol 전체를 구현해야 하고, 버전마다 API가 자주 바뀐다.

## 구조

- `src/agent/web/`: FastAPI 앱이다. 모듈 순서는 `application` → `web` → `cli`이고, `vuln-agent web`으로 실행한다.
- `frontend/`: React 앱이다. 빌드한 결과는 FastAPI가 같은 주소에서 제공하므로 CORS 설정이 필요 없다. 개발 중에는 Vite 개발 서버가 API 요청을 FastAPI로 넘긴다.
- 기본으로 `127.0.0.1`에서만 연다. 내부망에 열지와 로그인 방식은 사용자 수가 정해지면 정한다 (WEB-01).

## API

- **대화:** 메시지를 POST하면 SSE로 이벤트를 받는다. 이벤트 종류는 다음과 같다.
  - 답의 글자
  - 도구 실행의 시작과 끝 (도구 이름만)
  - 활성화 요청
  - 모델 실패 (화면에서 다른 모델을 고르게 한다)
  - 끝
  
  다른 모델로 다시 시도하기(`retry`)와 활성화 요청 뒤 이어 가기(`resume`)도 같은 방식으로 한다. 브라우저는 POST로 스트림을 받아야 하므로 `EventSource` 대신 fetch 스트림을 쓴다.

  경로가 부를 에이전트 쪽 기능은 [서버 구성](server-setup.md)에 있다.
- **관리자 동작:** 점검 활성화와 Dismiss, root 허용, 사실 수락과 거절은 별도 API로 저장소에 바로 쓴다. 모델과의 대화를 거치지 않는다.
- **조회:** 서버, 보고서, 점검과 그 판, 사실 목록.
- **결과 알림:** 화면이 열려 있는 동안 SSE 연결로 새 결과 메시지를 받는다 (WEB-02).

## 결과를 채팅으로 먼저 전달 (WEB-02)

1. 정기 작업(OPS-01, AGT-05)은 결과를 데이터베이스에 결과 메시지로 남긴다. 이 단계는 브라우저와 웹 서버 없이 동작한다.
2. 웹 서버는 새 결과 메시지를 열린 화면에 SSE로 보낸다. 화면이 닫혀 있었으면 다음에 열 때 보여 준다.
3. 사용자가 결과 메시지에 답하면, 그 결과를 대화에 넣어 모델이 맥락을 알게 한다. 판정은 코드가 만든 그대로 두고, 모델이 쓴 설명은 구분해서 표시한다.

## 보안

- API 키와 SSH 키는 브라우저로 보내지 않는다 (WEB-01).
- 모델이 쓴 글은 HTML로 해석하지 않는다 (SEC-06).
- 상태를 바꾸는 요청은 CSRF 토큰을 확인한다.
- 활성화 같은 결정은 관리자 API로만 저장소에 쓴다. 대화의 재개 값은 결정으로 쓰지 않는다 (SRV-04).

## 정해지지 않은 것

1. 사용자 수와 로그인 방식 (WEB-01)
2. 결과를 진행 중인 대화에 넣을지, 결과마다 새 대화를 열지 (WEB-02)
3. UI 컴포넌트 라이브러리
