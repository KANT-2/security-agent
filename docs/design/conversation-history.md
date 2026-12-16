# 대화 기록 저장 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 정했다. 체크포인터와 테이블을 만들었다. 웹 서버에는 아직 연결하지 않았다 |
| 관련 이슈 | #37, #46, #38, #48, #29, #69 |
| 관련 요구사항 | [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md) |

## 흐름

1. 대화 상태는 LangGraph 체크포인터로 공용 Postgres DB에 저장한다. `langgraph-checkpoint-postgres`의 `AsyncPostgresSaver`를 쓴다.
2. `Database.checkpointer()`로 연다. 앱 역할(`DATABASE_URL`)로 접속하고, 비동기 연결 풀을 따로 하나 만든다. 라이브러리가 비동기 연결을 요구하기 때문이다.
3. 연 체크포인터를 `Application.assistant()`, `Application.conversations()`, `ConversationHistory`에 넘긴다.

```python
async with application.database.checkpointer() as checkpointer:
    conversations = application.conversations(checkpointer)
```

접속하지 못하면 `DatabaseError`를 낸다. 접속 정보는 오류에 넣지 않고, 원래 오류도 잇지 않는다.

## 테이블

- `checkpoints`, `checkpoint_blobs`, `checkpoint_writes`, `checkpoint_migrations`. 구조는 라이브러리 3.3.0이 정한다.
- 마이그레이션 `0004_checkpoints`가 만든다.
  - 라이브러리 마이그레이션 0~9를 마친 모양을 그대로 적는다. 라이브러리가 바뀌어도 이 마이그레이션은 바뀌지 않는다.
  - `checkpoint_migrations`에 0~9를 적는다. 그래서 라이브러리의 `setup()`은 할 일이 없다.
  - 앱은 `setup()`을 부르지 않는다. 앱 역할은 테이블을 만들 수 없다.
- 라이브러리 판을 올려 마이그레이션이 늘면 `tests/storage/test_checkpointer.py`가 실패한다. 그때 새 마이그레이션을 더한다. 이 테스트는 라이브러리가 따로 만든 테이블과 열, 인덱스를 견준다.
- 대화는 상태 테이블이다. 앱 역할에 읽기, 추가, 고치기, 지우기를 준다.
  - 사용자가 대화를 지우면(`ConversationHistory.delete`) 그 행이 지워진다.
  - "기록은 지우지 않고 쌓는다"는 이력과 로그 테이블의 규칙이다. 감사용 기록은 #69의 `messages`, `tool_calls`에 남긴다.

## 저장하기 전에 가린다

| 무엇 | 어디서 |
|---|---|
| 사용자 메시지 | `Assistant.ask()`, `stream_ask()`가 대화에 넣기 전에 |
| 도구 결과 | `RedactionMiddleware.awrap_tool_call`이 대화에 넣기 전에 |
| 모델의 답 | 가리지 않는다. 모델은 주소를 받은 적이 없다 |

- 모델, 훅, 저장된 대화가 모두 같은 가린 글을 본다 (SEC-04).
- 지난 대화 화면에도 사용자가 쓴 주소 대신 등록 이름이 보인다.
- 모델에 보낼 때 가리는 일(`awrap_model_call`)은 그대로 둔다. 시스템 프롬프트와 요약도 가려야 하기 때문이다.
- `Redactor.redact`는 아직 비어 있다 (SEC-04 #26). 테스트는 가짜 가림을 쓴다.

## 모델을 바꾸거나 서버를 다시 켜도 이어진다

같은 DB와 같은 `thread_id`라면 새 체크포인터로 만든 새 `Assistant`도 이전 대화를 읽는다. 모델을 바꿔도 같다 (MDL-04).

## Windows에서

psycopg는 Windows의 기본 이벤트 루프(`ProactorEventLoop`)에서 비동기로 돌지 않는다. Windows에서는 `SelectorEventLoop`를 써야 한다.

- 테스트는 `asyncio.Runner(loop_factory=asyncio.SelectorEventLoop)`로 돈다.
- Linux는 기본 루프가 이 루프라서 따로 할 일이 없다.

## 아직 하지 않은 것

- **웹 서버 연결:** `create_app`은 아직 `InMemorySaver`를 쓴다. 서버가 켜질 때 `Database.checkpointer()`를 열어 넘기는 일은 #29에서 한다 ([서버 구성](server-setup.md#아직-하지-않은-것)).
- **보관 기간:** 정하지 않았다. 정하기 전에는 저절로 지우는 코드를 만들지 않는다 (#38, #69).
- **누가 어떤 대화를 보나:** `ConversationHistory.summaries()`는 지금 모든 대화를 돌려준다. 사용자별 대화 목록은 #69의 `conversations` 테이블과 `thread_id`로 잇는다.
- **암호화:** 하지 않는다. 가림이 이미 주소를 빼고, 암호화하면 키를 따로 관리해야 한다.
