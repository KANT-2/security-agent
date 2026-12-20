# 대화 기록 저장 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 정했다. 체크포인터와 테이블을 만들고 웹 서버에 연결했다 |
| 관련 이슈 | #37, #46, #38, #48, #29, #69 |
| 관련 요구사항 | [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md) |

## 흐름

1. 대화 상태는 LangGraph 체크포인터로 공용 Postgres DB에 저장한다. `langgraph-checkpoint-postgres`의 `AsyncPostgresSaver`를 쓴다.
2. `Database.checkpointer()`로 연다. 앱 역할(`DATABASE_URL`)로 접속하고, 비동기 연결 풀을 따로 하나 만든다. 라이브러리가 비동기 연결을 요구하기 때문이다.
3. 연 체크포인터를 `Application.assistant()`, `Application.conversations()`, `ConversationHistory`에 넘긴다.
4. 웹 서버(`vuln-agent web`)는 켜질 때 체크포인터를 열어 `create_app(..., checkpointer=...)`에 넘기고, 꺼질 때 닫는다. `create_app`에 체크포인터를 넘기지 않으면 예전처럼 메모리에 둔다. 웹 테스트가 이 길을 쓴다.

```python
async with application.database.checkpointer() as checkpointer:
    conversations = application.conversations(checkpointer)
```

### 오류

- 접속하지 못하면 `DatabaseError`를 낸다. 접속 정보는 오류에 넣지 않고, 원래 오류도 잇지 않는다.
- 쓰는 중에 난 DB 오류도 `DatabaseError`로 바꾼다 (`PostgresCheckpointer`). psycopg의 오류 글에는 호스트와 사용자가 들어갈 수 있다.
- 접속하는 중에 취소되면(서버를 끌 때) 풀을 닫고 취소를 그대로 올린다.
- 웹은 `DatabaseError`를 브라우저에 그대로 보내지 않는다. 대화 중이면 `error` 이벤트로, 그 밖의 요청은 503으로 "DB에 닿지 못했다"고만 알리고, 오류 글은 서버 로그에 남긴다 ([웹 화면](web.md)).

## 테이블

- `checkpoints`, `checkpoint_blobs`, `checkpoint_writes`, `checkpoint_migrations`. 구조는 라이브러리 3.3.0이 정한다.
- 마이그레이션 `0004_checkpoints`가 만든다.
  - 라이브러리 마이그레이션 0~9를 마친 모양을 그대로 적는다. 라이브러리가 바뀌어도 이 마이그레이션은 바뀌지 않는다.
  - `checkpoint_migrations`에 0~9를 적는다. 그래서 라이브러리의 `setup()`은 할 일이 없다.
  - 앱은 `setup()`을 부르지 않는다. 앱 역할은 테이블을 만들 수 없다.
- 라이브러리 판을 올려 마이그레이션이 늘면 `tests/storage/test_checkpointer.py`가 실패한다. 그때 새 마이그레이션을 더한다. 이 테스트는 라이브러리가 따로 만든 테이블과 열, 인덱스를 견준다.
- 대화는 상태 테이블이다. 앱 역할에 읽기, 추가, 고치기, 지우기를 준다.
  - 사용자가 대화를 지우면(`ConversationHistory.delete`) 그 행이 지워진다.
  - 그 대화의 턴이 돌고 있으면 지우지 않는다(웹은 409). 턴의 다음 체크포인트가 대화를 다시 만들기 때문이다. 지우는 동안에는 그 대화의 턴도 시작하지 않는다 (`Conversations.held`).
  - "기록은 지우지 않고 쌓는다"는 이력과 로그 테이블의 규칙이다. 감사용 기록은 #69의 `messages`, `tool_calls`에 남긴다.

## 저장하기 전에 가린다

| 무엇 | 어디서 |
|---|---|
| 사용자 메시지 | `Assistant.ask()`, `stream_ask()`가 대화에 넣기 전에 |
| 질문과 요청에 대한 사용자의 답 | `Assistant.resume()`이 이어 가기 값(`Command(resume=...)`)을 만들기 전에 (`Redactor.redact_value`) |
| 도구 결과 | `RedactionMiddleware.awrap_tool_call`이 대화에 넣기 전에 |
| 도구가 돌려준 `Command`가 상태에 쓰거나 노드에 보내는 것 | 같은 곳에서. `update`는 dict와 `(키, 값)` 목록을, `goto`는 `Send`의 입력을 가린다. 그 안의 메시지, 글자, 목록, 튜플, dict, `Overwrite`는 안까지 들어가 가리고, 수, 참거짓, `None`은 그대로 둔다. dict는 키도 가린다. 서버별 메모처럼 주소가 키일 수 있기 때문이다. 글자가 아닌 키와, 가린 뒤 같은 서버 이름이 되는 두 키(주소와 이름)는 거절한다. 하나만 남기면 다른 값이 보이지 않게 사라진다. `update`의 맨 위 키는 그래프의 상태 이름이라 그대로 둔다. 그 밖의 값(상태 객체, Pydantic이나 dataclass 객체)과 그 밖의 모양의 `update`(상태 객체, 값 하나)는 가리지 못하므로 거절한다. 거절하면 오류를 내지 않고, 그 도구 호출의 답으로 결과를 거절했다는 `ToolMessage(status="error")`를 넣는다. 오류를 내면 도구 호출에 답이 없는 채로 턴이 끊기고, 다시 시도해도 같은 이유로 실패하기 때문이다. 지금은 `Command`를 돌려주는 도구가 없다 |
| 실패한 단계의 오류 | 오류 종류 이름만 남긴다 (`PostgresCheckpointer.aput_writes`). LangGraph는 실패한 단계의 오류를 저장하는데, 그 글에는 SSH 오류의 주소처럼 모델이 보지 않은 것이 들어갈 수 있다 |
| 모델의 답 | 가리지 않는다. 모델은 주소를 받은 적이 없다 |

- 모델, 훅, 저장된 대화가 모두 같은 가린 글을 본다 (SEC-04).
- 지난 대화 화면에도 사용자가 쓴 주소 대신 등록 이름이 보인다.
- 모델에 보낼 때 가리는 일(`awrap_model_call`)은 그대로 둔다. 시스템 프롬프트와 요약도 가려야 하기 때문이다.
- 테스트는 진짜 `Redactor`에 가짜 서버 목록을 넣어 쓴다. 저장된 세 테이블 어디에도 주소가 없는지 본다.

## 대화 목록

`ConversationHistory.summaries()`가 모든 대화의 모든 체크포인트를 읽으면 대화가 길어지고 쌓일수록 느려진다. Postgres에서는 이렇게 읽는다.

1. `PostgresCheckpointer.alist_checkpoint_ids()`가 체크포인트의 대화 번호, 번호, 시각만 SQL로 읽는다. 메시지(`checkpoint_blobs`)는 읽지 않는다.
2. 대화마다 가장 늦은 시각을 바뀐 때로 쓴다.
3. 제목은 그 대화의 가장 이른 체크포인트부터 읽어, 제목이 있는 첫 체크포인트에서 얻는다. 첫 턴의 체크포인트라 보통 한두 개만 읽는다. 압축(#51)이 앞 메시지를 지워도 앞 체크포인트는 남아 있어서 제목이 바뀌지 않는다.

웹 테스트가 쓰는 `InMemorySaver`처럼 다른 체크포인터에서는 예전처럼 모두 읽는다.

## 모델을 바꾸거나 서버를 다시 켜도 이어진다

같은 DB와 같은 `thread_id`라면 새 체크포인터로 만든 새 `Assistant`도 이전 대화를 읽는다. 모델을 바꿔도 같다 (MDL-04).

## Windows에서

psycopg는 Windows의 기본 이벤트 루프(`ProactorEventLoop`)에서 비동기로 돌지 않는다. Windows에서는 `SelectorEventLoop`를 써야 한다.

- 명령줄(`vuln-agent`)은 Windows에서 `SelectorEventLoop`로 돈다. 그래서 `vuln-agent web`도 Windows에서 대화를 저장한다.
- 다른 루프로 `Database.checkpointer()`를 열면 "접속하지 못했다" 대신 루프 이름을 말하는 `DatabaseError`를 낸다.
- 테스트는 `asyncio.Runner(loop_factory=asyncio.SelectorEventLoop)`로 돈다.
- Linux는 기본 루프가 이 루프라서 따로 할 일이 없다.

## 대화 기록 (#69)

체크포인트는 대화를 이어 가기 위한 상태이고, 지울 수 있다. 감사용 기록은 따로 `conversations`, `messages`, `tool_calls`, `model_calls`에 쌓는다. 차례가 끝날 때 `ConversationRecorder`가 그 차례에 더해진 것을 한 번에 저장한다.

- **사용자가 있는 차례만 남긴다.**
  - 대화는 한 사용자의 것이고(`conversations.user_id`), 화면에서는 그 사용자만 본다. 관리자도 남의 대화 내용은 화면에서 보지 못한다(WEB-01, 2026-12-20).
  - 웹 서버는 로그인한 사용자의 번호를 `user`로 넘긴다. production에서는 화면이 대화를 만들 때 빈 제목으로 기록을 먼저 남겨 그 사용자의 것으로 하고, 첫 턴이 제목을 정한다([로그인 설계](login.md#사용자별로-나누기)).
  - 로그인 없이 여는 개발 모드(`VULN_AGENT_PRODUCTION=false`)에서는 화면을 연 사람을 첫 관리자로 보고 그 번호를 넘긴다(`Application.page_user()`). 첫 관리자는 승인된 관리자 중 가장 먼저 만든 사람이다(`UserStore.first_admin()`). 관리자가 없으면(`vuln-agent user create-admin` 전) 대화는 체크포인트에 남지만 기록은 남지 않는다. `vuln-agent web`이 켜질 때 그렇게 알린다.
  - 다른 사용자의 대화(`thread_id`)에 온 차례는 섞지 않고 남기지 않는다.
- **무엇을 남기나**
  - 메시지: 사용자의 글(`user`)과 모델의 글(`assistant`). 압축(#51)이 만든 요약은 모델에게 쓴 것이라 남기지 않는다.
  - 첫 차례에 대화를 만들고, 제목은 사용자의 첫 메시지 앞부분(80자)이다.
  - 도구 호출: 그 호출을 요청한 모델 메시지 아래에 인자, 결과, 상태, 시작과 끝 시각, 오류 종류 이름을 남긴다.
    - 시간은 `CallTimingMiddleware`가 잰다.
    - 사용자에게 묻느라 멈춘 도구는 재개할 때 처음부터 다시 돌므로, 재개한 차례에 남는다. 이때 요청한 메시지는 앞 차례에 저장된 마지막 모델 메시지다.
  - 모델 호출: 대화의 호출, 요약(`summarize`), 훅의 호출을 모두 남긴다. 본문은 남기지 않는다.
    - 대화의 호출은 그 호출이 쓴 메시지를 가리킨다.
    - 거부나 오류는 메시지 없이 `refusal`, `error`로 남는다.
- **저장이 실패해도 답은 나간다.**
  - 기록은 기록일 뿐이라 차례를 멈추지 않는다.
  - 로그에는 오류 종류만 남긴다. 오류 문장에 DB 접속 정보가 섞일 수 있어서다.
- **대화를 지우면 기록은 보관만 한다.**
  - 웹에서 대화를 지우면 체크포인트는 지우고, 기록은 `archived_at`만 채운다.
  - 메시지와 호출 기록은 앱 역할이 지울 수 없다.
- 저장소가 저장하기 전에 다시 가린다(SEC-04). 모델의 글도 가린다.

## 아직 하지 않은 것

- **보관 기간:** 기록 테이블(`messages`, `tool_calls`, `model_calls`)은 12개월 둔 뒤 `vuln-agent db upgrade`가 달 단위로 `archive` 스키마로 옮기고, 지우지 않는다. 체크포인트에 남는 대화 원문의 보관 기간은 아직 정하지 않았고, 정하기 전에는 저절로 지우는 코드를 만들지 않는다 (#120).
- **누가 어떤 대화를 보나 (#120):** 자기 대화만 본다(WEB-01, 2026-12-20). `ConversationHistory.summaries()`는 체크포인트의 모든 대화를 돌려주고, 채팅 경로가 그중 그 사용자의 기록(`conversations`)에 있는 것만 남긴다. 개발 모드에서는 나누지 않는다.
- **암호화:** 하지 않는다. 가림이 이미 주소를 빼고, 암호화하면 키를 따로 관리해야 한다.
