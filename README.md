# agent

등록된 리눅스 서버의 취약점을 찾아 알려 주는 AI 에이전트. LangChain, LangGraph, LangSmith로 만든다.

요구사항은 [docs/requirements](docs/requirements/README.md)에 있다.

## 설치

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt   # 검증된 버전 그대로
pip install -e ".[dev]"
cp .env.example .env                   # 키 입력
```

## 모델

`agent.models.create_model()`에 문자열을 넘겨 고른다. 설정이 끝난 제공사는 `available_providers()`로 얻는다.

| 문자열 | 대상 |
|---|---|
| `anthropic:<ID>`, `openai:<ID>`, `google_genai:<ID>` | 각 제공사 |
| `openai_compatible:<ID>` | `OPENAI_COMPATIBLE_BASE_URL`의 서버 |

제공사를 추가하려면 `src/agent/models/`에 `ModelProvider`를 구현하고 `registry.py`의 `PROVIDERS`에 넣는다.

## 알림 채널

`agent.notify.send_all()`에 채널 이름들을 넘기면 동시에 보낸다. 실패한 채널이 있어도 나머지는 보낸다.

| 이름 | 대상 | 필수 설정 |
|---|---|---|
| `email` | 이메일 (SMTP) | `SMTP_HOST`, `SMTP_FROM`, `SMTP_TO` |
| `slack` | Slack Incoming Webhook | `SLACK_WEBHOOK_URL` |
| `webhook` | `{"title", "body"}` JSON을 받을 주소 | `NOTIFY_WEBHOOK_URL` |
| `console` | 표준 출력 | 없음 |

채널을 추가하려면 `src/agent/notify/`에 `NotificationChannel`을 구현하고 `registry.py`의 `CHANNELS`에 넣는다.

## 확인

```bash
python scripts/check_env.py   # 버전, 모델과 알림 설정, LangSmith 연결
pytest                        # API 키 없이 실행
ruff check .
```

의존성을 바꾼 뒤에는 `pip freeze --exclude-editable > requirements-lock.txt`로 lock을 갱신한다.
