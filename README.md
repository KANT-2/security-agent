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

## 구조

`src/agent/` 아래의 모듈이다. 위에 있는 모듈은 아래에 있는 모듈을 쓰지 않는다.

| 모듈 | 하는 일 | 요구사항 |
|---|---|---|
| `models` | 모델 선택 | MDL |
| `notify` | 알림 전송 | OPS-02 |
| `results` | 점검 결과와 `확인 불가` | CHK-04 |
| `servers` | 서버 등록과 승인 | SRV-01, SRV-04 |
| `access` | SSH 접속, 실행할 수 있는 명령의 전체 목록, root 읽기 | SRV-02, SRV-03, SRV-05, SEC-01 |
| `ecosystems` | 배포판과 언어별 버전 비교 | VUL-02, VUL-04 |
| `packages` | 설치된 패키지 수집 | CHK-01, VUL-03 |
| `advisories` | 취약점 자료와 대조 | VUL-01, VUL-02, VUL-04, VUL-05 |
| `probes` | 파일, 서비스, 포트, 웹 응답 조회 | CHK-01, CHK-02 |
| `checks` | 점검과 점검 언어의 인터페이스 | CHK-03 |
| `scan` | 점검 실행, 정기 점검 | VUL-06, OPS-01 |
| `assistant` | LLM 에이전트 | AGT, MDL-04, SEC-04, SEC-06 |
| `application.py`, `cli.py` | 부품 연결, `vuln-agent` 명령 | CHK-05 |

## 빈칸 채우기

모듈을 연결하는 코드는 완성되어 있고, `NotImplementedError`인 곳만 채우면 된다. 지켜야 할 조건은 각 함수의 설명에 있다.

```bash
grep -rn "raise NotImplementedError" src   # 채울 곳
pytest -rs                                 # 건너뛴 테스트 = 아직 만족하지 않은 인수 기준
```

채운 뒤에는 해당 테스트의 본문을 쓰고 `skip`을 지운다. 다음 순서로 채우면 중간에도 실행해 볼 수 있다.

1. `servers`, `access`의 `host_key.py`, `ssh_session.py`, `operating_system.py`, `commands.py`: `vuln-agent server`가 동작한다.
2. `ecosystems`, `packages`, `advisories`, `results`: `vuln-agent scan`이 동작한다.
3. `scan`, `checks/check_store.py`: `vuln-agent scheduled-scan`이 동작한다.
4. `assistant`: `Application.assistant()`로 에이전트를 쓸 수 있다. 대화 화면은 아직 없다.
5. `probes`, `CheckLanguage`: 점검 언어를 설계한 뒤 채운다.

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
