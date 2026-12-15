# security-agent

등록한 리눅스 서버에서 알려진 취약점을 찾아 알려 주는 AI 에이전트입니다. 새 취약점(CVE)이 공개되면 어느 서버가 영향을 받는지 찾고, 영향과 조치 방법을 설명합니다.

> [!NOTE]
> 개발 초기 단계입니다. 모델 연결과 알림 전송은 동작하지만 **서버 점검은 아직 동작하지 않습니다.** 점검 기능은 구조와 연결 코드만 있고 내용을 채우는 중입니다.

## 하는 일

- **취약점 대조:** 서버에 설치된 패키지를 공개 취약점 자료 [OSV](https://osv.dev)와 대조합니다. 악성으로 신고된 패키지도 찾습니다.
- **새 취약점 알림:** 이전 결과와 비교해 새로 나온 것만 이메일, Slack, 웹훅, 콘솔로 알립니다.
- **설정과 외부 점검:** 파일 권한, 서비스 상태, 열린 포트, 웹 응답을 점검합니다.
- **대화:** 자연어로 요청하면 LLM이 점검을 작성하고 결과를 설명합니다.

| 구분 | 취약점 대조 대상 |
|---|---|
| 리눅스 배포판 | Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, SUSE, openSUSE, Alpine |
| 언어별 패키지 | Python, npm |

## 안전 원칙

- **읽기만 합니다.** 대상 서버를 바꾸는 기능이 없습니다. 조치는 안내만 하고 관리자가 직접 합니다.
- **등록한 서버만 점검합니다.** 공격을 시도하거나 비밀번호를 대입하지 않습니다.
- **LLM은 판정하지 않습니다.** 취약 여부는 점검 엔진이 정하므로 같은 상태에서는 같은 결과가 나옵니다.
- **LLM이 작성한 점검은 승인이 필요합니다.** 관리자가 승인한 서버에서만 실행됩니다.
- **모르면 모른다고 합니다.** 확인하지 못한 항목은 안전하다고 하지 않고 이유와 함께 `unknown`으로 보고합니다.
- **서버 주소와 파일 내용은 모델로 보내지 않습니다.**

관리 권한이 있는 서버에만 사용하세요.

## 동작 방식

```mermaid
flowchart LR
    user([사용자]) --> assistant[에이전트<br/>LLM]
    assistant --> scanner[점검 엔진]
    timer([정기 실행]) --> scanner
    osv[(OSV<br/>취약점 자료)] --> scanner
    scanner -- "SSH, 읽기만" --> servers[등록된 서버]
    scanner -- "새 취약점" --> notify[이메일, Slack,<br/>웹훅, 콘솔]
```

취약점 자료는 에이전트가 있는 컴퓨터로 내려받아 대조합니다. 서버의 패키지 목록을 OSV로 보내지 않습니다. 정기 실행에는 LLM을 쓰지 않으므로 모델 비용이 들지 않습니다.

## 설치

Python 3.11 이상이 필요합니다.

```bash
git clone https://github.com/KANT-2/security-agent.git
cd security-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt
pip install -e ".[dev]"
cp .env.example .env
chmod 600 .env
```

`.env`에서 쓸 항목만 채운 뒤 설정을 확인합니다.

```bash
python scripts/check_env.py
```

## 설정

| 항목 | 용도 |
|---|---|
| `VULN_AGENT_DATA_DIR` | 서버 목록, 승인, 결과를 저장할 폴더의 절대 경로.|
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY` | 쓸 모델의 API 키 |
| `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY` | vLLM, Ollama 같은 OpenAI API 호환 서버 |
| `SMTP_*` | 이메일 알림. 암호화된 연결만 지원합니다. |
| `SLACK_WEBHOOK_URL`, `NOTIFY_WEBHOOK_URL` | Slack과 웹훅 알림 |
| `LANGSMITH_*` | 실행 기록. 기본으로 꺼져 있고, 켜도 입력과 출력은 가립니다. |

## 사용법

### 서버 점검

`vuln-agent` 명령의 사용 방법입니다. 점검 기능을 채우는 중이라 지금은 `NotImplementedError`가 납니다.

```bash
# 서버 등록. 호스트 키 지문을 확인한 뒤 저장합니다.
vuln-agent server add web1 192.0.2.10 --user scan --key ~/.ssh/scan

# 점검. 이름을 생략하면 모든 서버를 점검합니다.
vuln-agent scan web1

# LLM이 작성한 점검을 이 서버에서 실행하도록 승인하거나 취소합니다.
vuln-agent server approve web1
vuln-agent server revoke web1

# 모든 서버를 점검하고 새로 나온 것만 알립니다. cron 같은 타이머로 실행합니다.
vuln-agent scheduled-scan --notify email --notify slack
```

## 개발

```bash
pytest          # API 키와 인터넷 없이 실행됩니다.
ruff check .
ruff format .
```

의존성을 바꾼 뒤에는 `pip freeze --exclude-editable > requirements-lock.txt`로 잠금 파일을 갱신합니다.

### 구조

`src/agent/` 아래의 모듈입니다. 표에서 위에 있는 모듈은 아래에 있는 모듈을 쓰지 않습니다.

| 모듈 | 하는 일 |
|---|---|
| `models` | 모델 선택 |
| `notify` | 알림 전송 |
| `results` | 점검 결과의 형식 |
| `servers` | 서버 등록과 승인 |
| `access` | SSH 접속, 서버에서 실행할 수 있는 명령의 전체 목록 |
| `ecosystems` | 배포판과 언어별 버전 비교 |
| `packages` | 설치된 패키지 수집 |
| `advisories` | 취약점 자료와 대조 |
| `probes` | 파일, 서비스, 포트, 웹 응답 조회 |
| `checks` | 점검과 점검 언어의 인터페이스 |
| `scan` | 점검 실행, 정기 점검 |
| `assistant` | LLM 에이전트 |
| `application.py`, `cli.py` | 부품 연결, `vuln-agent` 명령 |

모델 제공사, 알림 채널, 패키지 수집기, 조회 기능은 각 모듈의 인터페이스를 구현하고 `registry.py`에 등록하면 추가됩니다.

### 빈칸 채우기

`NotImplementedError`인 곳을 채우면 됩니다. 지켜야 할 조건은 각 함수의 설명에 요구사항 번호와 함께 있습니다.

```bash
grep -rn "raise NotImplementedError" src   # 채울 곳
pytest -rs                                 # 건너뛴 테스트 = 아직 만족하지 않은 인수 기준
```

채운 뒤에는 같은 번호의 테스트 본문을 쓰고 `skip`을 지웁니다. 다음 순서로 채우면 중간에도 실행해 볼 수 있습니다.

1. `servers`, `access`: `vuln-agent server`
2. `ecosystems`, `packages`, `advisories`, `results`: `vuln-agent scan`
3. `scan`, `checks/check_store.py`: `vuln-agent scheduled-scan`
4. `assistant`: 에이전트. 대화 화면은 아직 없습니다.
5. `probes`, `CheckLanguage`: 점검 언어를 설계한 뒤에 채웁니다.

### 문서

- [요구사항](docs/requirements/README.md): 무엇을 왜 만드는지, 정해진 것과 정해지지 않은 것
- [스냅숏 설계](docs/design/snapshot.md): 앞으로 바꿀 구조. 코드에는 아직 반영하지 않았습니다.
- [AGENTS.md](AGENTS.md): 코드 규칙과 코딩 에이전트용 안내
