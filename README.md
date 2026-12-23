# security-agent

등록한 리눅스 서버에서 알려진 취약점을 찾아 알려 주는 AI 에이전트입니다. 새 취약점(CVE)이 공개되면 어느 서버가 영향을 받는지 찾고, 왜 취약한지와 고치는 방법을 보여 주며, 관리자가 승인한 명령으로 고칩니다.

> [!NOTE]
> 서버 등록, 배포판 패키지와 Python, npm, Ruby, PHP, .NET, Go, Rust, Java 라이브러리의 취약점 대조(`vuln-agent scan`), 웹 화면과 로그인, 대화로 점검 작성, 알림, 관리자가 승인한 명령으로 조치하기까지 동작합니다. 정기 점검은 `vuln-agent web`이 3시간마다 돌립니다. 컨테이너 안은 관리자가 sudo 규칙을 넣고 허락한 서버에서, 실행 중인 컨테이너의 Debian, Ubuntu, Alpine 패키지를 점검합니다. 설정은 사실 목록에 있는 것(파일 권한, 서비스, 포트, sshd, 커널, Samba, nginx, BIND, Tomcat)만 읽습니다. 점검하지 못하는 소프트웨어는 보고서의 "Not checked" 목록에 보입니다. 아직 하지 않는 일은 [요구사항 목록](docs/requirements/README.md#다음에-할-일)에 있습니다.

## 하는 일

- **취약점 대조:** 서버에 설치된 패키지를 공개 취약점 자료 [OSV](https://osv.dev)와 대조합니다. 악성으로 신고된 패키지도 찾습니다.
- **새 취약점 알림:** 이전 결과와 비교해 새로 나온 것만 이메일, Slack, 웹훅, 콘솔로 알립니다.
- **설정과 외부 점검:** 파일 권한, 서비스 상태, 열린 포트, 웹 응답을 점검합니다.
- **무엇부터 고칠지:** 현황 화면이 모든 서버의 취약점을 패키지로 묶어, 실제 공격에 쓰이는 것과 심각한 것부터 보입니다. 취약점마다 왜 취약한지를 취약점 자료의 설명으로 보입니다.
- **조치:** 고치는 명령을 작업 지시서로 만들고, 관리자가 하나씩 승인한 명령만 서버에서 실행합니다. 관리자가 직접 쓰는 셸도 화면에서 엽니다.
- **대화:** 자연어로 요청하면 LLM이 점검을 작성하고, 결과를 설명하고, 고치는 명령을 제안합니다.

| 구분 | 취약점 대조 대상 |
|---|---|
| 리눅스 배포판 | Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, SUSE, openSUSE, Alpine |
| 언어별 패키지 | Python, npm, Ruby(RubyGems), PHP(Composer), .NET(NuGet), Go와 Rust(실행 파일에 적힌 목록), Java(Maven: jar, war, ear와 그 안의 jar) |

## 안전 원칙

- **점검은 읽기만 합니다.** 점검과 정기 실행, 점검 대화에는 대상 서버를 바꾸는 기능이 없습니다.
- **바꾸는 명령은 관리자가 승인합니다.** 조치 모드에서 명령마다 전체를 보고 승인하며, 승인한 그대로 한 번만, 점검 계정과 따로 둔 작업 계정으로 실행합니다. 모델은 제안만 하고 승인하거나 실행하지 못합니다.
- **등록한 서버만 점검합니다.** 공격을 시도하거나 비밀번호를 대입하지 않습니다.
- **LLM은 판정하지 않습니다.** 취약 여부는 점검 엔진이 정하므로 같은 상태에서는 같은 결과가 나옵니다.
- **점검은 서버에 접속하지 않습니다.** 서버에서는 정해진 항목만 읽어 스냅숏으로 남기고, 점검은 스냅숏으로 판정합니다. 서버에는 아무것도 설치하지 않습니다.
- **LLM이 작성한 점검은 활성화가 필요합니다.** 관리자가 활성화한 범위의 서버에서만 정기 점검과 알림에 들어갑니다.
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
    scanner -- "SSH, 정해진 항목만 읽기" --> servers[등록된 서버]
    scanner <--> snapshots[(스냅숏)]
    scanner -- "새 취약점" --> notify[웹 화면, 이메일,<br/>Slack, 웹훅, 콘솔]
    assistant -- "명령 제안" --> admin([관리자 승인])
    admin -- "SSH, 승인한 명령만 한 번" --> servers
```

취약점 자료는 에이전트가 있는 컴퓨터로 내려받아 대조합니다. 서버의 패키지 목록을 OSV로 보내지 않습니다. 판정은 저장해 둔 스냅숏으로 하므로, 새 취약점 자료가 나오면 서버에 다시 접속하지 않고 영향받는 서버를 찾습니다. 정기 실행에는 LLM을 쓰지 않으므로 모델 비용이 들지 않습니다.

## 설치

Python 3.11 이상과 PostgreSQL 14 이상이 필요합니다. 웹 서버와 정기 점검이 같은 DB를 씁니다.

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

설정 점검을 판정하는 해석기는 Lean 4로 쓰여 있어서 한 번 빌드합니다. [elan](https://github.com/leanprover/elan)을 설치하면 정해진 버전의 Lean을 받아 옵니다(약 3GB). 빌드하면서 증명도 함께 확인합니다.

```bash
cd check-language && lake build && cd ..
```

에이전트를 돌릴 컴퓨터에는 Lean이 없어도 됩니다. 만들어진 실행 파일 `check-language/.lake/build/bin/check-language` 하나를 같은 위치에 복사하면 됩니다(리눅스 x86-64에서 빌드한 것은 같은 종류의 컴퓨터에서만 돕니다. Windows는 지원하지 않습니다). 해석기가 없으면 설정 점검만 `unknown`이 되고 취약점 대조는 그대로 동작합니다.

Postgres에 테이블을 소유할 역할과 에이전트가 쓸 역할을 따로 만듭니다. 에이전트의 역할은 테이블을 소유하지 않으므로, 기록 테이블의 행을 고치거나 지울 수 없습니다.

```sql
CREATE ROLE vuln_agent_owner LOGIN PASSWORD '...';
CREATE ROLE vuln_agent_app LOGIN PASSWORD '...';
CREATE DATABASE vuln_agent OWNER vuln_agent_owner;
\c vuln_agent
ALTER SCHEMA public OWNER TO vuln_agent_owner;
```

`.env`에서 쓸 항목만 채운 뒤 설정을 확인하고 테이블을 만듭니다.

```bash
python scripts/check_env.py
vuln-agent db upgrade
```

`vuln-agent db upgrade`는 다음 두 달 치 월 파티션도 만들고, 12개월이 지난 달의 파티션을 떼어 `archive` 스키마로 옮깁니다. 등록된 서버의 마지막 스냅숏이 든 달은 옮기지 않아서, 오래 점검하지 않은 서버도 새 취약점 자료로 다시 판정할 수 있습니다. 정기 점검 전에도 실행되게 타이머에 함께 넣습니다.

옮긴 파티션은 지우지 않으며, 에이전트의 역할은 `archive` 스키마를 읽을 수 없습니다. 테이블을 소유한 역할로 백업하고, 백업한 테이블은 필요할 때 지웁니다.

```bash
pg_dump -d "$DATABASE_OWNER_URL" --schema=archive -Fc -f archive.dump
```

웹 화면을 빌드하고(Node.js 22.12 이상), 첫 관리자를 만든 뒤 웹 서버를 켭니다.

```bash
cd frontend && npm ci && npm run build && cd ..
vuln-agent user create-admin admin
vuln-agent web
```

`http://127.0.0.1:8000`을 열어 "설정 코드가 있어요"에 명령이 출력한 설정 코드를 넣습니다. 로그인하면 **서버**에서 점검할 서버를 등록합니다([대상 서버 준비](#대상-서버-준비)). 웹 서버가 켜져 있으면 정기 점검도 저절로 돕니다.

### 업데이트

```bash
git pull
source .venv/bin/activate
pip install -r requirements-lock.txt && pip install -e .
vuln-agent db upgrade
cd frontend && npm ci && npm run build && cd ..
```

점검 언어가 바뀌었으면 `check-language`도 다시 빌드합니다. 그 뒤 웹 서버를 다시 켭니다.

## 설정

| 항목 | 용도 |
|---|---|
| `VULN_AGENT_DATA_DIR` | 취약점 자료처럼 DB에 두지 않는 파일을 저장할 폴더의 절대 경로 |
| `DATABASE_URL` | 에이전트와 웹 서버가 쓰는 역할(`vuln_agent_app`)의 접속 정보 |
| `DATABASE_OWNER_URL` | 마이그레이션에만 쓰는, 테이블을 소유한 역할의 접속 정보 |
| `DATABASE_APP_ROLE` | `DATABASE_URL`의 역할 이름. 기본값 `vuln_agent_app` |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_API_KEY` | 쓸 모델의 API 키 |
| `OPENAI_REASONING_SUMMARY` | `true`면 대화에서 답을 기다리는 동안 OpenAI 모델의 생각 요약을 보입니다. 조직 인증 전에는 OpenAI가 이 요청을 거부할 수 있어 기본은 꺼져 있습니다. Anthropic과 Google 모델은 설정 없이 보입니다. |
| `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY` | vLLM, Ollama 같은 OpenAI API 호환 서버 |
| `OPENAI_COMPATIBLE_REASONING_EFFORT` | 호환 서버가 `reasoning_effort`를 지원하면 `true`. 비우면 추론 강도를 보내지 않습니다. |
| `OPENAI_COMPATIBLE_MODELS` | 호환 서버에서 웹 화면에 보일 모델. 쉼표로 나눕니다. |
| `VULN_AGENT_TASK_MODEL` | 대화 밖의 간단한 작업에 쓸 모델. `<provider>:<model ID>` 형식입니다. 비우면 작업이 모델을 부르지 않습니다. |
| `VULN_AGENT_PRODUCTION` | 웹 화면에 로그인이 필요한지. 비우거나 `true`면 필요합니다. `false`는 이 컴퓨터에서 개발할 때만 씁니다: 로그인 없이 열리고 화면을 연 사람이 첫 관리자로 일합니다. |
| `VULN_AGENT_SCAN_NOTIFY` | 정기 점검의 결과를 함께 알릴 채널. 쉼표로 나눕니다(예: `email,slack`). 비우면 결과를 채팅의 기본 대화에만 올립니다. 채널이 없고, 승인된 사용자가 모두 웹 화면의 **설정**에서 결과 받기를 껐으면(또는 사용자가 없으면) 결과를 들을 사람이 없으므로 점검하지 않습니다. |
| `VULN_AGENT_SCAN_HOURS` | 정기 점검 사이의 시간. 비우면 3시간입니다. |
| `VULN_AGENT_SUMMARY_TOKENS` | 기본 대화에 올리는 정기 점검 결과의 모델 요약이 쓸 수 있는 토큰. 넘을 것 같으면 요약 없이 올립니다. 비우면 20,000입니다. |
| `VULN_AGENT_TASK_TIMEOUT` | 작업의 모델 호출 한 번을 기다릴 초. 비우면 제공자 기본값을 쓰며, 그 기본값은 최대 10분입니다. 제공자의 재시도는 그대로입니다. |
| `VULN_AGENT_NEW_SINCE` | 새 취약점으로 보는 기준일(`YYYY-MM-DD`). 이 날 뒤에 공개된 취약점과 CISA KEV 목록에 든 취약점을 분류하고, 필요하면 점검을 초안으로 씁니다. 이 값과 `VULN_AGENT_TASK_MODEL`을 모두 정하면 웹 서버가 저절로 돌립니다. 비우면 `vuln-agent classify`도 돌지 않습니다. |
| `VULN_AGENT_CLASSIFY_LIMIT` | 한 번에 분류하는 취약점 수. 비우면 20입니다. 나머지는 다음 실행에 묻습니다. |
| `VULN_AGENT_CLASSIFY_HOURS` | 저절로 도는 분류와 점검 작성 사이의 시간. 비우면 24시간입니다. |
| `VULN_AGENT_CHECK_LIMIT` | 한 번에 쓰는 점검 수. 비우면 5입니다. 나머지는 다음 실행에 씁니다. |
| `VULN_AGENT_CLASSIFY_TOKENS` | 한 번의 분류와 점검 작성이 쓸 수 있는 토큰. 넘으면 하던 것만 마치고 나머지는 다음 실행으로 넘깁니다. 비우면 300,000입니다. |
| `SMTP_*` | 이메일 알림. 암호화된 연결만 지원합니다. |
| `SLACK_WEBHOOK_URL`, `NOTIFY_WEBHOOK_URL` | Slack과 웹훅 알림 |
| `LANGSMITH_*` | 실행 기록. 기본으로 꺼져 있고, 켜도 입력과 출력은 가립니다. |

웹 서버는 시작할 때와 이후 5분마다 OpenAI의 모델 목록을 조회합니다. 화면은 처음 불러올 때와 모델 선택창을 열 때 서버에 저장된 결과를 받아 등록된 모델 중 목록에 없는 항목을 비활성화합니다. 다른 모델로 자동 전환하지 않습니다. 일시적인 조회 실패 시 직전 결과를 유지하며, 첫 조회가 실패하면 확인될 때까지 선택할 수 없습니다. 목록에 있더라도 결제 상태나 호출 한도에 따라 실제 요청은 실패할 수 있습니다.

## 사용법

### 서버 점검

`vuln-agent` 명령의 사용 방법입니다.

```bash
# 서버 등록. 호스트 키 지문을 확인한 뒤 저장하고, 바로 접속 시험을 합니다.
# 모든 서버에 적용한 점검이 있으면 이 서버에도 적용할지 하나씩 묻습니다.
# 명령줄에서는 이미 있는 키의 위치를 줍니다. 웹 화면에서는 에이전트가 키를 만듭니다.
vuln-agent server add web1 192.0.2.10 --user scan --key ~/.ssh/scan

# 접속 시험. 등록한 키로 로그인해 운영체제를 읽습니다.
vuln-agent server test web1

# 점검. 스냅숏을 새로 수집해 판정합니다. 이름을 생략하면 모든 서버를 점검합니다.
# 설치된 배포판 패키지와 Python, npm, Ruby, PHP, .NET, Go, Rust, Java 라이브러리를 OSV 자료와 대조합니다. 배포판 지원: Debian,
# Ubuntu, RHEL, Rocky Linux, AlmaLinux, SLES, openSUSE, Alpine. 배포판 밖 저장소의 패키지,
# /opt와 /usr/local의 프로그램은 버전을 아는 것(nginx, Tomcat, Node.js 등)만 NVD와 대조하고
# 나머지는 "Not checked"에 보입니다. 컨테이너는 sudo 규칙과 허락이 있어야 대조합니다.
vuln-agent scan web1

# 취약점이 어느 서버에 영향을 주는지, 서버마다 무엇이 필요한지 봅니다. 저장된 결과만 읽습니다.
vuln-agent impact CVE-2024-6387

# 고치는 작업 지시서를 출력합니다. 에이전트는 아무것도 실행하지 않고, 관리자가 검토해 실행합니다.
# 서버를 생략하면 영향받는 모든 서버의 지시서가 나옵니다. --explain은 VULN_AGENT_TASK_MODEL의
# 모델이 쓴 설명을 명령과 따로 붙입니다. VULN_AGENT_UPGRADE_TEST_RUNTIME을 docker나 podman으로
# 두면 고친 버전으로의 업그레이드를 컨테이너에서 미리 모의 실행합니다.
vuln-agent runbook CVE-2024-6387 web1

# LLM이 작성한 점검을 활성화합니다. 모든 서버에 적용하거나, 한 서버에만 적용하거나, 넘깁니다.
# 먼저 서버 하나 이상에서 돌려 판정을 봐야 합니다. 마지막 수집 결과로 판정하고 접속하지 않습니다.
vuln-agent check list
vuln-agent check show ports 2
vuln-agent check try ports 2 --server web1
vuln-agent check activate ports 2 --all
vuln-agent check activate ports 2 --server web1
vuln-agent check dismiss ports 2

# LLM이 제안한 수집 항목을 받아들이거나 거절합니다.
vuln-agent fact list
vuln-agent fact accept rsync.running
# sshd 설정은 root로만 읽으므로 --root를 붙입니다. 빼면 거부합니다. 받아들인 항목은 바꾸거나 지울 수 없습니다.
vuln-agent fact accept sshd.log_level --root
vuln-agent fact reject NAME

# 정기 점검을 지금 한 번 돌립니다. 평소에는 vuln-agent web이 VULN_AGENT_SCAN_HOURS마다 돌립니다.
# 수집한 뒤 바뀌었을 수 있는 서버만 다시 수집하고, 새로 나온 것만 채팅의 기본 대화에 올립니다.
vuln-agent scheduled-scan
# 이메일과 Slack으로도 알립니다.
vuln-agent scheduled-scan --notify email --notify slack

# 서버에 접속하지 않고, 새 취약점 자료로 저장된 스냅숏만 다시 판정합니다.
vuln-agent scheduled-scan --notify email --advisories-only

# OSV에 없는 소프트웨어를 대조할 NVD 자료를 받습니다. 점검도 필요할 때 받습니다 (#108).
vuln-agent nvd update

# 새 취약점마다 점검을 더 써야 하는지 VULN_AGENT_TASK_MODEL에 묻고, 필요한 점검을 초안으로 씁니다
# (AGT-05). 웹 서버가 하루에 한 번 저절로 돌리며, 기다리지 않고 바로 돌릴 때 씁니다.
# 취약점 자료와 CISA KEV 목록을 받고, 저장된 스냅숏을 접속 없이 다시 판정한 뒤,
# VULN_AGENT_NEW_SINCE 뒤에 공개된 것과 KEV에 든 것만 묻습니다.
# 결과는 결과를 받는 사용자 모두의 기본 대화에 올리고 명령의 출력에도 찍습니다.
vuln-agent classify
# 이메일로도 알립니다.
vuln-agent classify --notify email
```

분류의 결과 메시지는 코드가 씁니다. 모델은 묻는 취약점마다 한 번 부르고, 결과를 받는 사람이 몇 명이든 같은 메시지를 올립니다. 모델이 없으면 묻지 않고 그렇다고 알리며, 서버에서 찾은 취약점은 코드가 "대조로 충분"으로 분류합니다. 모델을 설정하면 그 취약점들을 모델에 다시 묻습니다. 관리자는 웹 화면의 **새 취약점 검토**에서 분류 상태와 모델에 물은 시도를 보고 답을 정하거나 다시 묻게 합니다(API는 `/api/classifications`). 정기 점검은 분류를 하지 않으므로 모델 없이 끝까지 돕니다.

자동으로 쓴 점검은 `auto-CVE-2026-1`처럼 취약점 번호로 된 이름의 초안입니다. 관리자가 서버에서 한 번 돌려 보고 활성화하기 전에는 판정에 쓰이지 않습니다. 웹 화면의 **점검 규칙**에서 내용과 판정을 보고 정합니다. 적용 중인 점검을 서버마다 끄거나 다른 서버에 더 적용하는 것도 여기서 합니다. `vuln-agent check`로도 할 수 있습니다. 수집하지 않는 사실이 필요한 점검은 쓰지 않고 수집 항목을 제안하며, `vuln-agent fact accept NAME`으로 받아들이면 다음 실행에서 씁니다.

지금 고칠 수 없거나 받아들이기로 한 결과는 관리자가 웹 화면에서 서버의 결과 옆 **무시**를 눌러 이유와 기간(최대 90일)을 정해 무시합니다. 여러 서버에서 한 번에 정하거나 취소하는 곳은 **무시한 결과**입니다. 무시한 결과는 알리지 않지만, 판정과 기록은 바뀌지 않습니다. 기간이 끝나거나 무시를 취소한 뒤에도 문제가 남아 있으면 다음 정기 점검에서 한 번 다시 알립니다.

정기 점검은 수집한 뒤 서버가 바뀌었을 수 있을 때만 다시 수집합니다. 셸 접속(로그인 기록과 sshd 인증 기록), 패키지 데이터베이스 변경, 재부팅이 그 표시입니다. 사실 목록에 새 항목이 생긴 뒤 첫 정기 점검에서도 한 번 다시 수집합니다. sshd 인증 기록은 sudo 규칙으로 journal에서 root로 읽으므로, 규칙이나 journal이 없거나 **계속** 허락하지 않은 서버는 정기 점검마다 다시 수집합니다. 확인하지 못한 것은 바뀌지 않은 것으로 보지 않습니다.

root로 읽을 때는 서버에 프로그램을 두지 않고 sudo 규칙만 둡니다. 웹 화면에서 서버의 **서버 설정**에 있는 **sudo 규칙**을 펼치거나 `vuln-agent sudo-rules NAME`으로 규칙을 받아, 검토한 뒤 서버에서 root로 `visudo -f /etc/sudoers.d/vuln-agent-read`를 실행해 넣습니다. 규칙마다 프로그램(`/usr/sbin/sshd -T`, `/usr/bin/journalctl`, 컨테이너 저장소마다 `/usr/bin/grep`, 라이브러리 탐색 위치마다 `/usr/bin/find`, `docker ps`, `podman ps`, 파일마다 `/usr/bin/stat`)과 인자를 모두 정해 두어, 그 명령 말고는 root로 실행할 수 없습니다. 서버의 파일 내용은 root로 읽지 않고, 컨테이너 안에서는 패키지 이름과 버전 줄만 읽습니다. 사실 목록의 파일이나 라이브러리 탐색 위치가 바뀌면 규칙도 바뀌므로 다시 넣습니다. 같은 화면에서 정기 점검이 sshd 인증 기록을 읽을지, 점검이 sshd 설정과 컨테이너 안의 패키지를 읽을지, 점검 계정이 읽지 못하는 폴더에서 라이브러리 이름을 찾을지 정합니다. 이전의 읽기 도우미를 설치한 서버는 규칙을 같은 파일에 넣으면 도우미의 sudo 규칙이 사라지고, 남은 `/usr/local/libexec/vuln-agent-read`와 `/etc/vuln-agent/read-allow`는 지워도 됩니다.

처음 `vuln-agent db upgrade`를 하면 첫 사실 목록 40개가 들어갑니다. 중요 파일(`/etc/passwd`, `/etc/shadow`, `/etc/sudoers` 등)의 소유자·그룹·권한, telnet·FTP·r 계열·rpcbind·NFS 포트와 SSH 배너, vsftpd·rpcbind·nfs-server·snmpd의 실행 여부, sshd 설정 다섯 가지입니다. 파일 내용은 읽지 않고, sshd 설정만 root로 읽습니다. 알려진 취약점의 점검에 쓸 12개도 함께 들어갑니다. sshd의 `LoginGraceTime`과 암호·MAC 목록, pkexec, cups-browsed, `/etc/hosts.equiv`의 권한, 커널 설정과 모듈이고, 커널은 root 없이 읽습니다. Samba와 nginx의 설정 7개, BIND의 설정 1개, Tomcat의 설정 2개도 들어갑니다. Samba는 `testparm`으로, BIND는 `named-checkconf`로, nginx와 Tomcat은 `/etc/nginx`, `/etc/tomcat*`의 설정 파일과 Tomcat 앱의 `web.xml`로 root 없이 읽고, 파일 내용은 남기지 않습니다. 점검 계정이 읽지 못하는 설정은 확인 불가로 남습니다.

점검할 때마다 서버에 나온 배포판 버전과 언어별 패키지의 [OSV](https://osv.dev) 자료를 데이터 폴더의 `advisories.db`로 받습니다. 처음에는 압축본 전체를 받고(Debian 92MB, Ubuntu 약 960MB, npm 224MB), 그 뒤로는 바뀐 레코드만 받습니다. OSV에는 생태계 이름과 레코드 id만 보내고, 서버나 패키지 정보는 보내지 않습니다.

OSV에 없는 소프트웨어는 [NVD](https://nvd.nist.gov)의 기록으로 대조합니다. 배포판 밖 저장소에서 설치한 nginx, PostgreSQL, MariaDB, MySQL, Redis, Docker Engine, containerd 중 검토한 저장소의 것만 대조하고, 나머지는 "Not checked"에 남습니다. 기록은 데이터 폴더의 `nvd.db`로 받고, 대조할 패키지가 있는 서버를 점검할 때 받습니다. 처음에는 연도별 파일을 모두 받고(압축으로 약 266MB), 그 뒤로는 최근 8일의 변경 파일만 받습니다. 계정이나 API 키는 필요 없고, 요청에는 파일 이름만 들어갑니다.

> This product uses data from the NVD but is not endorsed or certified by the NVD.

### 대상 서버 준비

서버마다 점검 전용 계정과 키 하나만 둡니다. 서버에는 아무것도 설치하지 않습니다 (SRV-03).

1. 서버에 sudo 권한이 없는 일반 계정을 만듭니다. 예: `useradd --create-home scan`
2. 웹 화면의 **서버**에서 등록합니다. 보이는 지문을 서버에서 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`가 출력하는 값과 비교한 뒤 저장합니다.
3. 저장하면 에이전트가 이 서버에 쓸 ed25519 키를 만들고, 공개키 한 줄과 그 줄을 점검 계정의 `~/.ssh/authorized_keys`에 넣는 명령을 보여 줍니다. 서버에서 그 명령을 실행합니다. 줄 앞의 `restrict`가 포워딩과 터미널 할당을 막습니다. 개인키는 에이전트가 실행되는 서버의 데이터 폴더(`keys/`)에만 있고 브라우저로 오지 않습니다.
4. **접속 시험**을 누릅니다.

명령줄(`vuln-agent server add --key`)에서는 이미 있는 키의 위치를 줍니다. 이미 배포한 키를 쓰거나, ed25519를 모르는 오래된 OpenSSH(6.5 미만)에 RSA 키를 쓸 때입니다. 키는 에이전트가 실행되는 서버에 암호 없이 두고(에이전트는 키의 암호를 입력할 수 없습니다), 소유자만 읽을 수 있어야 합니다(`chmod 600`). 다른 사용자가 읽을 수 있으면 등록을 거부합니다. 이 키는 등록을 지워도 지우지 않습니다.

접속할 때는 저장한 호스트 키와 등록한 키만 씁니다. 비밀번호, ssh-agent, `~/.ssh/config`는 쓰지 않습니다. 접속은 10초, 운영체제 읽기는 10초 안에 끝나지 않으면 `확인 불가 (시간 초과)`로 보고합니다.

점검 계정은 일반 계정이므로 다른 사용자의 홈처럼 읽을 수 없는 디렉터리가 있습니다. 라이브러리 탐색은 그런 디렉터리를 `확인 불가 (permission denied)`로 보여 주고, 점검 계정이 읽을 수 없어 그 안의 라이브러리를 점검하지 못했다는 이유를 함께 적습니다. 그래서 취약점이 없어도 서버 상태가 `확인 불가`일 수 있습니다. 탐색은 `nice`, `ionice`로 낮은 우선순위로 돌고 5분에 끊기며, 그때까지 못 본 위치도 `확인 불가`로 보입니다.

Java 라이브러리는 jar, war, ear 파일의 이름 목록과 그 안의 `pom.properties`를 서버의 `unzip`으로 읽어서 찾습니다. 압축은 풀지 않습니다. 서버에 `unzip`이 없으면 Java 파일이 몇 개인지와 함께 `확인 불가`로 보이니, 점검하려면 `unzip` 패키지를 설치하세요. Spring Boot jar 안에 든 jar의 groupId는 그 jar에 적힌 것을 씁니다. 적혀 있지 않으면 OSV 자료에서 같은 artifactId를 찾아 대조하고, 후보가 여럿이면 후보 이름과 함께 `확인 불가`로 보입니다.

### 조치할 서버 준비

점검만 한다면 필요 없습니다. 화면에서 명령을 실행해 고치려면 서버마다 작업 계정을 하나 더 둡니다([조치 모드 설계](docs/design/remediation-mode.md#작업-계정)).

1. 서버에 점검 계정과 다른 일반 계정을 만듭니다. 예: `useradd --create-home fixer`
2. 웹 화면에서 서버의 **서버 설정**을 열고 **작업 계정**에 계정 이름과 키를 잠글 암호를 넣습니다. 암호는 저장하지 않으며, 조치할 때마다 넣어 키를 엽니다.
3. 화면에 나온 명령으로 공개키를 서버에 넣습니다.
4. 업그레이드와 재시작에는 비밀번호 없는 sudo가 필요합니다. 화면에 나온 sudo 명령을 서버에서 한 번 실행합니다. 이 계정에 root와 같은 권한을 주므로, 필요하면 `/etc/sudoers.d/vuln-agent-work`에서 허용할 명령을 줄입니다.

그다음 서버의 **결과**에서 패키지의 **고치기**를 누르거나 **대화로 고치기**를 엽니다.

### 사용자

웹 화면은 관리자가 승인한 사용자만 씁니다. 로그인에는 비밀번호와 인증 앱(Google Authenticator 같은 TOTP 앱)의 코드가 둘 다 필요합니다([로그인 설계](docs/design/login.md)).

- **첫 관리자:** 명령줄에서 만듭니다. 그러면 24시간 동안 한 번 쓰는 설정 코드가 나옵니다. 웹 화면의 "설정 코드가 있어요"(`#/set-up`)에서 이 코드로 비밀번호를 정하고, 화면의 QR 코드를 인증 앱으로 찍습니다.
- **다른 사용자:** 웹 화면에서 가입하고 관리자가 **사용자** 화면에서 승인합니다. 가입할 때 받은 복구 코드 10개는 휴대폰을 잃었을 때 인증 코드 대신 하나씩 씁니다. 화면에서 복사하거나 txt 파일로 받아 둡니다. 로그인할 때 받아 둔 코드를 통째로 붙여 넣으면 쓰지 않은 하나만 씁니다.
- **잃었을 때:** 비밀번호를 잊었거나 복구 코드까지 잃은 사용자에게는 관리자가 **사용자** 화면에서 설정 코드를 만들어 전합니다. 관리자가 혼자인데 잠기면 명령줄로 만듭니다. 이 변경 전에 만든 사용자도 설정 코드로 처음 정합니다.
- **할 수 있는 일:** 각 사용자는 자기 대화와 설정만 봅니다. 서버, 점검 활성화, root 허용, 결과 무시, 사용자 관리는 관리자만 합니다. 정기 점검 결과는 승인된 사용자 모두의 기본 대화에 올라가고, 각자 **설정**에서 끌 수 있습니다.
- **접속:** 웹 서버는 `127.0.0.1`에서만 듣습니다. 다른 사람은 HTTPS를 맡는 앞단 프록시로 들어옵니다(`--allow-host`로 프록시의 이름을 더합니다). 로그인 쿠키는 HTTPS로만 보냅니다.
- **백업:** 인증 앱의 비밀은 데이터 폴더의 `otp.key`로 봉인해 DB에 둡니다. 데이터 폴더를 DB와 함께 백업하세요. 이 파일을 잃으면 모든 사용자가 설정 코드로 다시 정해야 합니다.

`VULN_AGENT_PRODUCTION=false`로 켜면 개발 모드입니다. 로그인 없이 열리고 화면을 연 사람을 첫 관리자로 봅니다. 대화의 기록과 답변 설정도 첫 관리자의 것으로 남고, 첫 관리자가 없으면 남지 않습니다. 켤 때와 화면에서 개발 모드라고 알립니다. 다른 사람이 닿는 곳에서는 쓰지 마세요.

```bash
vuln-agent user create-admin admin   # 관리자가 아직 없을 때만 됩니다. 설정 코드를 출력합니다.
vuln-agent user setup-code admin     # 잠긴 사용자에게 줄 새 설정 코드. 이전 코드는 통하지 않습니다.
vuln-agent user list
```

## 개발

```bash
pytest          # API 키와 인터넷 없이 실행됩니다. DB 테스트에는 Postgres가 필요합니다.
ruff check .
ruff format .
```

의존성을 바꾼 뒤에는 `pip freeze --exclude-editable > requirements-lock.txt`로 잠금 파일을 갱신합니다.

DB 테스트는 `TEST_DATABASE_URL`(역할과 DB를 만들 수 있는 계정)이 있으면 그 서버를 씁니다. 없으면 PATH에 있는 `initdb`와 `pg_ctl`로 임시 서버를 띄웠다가 지웁니다. 둘 다 없으면 테스트는 이유와 함께 실패합니다.

읽기 전용(SEC-01)과 키 제한(SRV-03) 테스트는 OpenSSH의 `sshd`(`openssh-server` 패키지)를 테스트를 실행하는 사용자로 띄워, 이 컴퓨터의 셸과 파일로 수집합니다. root 권한은 쓰지 않습니다. Linux에서만 실행되고, `sshd`가 없으면 이유와 함께 실패합니다.

테이블을 바꿀 때는 `alembic revision -m "..."`로 `migrations/versions/`에 마이그레이션을 만듭니다.

### 구조

`src/agent/` 아래의 모듈입니다. 표에서 위에 있는 모듈은 아래에 있는 모듈을 쓰지 않습니다.

| 모듈 | 하는 일 |
|---|---|
| `storage` | Postgres 연결, 마이그레이션 실행, 앱 역할의 권한, 월 파티션과 그 보관 |
| `users` | 웹 화면의 사용자, 관리자 승인, 세션, 답변 설정 |
| `models` | 모델 선택 |
| `notify` | 알림 전송 |
| `results` | 점검 결과의 형식 |
| `servers` | 서버 등록 |
| `access` | SSH 접속, 서버에서 실행할 수 있는 명령의 전체 목록 |
| `ecosystems` | 배포판과 언어별 버전 비교 |
| `packages` | 설치된 패키지 수집 |
| `advisories` | 취약점 자료와 대조 |
| `probes` | 사실 목록, 파일·서비스·포트·웹 응답 조회 |
| `snapshots` | 서버를 읽는 유일한 부품인 수집기, 스냅숏과 그 저장소 |
| `checks` | 점검과 점검 언어, 해석기를 가두어 부르기, 점검의 판과 활성화 |
| `scan` | 스냅숏으로 판정, 정기 점검 |
| `remediation` | 고치는 데 필요한 것: 취약점별 영향받는 서버, 작업 지시서, 승인한 명령의 실행과 기록, 관리자 셸 |
| `assistant` | LLM 에이전트, 대화와 도구 호출·모델 호출 기록 |
| `application.py`, `cli.py` | 부품 연결, `vuln-agent` 명령 |
| `web` | 웹 화면의 API(FastAPI). `application.py`를 쓰고 `cli.py`가 켠다 |
| `frontend/`(저장소 맨 위) | 웹 화면(React, TypeScript) |
| `check-language/`(저장소 맨 위) | 점검 언어의 해석기와 증명(Lean 4) |

모델 제공사, 알림 채널, 패키지 수집기, 조회 기능은 각 모듈의 인터페이스를 구현하고 `registry.py`에 등록하면 추가됩니다.

### 빈칸 채우기

`NotImplementedError`인 곳을 채우면 됩니다. 지켜야 할 조건은 각 함수의 설명에 요구사항 번호와 함께 있습니다. 처음 둔 빈칸은 2026-12-22에 모두 채웠고, 새 빈칸을 둘 때도 같은 방법을 씁니다.

```bash
grep -rn "raise NotImplementedError" src   # 채울 곳
pytest -rs                                 # 건너뛴 테스트 = 아직 만족하지 않은 인수 기준
```

채운 뒤에는 같은 번호의 테스트 본문을 쓰고 `skip`을 지웁니다. 다음 순서로 채우면 중간에도 실행해 볼 수 있습니다.

1. `servers`, `access`: `vuln-agent server`
2. `ecosystems`, `packages`, `advisories`, `results`, `probes/fact_catalog.py`, `snapshots/snapshot_store.py`: `vuln-agent scan`
3. `scan`, `checks/check_store.py`: `vuln-agent scheduled-scan`
4. `assistant`, `remediation`, `web`: 에이전트, 조치 영향 분석, 웹 화면(`vuln-agent web`). 대화, 모델 선택, 점검 활성화와 root 요청, 서버 등록은 웹 화면에서 동작합니다.
5. `probes`: [점검 언어 설계](docs/design/check-language.md)의 "만드는 순서"대로 사실을 넓힙니다.

### 문서

- [요구사항](docs/requirements/README.md): 무엇을 왜 만드는지, 정해진 것과 정해지지 않은 것
- [스냅숏 설계](docs/design/snapshot.md): 구조와 그 이유
- [점검 언어 설계](docs/design/check-language.md): 점검의 문법과 뜻, 못 읽은 사실, 취약점과 잇기, Lean 해석기
- [웹 화면 설계](docs/design/web.md): 기술 스택과 구조
- [로그인 설계](docs/design/login.md): 비밀번호와 OTP, 복구 코드와 설정 코드, 잠금
- [취약점 자료와 대조 설계](docs/design/advisories.md): OSV 자료 받기, 판 이름, 실행 중인 커널, 라이브러리 탐색, 점검하지 않은 것
- [NVD로 대조하기 설계](docs/design/nvd-matching.md): OSV에 없는 소프트웨어를 NVD의 CPE로 대조하는 방법과 대응표
- [이벤트 수신과 분류 설계](docs/design/event-classification.md): 새 취약점을 골라 점검을 더 쓸지 모델에 묻기
- [분류 실패 처리 설계](docs/design/classification-failures.md): 거부, 오류, 모델이 없을 때
- [분류 답 정하기 API 설계](docs/design/classification-admin-api.md): 관리자가 분류의 답을 정하고 다시 묻게 하기
- [조치 설계](docs/design/remediation.md): 취약점별 영향 분석, 다시 시작할 것과 재부팅 대기
- [대화 기록 저장 설계](docs/design/conversation-history.md), [컨텍스트 압축 설계](docs/design/compaction.md), [답변 설정 기억 설계](docs/design/memory.md): 대화를 남기고 이어 가기
- [시스템 프롬프트 설계](docs/design/system-prompt.md), [추론 강도 설계](docs/design/reasoning-effort.md), [훅 설계](docs/design/hooks.md), [서버 구성 설계](docs/design/server-setup.md): 에이전트의 구성
- [root로 라이브러리와 컨테이너 안 읽기 설계](docs/design/root-library-reads.md): sudo 규칙으로 읽는 것과 아직 읽지 않는 것
- [제품 안내 설계](docs/design/product-guides.md): 사용법 질문에 필요할 때만 읽는 안내 글
- [연결 지도와 방화벽 계산 설계](docs/design/connection-map.md): 취약한 서버에서 어디까지 닿는지. 정한 것만 있고 코드는 없다
- [서버가 많을 때](docs/design/many-servers.md): 구성별로 묶기, 이어서 고치기처럼 나중에 할 것. 정한 것만 있고 코드는 없다
- [관리자가 점검하는 흐름 설계](docs/design/admin-scan.md): 웹 화면의 지금 점검, 점검 이력, 조치 필요 사항과 서버 안의 파급효과. 지금 점검, 점검 이력, 결과에서 조치까지, 서버에 깔린 다른 패키지를 만들었고 실행 중인 프로세스의 관계는 코드가 없다
- [조치 모드 설계](docs/design/remediation-mode.md): 관리자가 승인한 bash를 작업 계정으로 실행하기. 작업 계정, 조치 대화, 승인 화면, 출력을 보고 보내기, 모델 없이 작업 지시서로 조치하기, 관리자 셸
- [발표용 화면 사진](artifacts/README.md): 미리보기의 예시 자료로 찍은 화면
- [AGENTS.md](AGENTS.md): 코드 규칙과 코딩 에이전트용 안내
