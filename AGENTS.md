## 프로젝트

등록된 리눅스 서버의 취약점을 찾아 알려 주는 에이전트다. 수집기가 서버에서 정해진 항목만 읽어 스냅숏으로 남기고, 점검 엔진이 스냅숏으로 판정한다. LLM은 점검을 작성하고 결과를 설명한다.

뼈대의 빈칸은 2026-12-22에 모두 채웠다. 남은 일은 GitHub 이슈와 요구사항 문서의 `구현 상황`에 있다.

- 모듈 구성과 채우는 순서: [README.md](README.md)
- 무엇을 왜 만드는지: [docs/requirements/README.md](docs/requirements/README.md)
- 구조와 그 이유: [docs/design/snapshot.md](docs/design/snapshot.md)
- 점검의 문법과 뜻: [docs/design/check-language.md](docs/design/check-language.md)
- 웹 화면의 기술 스택과 구조: [docs/design/web.md](docs/design/web.md)

## 명령

```bash
source .venv/bin/activate
python scripts/check_env.py                # 설정 확인
vuln-agent db upgrade                      # DB 마이그레이션, 다음 달 파티션, 12개월 지난 파티션 보관
(cd check-language && lake build)          # 점검 언어의 해석기와 증명 (Lean 4)
grep -rn "raise NotImplementedError" src   # 채울 곳
pytest -rs                                 # 테스트. 건너뛴 것은 아직 만족하지 않은 인수 기준. DB 테스트는 Postgres, SSH 테스트 일부는 OpenSSH sshd가, 점검 언어 테스트는 빌드한 해석기가 필요하다
ruff check . && ruff format .
```

## 빈칸을 채울 때

1. 함수의 docstring과 거기 적힌 요구사항 문서(예: `SRV-04`)를 먼저 읽는다.
2. 함수의 이름, 인자, 반환 타입을 바꾸지 않는다. 바꿔야만 한다면 이유를 먼저 설명하고 확인을 받는다.
3. 같은 번호의 건너뛴 테스트를 찾아 본문을 쓰고 `skip`을 지운다.
4. 테스트로 확인한 인수 기준만 요구사항 문서에서 체크하고, `구현 상황`을 고친다.

## 반드시 지킬 것

기능을 만들기 쉽게 하려고 아래 규칙을 느슨하게 하지 않는다.

- **점검은 대상 서버를 읽기만 한다.** 점검이 서버에서 실행하는 명령은 `access/commands.py`에만 정의한다. 파일 쓰기, 설치, 재시작 명령을 추가하지 않는다. (SEC-01)
- **바꾸는 명령은 관리자가 승인한 것만 실행한다.** 조치 모드의 명령은 `WorkRunner`만 실행하고, 관리자 API만 `WorkRunner`를 부른다. 명령 하나마다 승인하고, 승인한 글자 그대로 한 번만, 작업 계정으로 실행한다. 정기 점검, 자동 작업, 점검 대화에서는 쓰지 않는다. 관리자가 셸에 직접 입력하는 것만 예외다: 셸은 `WorkTerminals`만 열고, 관리자 API만 `WorkTerminals`를 부른다. (REM-01, REM-02)
- **등록된 서버에만 접속한다.** 서버는 `ServerStore.get()`으로만 얻고, 주소를 직접 받지 않는다. (SEC-02)
- **서버는 수집기만 읽는다.** 점검은 스냅숏으로만 판정하고 `Target`을 받지 않는다. 명령의 인자는 사실 목록과 서버 등록 정보에서만 나온다. (CHK-06)
- **확인하지 못한 것은 `UNKNOWN`이다.** 실패를 삼키거나 `OK`로 바꾸지 않는다. `UnknownError`를 이유와 함께 낸다. (CHK-04)
- **점검 언어의 증명을 비켜 가지 않는다.** `check-language/`의 핵심에 `sorry`, `partial`, `unsafe`, 새 공리, 바깥 라이브러리를 넣지 않는다. 뜻을 바꾸면 증명도 고친다. (CHK-03)
- **판정에 LLM을 쓰지 않는다.** `assistant`를 뺀 모듈은 모델 없이 동작해야 한다. (AGT-03)
- **LLM에 권한을 주지 않는다.** 서버 등록, 사용자 승인과 역할 변경, 점검 활성화와 삭제, 사실 목록 변경, root 허용, 키 읽기, 분류 답 정하기와 다시 묻게 하기, 분류 이력의 원문 읽기, 명령 승인과 실행, 작업 계정 등록과 키 열기, 관리자 셸을 열거나 읽거나 입력하기를 도구로 만들지 않는다. 어떤 점검이 정기 판정에 들어갈지는 `CheckStore`가 정한다. 웹 화면에서도 관리자의 결정은 대화의 재개 값이 아니라 관리자 API로 저장한다. (SRV-04, AGT-04, SEC-06, REM-01)
- **모델로 보내는 정보를 줄인다.** 서버 주소와 파일 내용을 보내지 않는다. 파일과 응답 본문은 probe 안에서 사실 목록의 키만 꺼내고 버리며, 스냅숏에도 담지 않는다. 조치 명령의 출력은 관리자가 보고 보낸 것만 보낸다. 관리자 셸의 내용은 보내지 않는다. (SEC-04, CHK-06, REM-01, REM-02)
- **모델이 쓴 글은 HTML로 해석하지 않는다.** 화면에서는 글자 그대로 보이거나 HTML을 끈 Markdown으로만 보여 준다. 글에 든 주소를 저절로 열지 않는다: 이미지는 불러오지 않고 링크로 바꾸며, 링크는 이동 경고 화면을 거친다. 화면은 CSP로 다른 주소를 막고, Slack 알림은 링크 미리보기를 끈다. (SEC-06, #133)
- **모델을 자동으로 바꾸지 않는다.** 거부나 오류는 `ModelFailureError`로 사용자에게 알린다. (MDL-04)
- **비밀 값을 남기지 않는다.** 키, 비밀번호, 웹훅 주소를 오류 메시지, 로그, 테스트, 커밋에 넣지 않는다. `.env`는 읽거나 커밋하지 않는다.
- **시험은 시험용 SSH 서버에서만 한다.** 실제 서버에 접속하지 않는다.
- **기록은 지우지 않고 쌓는다.** 이력과 로그 테이블은 `grant_log`로 앱 역할에 읽기와 추가만 허락한다. 앱 역할에 테이블 소유권이나 `UPDATE`, `DELETE`를 주지 않는다. 12개월이 지난 월 파티션은 `vuln-agent db upgrade`가 소유 역할로 떼어 `archive` 스키마로 옮길 뿐 지우지 않고, 등록된 서버의 마지막 스냅숏이 든 달은 옮기지 않는다 (#120).
- **DB 접속 정보를 남기지 않는다.** `DATABASE_URL`, `DATABASE_OWNER_URL`을 오류 메시지와 로그에 넣지 않는다. 접속 오류는 `DatabaseError`로 바꾸고 원래 오류를 잇지 않는다.

## 코드 규칙

- 클래스 하나에 파일 하나. 파일 이름은 클래스 이름을 따른다.
- `src/agent/<모듈>/` 아래에 하위 폴더를 만들지 않는다.
- 모듈은 아래 순서에서 자기보다 앞에 있는 모듈만 불러온다.
  `settings` → `storage` → `users` → `models` → `notify` → `results` → `servers` → `access` → `ecosystems` → `packages` → `advisories` → `probes` → `snapshots` → `checks` → `scan` → `remediation` → `assistant` → `application` → `web` → `cli`
- 다른 모듈에서는 패키지에서 불러온다. 예: `from agent.servers import Server`. 밖에서 쓸 이름은 `__init__.py`의 `__all__`에 넣는다.
- 종류가 여럿인 것은 인터페이스를 구현하고 그 모듈의 `registry.py`에 등록한다. 쓰는 쪽은 인터페이스에만 의존한다.
- 주석, docstring, 오류 메시지, 알림 문구는 영어로, Markdown 문서는 한국어로 쓴다.
- 의존성을 추가하면 `pyproject.toml`에 적고 `pip freeze --exclude-editable > requirements-lock.txt`로 lock을 갱신한다. lock은 Linux 기준이므로 다른 OS에서는 새 패키지 줄만 더한다.
- 테이블은 저장소 맨 위의 `migrations/`에 Alembic 마이그레이션으로 만든다. 저장소 클래스는 `Database`를 받아 자기 테이블만 쓴다. 시간이 지나며 쌓이는 테이블은 `partition_monthly`로 월 단위 파티션을 나눈다.
- 테스트는 `tests/<모듈>/`에 두고 파일 이름이 서로 겹치지 않게 한다. 인터넷과 API 키 없이 실행되어야 한다. DB가 필요한 테스트는 `database` 픽스처를 쓰고, 빈 테이블에서 시작하려면 `empty_database`를 함께 쓴다. `TEST_DATABASE_URL`이 없으면 PATH의 `initdb`, `pg_ctl`로 임시 서버를 띄우고, 둘 다 없으면 건너뛰지 않고 실패한다.
- 화면은 `frontend/`에 React와 TypeScript로 쓴다. 화면 테스트도 인터넷과 API 키 없이 실행되어야 한다.

## 정해지지 않은 것

추측해서 만들지 말고 사용자에게 묻는다.

- 점검 언어의 더 강한 격리와 사실 목록에 더할 항목([점검 언어 설계](docs/design/check-language.md)의 `정하지 않은 것`)
- 그 밖에 요구사항 문서의 `미정 사항`에 있는 것

## Git

- 사용자가 요청할 때만 커밋하고 푸시한다.
- 커밋 메시지는 영어로 쓰고 `Co-Authored-By` 줄을 넣지 않는다.
- PR은 squash로 병합해서 PR 하나가 `main`의 커밋 하나가 되게 한다. 저장소 설정이 병합 커밋과 rebase 병합을 막고, `main`에는 일렬 히스토리만 들어간다.
- squash 커밋의 제목과 본문도 영어로 쓴다. PR에 커밋이 여럿이면 GitHub가 PR 제목을 커밋 제목으로 넣으므로, 병합할 때 영어로 고친다.
- `main`과 충돌하면 `main`을 브랜치에 병합하지 말고, 브랜치를 `main` 위로 rebase한다.
- 다른 PR 위에 쌓은 PR은 아래 PR이 병합되면 `main` 위로 rebase하고 기준을 `main`으로 바꾼다. squash된 아래 PR의 커밋이 섞여 들어가지 않게 하기 위해서다.
