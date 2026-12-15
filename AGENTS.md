## 프로젝트

등록된 리눅스 서버의 취약점을 찾아 알려 주는 에이전트다. 점검 엔진이 서버를 읽어 판정하고, LLM은 점검을 작성하고 결과를 설명한다.

지금은 뼈대 단계다. 모듈을 연결하는 코드는 완성되어 있고, `NotImplementedError`인 곳을 채우는 중이다.

- 모듈 구성과 채우는 순서: [README.md](README.md)
- 무엇을 왜 만드는지: [docs/requirements/README.md](docs/requirements/README.md)
- 앞으로 바꿀 구조: [docs/design/snapshot.md](docs/design/snapshot.md). 코드는 아직 이전 구조다. `checks`, `probes`, 승인 쪽 빈칸은 이 설계에 따라 함수 형태가 바뀌므로, 채우기 전에 사용자에게 확인한다.

## 명령

```bash
source .venv/bin/activate
python scripts/check_env.py                # 설정 확인
grep -rn "raise NotImplementedError" src   # 채울 곳
pytest -rs                                 # 테스트. 건너뛴 것은 아직 만족하지 않은 인수 기준
ruff check . && ruff format .
```

## 빈칸을 채울 때

1. 함수의 docstring과 거기 적힌 요구사항 문서(예: `SRV-04`)를 먼저 읽는다.
2. 함수의 이름, 인자, 반환 타입을 바꾸지 않는다. 바꿔야만 한다면 이유를 먼저 설명하고 확인을 받는다.
3. 같은 번호의 건너뛴 테스트를 찾아 본문을 쓰고 `skip`을 지운다.
4. 테스트로 확인한 인수 기준만 요구사항 문서에서 체크하고, `구현 상황`을 고친다.

## 반드시 지킬 것

기능을 만들기 쉽게 하려고 아래 규칙을 느슨하게 하지 않는다.

- **대상 서버는 읽기만 한다.** 서버에서 실행하는 명령은 `access/commands.py`에만 정의한다. 파일 쓰기, 설치, 재시작 명령을 추가하지 않는다. (SEC-01)
- **등록된 서버에만 접속한다.** 서버는 `ServerStore.get()`으로만 얻고, 주소를 직접 받지 않는다. (SEC-02)
- **확인하지 못한 것은 `UNKNOWN`이다.** 실패를 삼키거나 `OK`로 바꾸지 않는다. `UnknownError`를 이유와 함께 낸다. (CHK-04)
- **판정에 LLM을 쓰지 않는다.** `assistant`를 뺀 모듈은 모델 없이 동작해야 한다. (AGT-03)
- **LLM에 권한을 주지 않는다.** 서버 등록, 승인, root 허용, 키 읽기를 도구로 만들지 않는다. 승인은 `Scanner`가 검사한다. (SRV-04, SEC-06)
- **모델로 보내는 정보를 줄인다.** 서버 주소와 파일 내용을 보내지 않는다. 본문은 `Observation.private_values`에만 담는다. (SEC-04)
- **모델을 자동으로 바꾸지 않는다.** 거부나 오류는 `ModelFailureError`로 사용자에게 알린다. (MDL-04)
- **비밀 값을 남기지 않는다.** 키, 비밀번호, 웹훅 주소를 오류 메시지, 로그, 테스트, 커밋에 넣지 않는다. `.env`는 읽거나 커밋하지 않는다.
- **시험은 시험용 SSH 서버에서만 한다.** 실제 서버에 접속하지 않는다.

## 코드 규칙

- 클래스 하나에 파일 하나. 파일 이름은 클래스 이름을 따른다.
- `src/agent/<모듈>/` 아래에 하위 폴더를 만들지 않는다.
- 모듈은 아래 순서에서 자기보다 앞에 있는 모듈만 불러온다.
  `settings` → `models` → `notify` → `results` → `servers` → `access` → `ecosystems` → `packages` → `advisories` → `probes` → `checks` → `scan` → `assistant` → `application` → `cli`
- 다른 모듈에서는 패키지에서 불러온다. 예: `from agent.servers import Server`. 밖에서 쓸 이름은 `__init__.py`의 `__all__`에 넣는다.
- 종류가 여럿인 것은 인터페이스를 구현하고 그 모듈의 `registry.py`에 등록한다. 쓰는 쪽은 인터페이스에만 의존한다.
- 주석, docstring, 오류 메시지는 영어로, Markdown 문서는 한국어로 쓴다.
- 의존성을 추가하면 `pyproject.toml`에 적고 `pip freeze --exclude-editable > requirements-lock.txt`로 lock을 갱신한다.
- 테스트는 `tests/<모듈>/`에 두고 파일 이름이 서로 겹치지 않게 한다. 인터넷과 API 키 없이 실행되어야 한다.

## 정해지지 않은 것

추측해서 만들지 말고 사용자에게 묻는다.

- 점검 언어의 문법과 표현 범위 (CHK-03)
- SSH 키 제한과 root 읽기 도우미를 쓸지 여부 (SRV-03, SRV-05)
- 정기 점검 주기 (OPS-01)
- 그 밖에 요구사항 문서의 `미정 사항`에 있는 것

웹 화면(WEB-01)은 아직 만들지 않는다.

## Git

- 사용자가 요청할 때만 커밋하고 푸시한다.
- 커밋 메시지는 영어로 쓰고 `Co-Authored-By` 줄을 넣지 않는다.
