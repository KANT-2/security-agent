# NVD로 대조하기 설계

| 항목 | 값 |
|---|---|
| 상태 | 설계안 **(제안)**. 2026-12-20에 썼다. 코드는 없다 |
| 관련 이슈 | #108, #13 |
| 관련 요구사항 | [VUL-01](../requirements/VUL-01-vulnerability-data.md), [CHK-07](../requirements/CHK-07-uncovered-software.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md) |

## 왜

OSV에 자료가 없는 소프트웨어는 대조하지 않고 보고서의 "Not checked" 목록에 보인다 ([점검하지 않은 것](advisories.md#점검하지-않은-것), CHK-07). 팀장님이 NVD를 받아 두고, OSV처럼 취약점을 대조하는 자료로 쓰자고 했다 (2026-12-20).

NVD는 CVE마다 영향받는 제품을 CPE로 적는다. 예를 들어 `cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*`와 버전 범위 "9.0.0 이상 9.0.84 미만"이다. 서버의 소프트웨어 이름과 버전을 CPE의 제품과 버전으로 맞추면 대조할 수 있다.

## 무엇을 대조하나

| 대상 | 이름과 버전을 어디서 아는가 | NVD로 대조 |
|---|---|---|
| 배포판 밖 저장소의 deb, rpm (nginx.org, PostgreSQL의 PGDG, MariaDB 저장소 등) | 패키지 DB의 이름과 버전. 지금도 수집하고 "Not checked"로만 보인다 | **1단계 (추천)** |
| 패키지 관리자 밖의 프로그램 (`/opt`, `/usr/local/bin`, `/usr/local/sbin`) | 지금은 이름만 안다. `/opt/apache-tomcat-9.0.83`처럼 경로 이름에 버전이 있을 때만 읽는 안이 있다 | 2단계 **(제안)** |
| snap, flatpak | 파일 이름에 버전이 아니라 리비전이 있다 | 하지 않는다 |
| 배포판 패키지 | — | 하지 않는다. 배포판은 수정을 옛 버전에 옮겨 담는다(backport). 예를 들어 Debian의 openssh `1:9.2p1-2+deb12u3`은 9.2p1이지만 9.2p1의 취약점 여럿이 고쳐져 있다. NVD의 버전 범위로 보면 오탐이 쏟아진다. 지금처럼 OSV의 배포판 자료로 대조한다 |
| 언어별 라이브러리 | — | 하지 않는다. OSV(GitHub 기록 포함)가 더 정확하다 |
| HTTP `Server` 헤더, SSH 배너의 버전 (CHK-02) | 외부 점검이 이미 읽는다 | 하지 않는다. 배포판 패키지인지 구분할 수 없어 위와 같은 오탐이 난다 |

- 프로그램을 실행해 버전을 묻지 않는다(`nginx -v`, `java -version`). 라이브러리 탐색이 ruby, php를 실행하지 않는 것과 같다 (VUL-03, SEC-01). CHK-07의 "이름만 읽고 파일 내용은 읽지 않는다"도 지킨다.
- 배포판 밖 저장소의 패키지도 그 저장소가 수정을 옮겨 담았다면 오탐이 난다. nginx.org와 PGDG는 업스트림 버전을 그대로 내므로 맞다. 대응표에 넣을 때 저장소마다 확인한다.

## 이름을 CPE로

서버의 패키지 이름과 NVD의 CPE 제품 이름은 다르다. PGDG의 `postgresql-16`은 `postgresql:postgresql`이다. nginx는 예전 기록이 `nginx:nginx`이고, F5가 산 뒤의 기록은 F5 이름을 쓴다. 같은 이름의 다른 제품도 있다.

| 안 | 내용 | 판단 |
|---|---|---|
| A | 저장소에 **검토한 대응표**를 둔다. 패키지 이름(과 저장소)에서 CPE의 vendor:product 목록으로 간다. 표에 없는 것은 지금처럼 "Not checked"다 | **추천.** 코드가 정해진 표로 판정한다 (AGT-03). 같은 입력에 같은 결과가 나온다. 표는 PR로 검토한다 |
| B | NVD의 CPE 사전에서 제품 이름이 같은 것을 자동으로 찾는다 | 하지 않는다. 같은 이름의 다른 제품 때문에 오탐이 나고, 왜 걸렸는지 설명하기 어렵다 |
| C | 모델에게 대응을 묻는다 | 하지 않는다. 판정에 LLM을 쓰게 된다 (AGT-03) |

- 표는 `advisories` 모듈 안의 코드로 둔다 **(제안)**. 모듈 아래 하위 폴더를 만들지 않는 규칙 때문이다.
- 처음 표에 넣을 제품은 팀이 정한다. 배포판 밖 저장소로 흔히 까는 것부터 넣는 안: nginx(nginx.org), PostgreSQL(PGDG), MariaDB, MySQL, Redis.

## 버전 비교

- deb는 epoch와 `-` 뒤의 리비전을 뺀다(`1:1.26.2-1~bookworm` → `1.26.2`). rpm은 `version`만 쓴다.
- NVD의 버전은 업스트림 문자열이다. 점과 `-`로 나눠 숫자는 숫자로, 나머지는 글자로 비교한다 **(제안)**. 비교할 수 없으면 그 패키지만 `확인 불가 (incomplete)`다 (CHK-04).
- NVD의 범위는 `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`이다. 범위가 없으면 CPE의 버전 칸과 같은 버전만 해당한다.
- 버전 칸이 `*`이고 범위도 없는 기록은 "모든 버전"이다. 취약으로 보고 수정본 없음으로 둘지 정해야 한다.
- 수정본: NVD는 고친 버전을 따로 적지 않는다. `versionEndExcluding`을 업스트림에서 고친 버전으로 보이는 안이 있다 **(제안)**. 그 저장소에 그 버전이 올라왔는지는 알 수 없다.

## 함께 있어야 하는 조건

NVD는 설정을 노드로 적는다. 노드 안의 CPE는 OR이나 AND로 묶이고, CPE마다 취약한 것(`vulnerable: true`)과 조건일 뿐인 것이 나뉜다. "이 제품이 이 운영체제에서 돌 때"(Running On/With)는 두 노드가 AND로 묶인다.

- OR만 있으면 그대로 대조한다.
- AND로 묶인 조건이 운영체제(`o:`)면, Linux일 때만 해당하고 Windows, macOS 같은 다른 운영체제면 해당하지 않는다 **(제안)**.
- 그 밖의 조건(함께 쓰는 다른 제품)은 확인할 수 없다. 취약으로 볼지 `확인 불가`로 둘지 정해야 한다.

## 자료 받기와 저장

- **받는 곳:** NVD의 JSON 2.0 파일. 연도별 `nvdcve-2.0-<연도>.json.gz`(2002년부터, 하루 한 번 갱신), 최근 변경 `nvdcve-2.0-modified.json.gz`(2시간마다 갱신), 파일마다 크기와 SHA-256이 든 `.meta`가 있다.
  - 처음에 연도별 파일을 모두 받는다. 그 뒤에는 `modified` 파일만 받는다. 이 파일이 다루는 기간(NVD 안내로는 최근 8일, 만들 때 다시 확인)보다 오래 갱신하지 못했으면 연도별 파일을 다시 받는다.
  - `.meta`의 SHA-256이 같으면 받지 않는다. 받은 파일이 `.meta`와 다르면 버리고 이전 자료를 둔다.
  - API를 쓰지 않는다 **(제안)**. 키가 없으면 30초에 5번까지라 처음 받기가 느리고, 키를 쓰면 비밀 값을 하나 더 관리해야 한다. 파일 요청에는 파일 이름만 들어가고 서버 정보는 없다 (VUL-01, SEC-04).
- **저장:** 데이터 폴더의 `advisories.db`에 NVD 표를 따로 둔다. OSV처럼 공개 자료이고 다시 받을 수 있다. 한 번의 갱신은 한 트랜잭션이다.
  - 응용 프로그램(`a:`)의 CPE 기준을 모두 저장하는 안과, 대응표에 있는 제품만 저장하는 안이 있다. 모두 저장하면 표에 제품을 더해도 다시 받지 않아도 된다. 크기는 받아 보고 잰다.
  - 철회된 CVE(`Rejected`)는 뺀다.
- **언제 받나:** 점검할 때 OSV와 함께 갱신한다. 대조는 저장된 자료와 스냅숏만 읽는다. 서버에도 NVD에도 접속하지 않는다 (AGT-03, CHK-06).
- **출처 표시:** NVD API 이용 약관은 "This product uses the NVD API but is not endorsed or certified by the NVD."를 보이라고 한다. 파일에도 해당하는지는 약관을 다시 확인한다. README와 화면의 정보에 출처를 적는 안 **(제안)**.

## 빠지는 것

- **CPE가 없는 CVE는 대조할 수 없다.** NIST는 2026-04-15부터 KEV에 든 것, 연방 정부가 쓰는 소프트웨어, 중요 소프트웨어(EO 14028)의 CVE만 우선 분석한다. 2026-03-01 전에 분석하지 못한 CVE는 일정에서 빠졌다. 새 CVE 대부분이 CPE 없이 남을 수 있다는 분석도 있다. 이런 CVE는 걸리지 않는다.
  - 모르는 CVE는 하나씩 보일 수 없다. 그래서 NVD로 대조한 소프트웨어에 "NVD에 제품 정보가 없는 CVE는 대조하지 못한다"를 붙이는 안이 있다 **(제안)**.
  - 보완 안: CVE 프로그램의 기록(cvelistV5)에는 CVE를 등록한 기관(CNA)이 적은 영향받는 제품과 버전이 있다. 기관마다 적는 방식이 달라 대조가 어렵다. 나중에 따로 검토한다 **(제안)**.
- **이름 대응표 밖의 소프트웨어**는 지금처럼 "Not checked"다.

## 결과에서

- 발견의 자료 이름은 `NVD`, 취약점 번호는 CVE, 패키지는 서버의 패키지 이름과 설치된 버전이다. 취약, 확인 불가, 알림, 정기 점검, 다시 판정은 OSV의 발견과 같다.
- 대응표에 있어 대조한 패키지는 "Not checked" 목록에서 빠진다. 나머지는 그대로 남는다.
- 새 취약점 분류(AGT-05)에도 OSV의 발견처럼 들어간다. 모델에는 CVE 번호와 NVD의 설명만 가고, 설명은 바깥에서 온 글로 다룬다 (SEC-06).

## 요구사항에 미치는 것

- VUL-01의 "자료 출처는 OSV(osv.dev)다"에 "OSV에 없는 소프트웨어는 NVD"를 더해야 한다.
- CHK-07(확정)의 "docker-ce처럼 배포판 밖 저장소에서 온 deb와 rpm은 대조하지 않고 저장소별로 목록에 나온다"를 "대응표에 없는 것은"으로 고쳐야 한다. 미정 사항의 "직접 설치한 프로그램의 버전을 알아내는 방법과 대조할 자료"에 이 설계가 답한다.

## 단계

1. NVD 파일을 받아 저장한다. 시험은 인터넷 없이 가짜 응답으로 한다.
2. 배포판 밖 저장소의 deb, rpm을 대응표로 대조한다. 시험용 SSH 서버에 nginx.org 패키지를 둔 시험을 더한다.
3. (선택) `/opt`의 경로 이름에서 버전을 읽어 대조한다.

## 정할 것

1. 범위: 배포판 밖 저장소의 deb, rpm부터 할지(추천), `/opt` 경로 이름의 버전까지 할지
2. 이름을 CPE로 맞추는 방법: 검토한 대응표(추천)
3. 처음 대응표에 넣을 제품
4. "모든 버전" 기록과, 운영체제가 아닌 다른 제품이 함께 있어야 하는 조건을 어떻게 볼지
5. `versionEndExcluding`을 수정본으로 보일지
6. CPE가 없는 CVE를 놓친다는 것을 보고서에 어떻게 알릴지
7. 저장 범위: 응용 프로그램의 CPE 전부, 또는 대응표의 제품만
8. 출처 표시 문구와 위치

## 참고

- [NVD Data Feeds](https://nvd.nist.gov/vuln/data-feeds), [Changes to Feeds and APIs](https://nvd.nist.gov/general/news/changes-to-feeds-and-apis)
- [NVD 이용 약관](https://nvd.nist.gov/developers/terms-of-use), [Start Here (요청 한도)](https://nvd.nist.gov/developers/start-here)
- [NIST Updates NVD Operations (2026-04)](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)
- [Vulnerability Detail Pages (설정 노드)](https://nvd.nist.gov/vuln/vulnerability-detail-pages)
