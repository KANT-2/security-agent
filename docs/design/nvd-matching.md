# NVD로 대조하기 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-21에 "정한 것"을 정했다. 1단계(받기와 저장)와 2단계(배포판 밖 deb, rpm의 대조)를 만들었고, NVD 발견을 새 취약점 분류(AGT-05)에 넣었다. 3단계(직접 설치한 프로그램, #199)는 2026-12-22에 만들었다. 시험용 SSH 서버의 시험은 #201에서 더했다 (2026-12-22) |
| 관련 이슈 | #108, #13 |
| 관련 요구사항 | [VUL-01](../requirements/VUL-01-vulnerability-data.md), [CHK-07](../requirements/CHK-07-uncovered-software.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md) |

## 왜

OSV에 자료가 없는 소프트웨어는 대조하지 않고 보고서의 "Not checked" 목록에 보인다 ([점검하지 않은 것](advisories.md#점검하지-않은-것), CHK-07). 팀장님이 NVD를 받아 두고, OSV처럼 취약점을 대조하는 자료로 쓰자고 했다 (2026-12-20).

NVD는 CVE마다 영향받는 제품을 CPE로 적는다. 예를 들어 `cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*`와 버전 범위 "9.0.0 이상 9.0.84 미만"이다. 서버의 소프트웨어 이름과 버전을 CPE의 제품과 버전으로 맞추면 대조할 수 있다.

## 무엇을 대조하나

| 대상 | 이름과 버전을 어디서 아는가 | NVD로 대조 |
|---|---|---|
| 배포판 밖 저장소의 deb, rpm (nginx.org, PostgreSQL의 PGDG, MariaDB 저장소 등) | 패키지 DB의 이름과 버전. 지금도 수집하고 "Not checked"로만 보인다 | **1단계 (추천)** |
| 패키지 관리자 밖의 프로그램 (`/opt`, `/usr/local` 등) | 프로그램 파일에 적힌 버전 문구. 경로 이름의 버전은 믿지 않는다 | [직접 설치한 프로그램](#직접-설치한-프로그램) (2026-12-22, #199) |
| snap, flatpak | 파일 이름에 버전이 아니라 리비전이 있다 | 하지 않는다 |
| 배포판 패키지 | — | 하지 않는다. 배포판은 수정을 옛 버전에 옮겨 담는다(backport). 예를 들어 Debian의 openssh `1:9.2p1-2+deb12u3`은 9.2p1이지만 9.2p1의 취약점 여럿이 고쳐져 있다. NVD의 버전 범위로 보면 오탐이 쏟아진다. 지금처럼 OSV의 배포판 자료로 대조한다 |
| 언어별 라이브러리 | — | 하지 않는다. OSV(GitHub 기록 포함)가 더 정확하다 |
| HTTP `Server` 헤더, SSH 배너의 버전 (CHK-02) | 외부 점검이 이미 읽는다 | 하지 않는다. 배포판 패키지인지 구분할 수 없어 위와 같은 오탐이 난다 |

- 프로그램을 실행해 버전을 묻지 않는다(`nginx -v`, `java -version`). 라이브러리 탐색이 ruby, php를 실행하지 않는 것과 같다 (VUL-03, SEC-01). 직접 설치한 프로그램은 파일에서 버전 문구만 꺼낸다.
- 배포판 밖 저장소의 패키지도 그 저장소가 수정을 옮겨 담았다면 오탐이 난다. nginx.org와 PGDG는 업스트림 버전을 그대로 내므로 맞다. 대응표에 넣을 때 저장소마다 확인한다.

### 직접 설치한 프로그램

패키지 관리자가 설치하지 않은 프로그램은 탐색 위치(`Server.library_roots`)에서 파일 이름으로 찾고, 파일 안에 적힌 버전 문구 하나만 점검 계정으로 읽는다. 프로그램을 실행하지 않고, 파일의 다른 내용은 서버를 떠나지 않는다 (2026-12-22, #199).

| 프로그램 | 파일 이름 | 버전 문구 |
|---|---|---|
| nginx | `nginx` | `nginx/1.24.0` |
| Apache HTTP Server | `httpd` | `Apache/2.4.57` |
| Tomcat | `RELEASE-NOTES` | `Apache Tomcat Version 9.0.85` |
| Node.js | `node` | `node.js/v18.17.0` |
| PHP | `php`, `php-fpm` | `X-Powered-By: PHP/8.1.2` |
| PostgreSQL | `postgres` | `postgres (PostgreSQL) 15.3` |
| MariaDB | `mariadbd`, `mysqld` | `10.11.4-MariaDB` |
| OpenSSL | `openssl` | `OpenSSL 3.0.8` |

- 패키지가 소유한 파일은 뺀다. 배포판은 수정을 옛 버전에 옮겨 담기 때문이다.
- 문구가 없거나 `17rc1`, `1.1.1k`처럼 NVD의 범위와 비교할 수 없는 버전이면 "Not checked"에 "programs without a version that can be compared"로 남긴다. 읽을 권한이 없으면 `확인 불가 (permission denied)`다.
- 발견의 위치는 파일의 경로다. 한 설치의 여러 파일(`php`와 `php-fpm`)은 하나로 본다.
- 대조한 프로그램은 "software outside package managers" 목록에서 빠진다. 다른 앱의 폴더 안에 든 프로그램이면 그 폴더는 목록에 남는다. 앱 자체는 점검하지 않았기 때문이다.
- 진짜 NVD 자료(25만여 건)로 옛 버전과 새 버전을 하나씩 맞춰 보았다. Node.js 24.22.1과 OpenSSL 3.5.9는 0건, Node.js 18.17.0은 16건이었다. PHP는 버전 범위가 없는 CVE-2007-3205가 늘 나온다. 이런 기록은 서버의 결과에서 **무시**한다.
- 표에 없는 프로그램(Redis, HAProxy, JDK, Oracle MySQL, `/opt`의 상용 프로그램 등)은 지금처럼 "Not checked"다. Redis와 HAProxy는 버전이 다른 글과 떨어져 적혀 있어 확실히 가려낼 문구가 없다. Go와 Rust 프로그램은 [이미 읽는다](advisories.md#언어별-라이브러리).

## 이름을 CPE로

서버의 패키지 이름과 NVD의 CPE 제품 이름은 다르다. PGDG의 `postgresql-16`은 `postgresql:postgresql`이다. nginx는 예전 기록이 `nginx:nginx`이고, F5가 산 뒤의 기록은 F5 이름을 쓴다. 같은 이름의 다른 제품도 있다.

| 안 | 내용 | 판단 |
|---|---|---|
| A | 저장소에 **검토한 대응표**를 둔다. 패키지 이름(과 저장소)에서 CPE의 vendor:product 목록으로 간다. 표에 없는 것은 지금처럼 "Not checked"다 | **추천.** 코드가 정해진 표로 판정한다 (AGT-03). 같은 입력에 같은 결과가 나온다. 표는 PR로 검토한다 |
| B | NVD의 CPE 사전에서 제품 이름이 같은 것을 자동으로 찾는다 | 하지 않는다. 같은 이름의 다른 제품 때문에 오탐이 나고, 왜 걸렸는지 설명하기 어렵다 |
| C | 모델에게 대응을 묻는다 | 하지 않는다. 판정에 LLM을 쓰게 된다 (AGT-03) |

- 표는 `advisories` 모듈 안의 코드로 둔다. 모듈 아래 하위 폴더를 만들지 않는 규칙 때문이다.
- 처음 표에 넣을 제품은 팀이 정한다. 배포판 밖 저장소로 흔히 까는 것부터 넣는 안: nginx(nginx.org), PostgreSQL(PGDG), MariaDB, MySQL, Redis.

## 버전 비교

- deb는 epoch와 `-` 뒤의 리비전을 뺀다(`1:1.26.2-1~bookworm` → `1.26.2`). rpm은 `version`만 쓴다.
- NVD의 버전은 업스트림 문자열이다. 점과 `-`로 나눠 숫자는 숫자로, 나머지는 글자로 비교한다. 비교할 수 없으면 그 패키지만 `확인 불가 (incomplete)`다 (CHK-04).
- NVD의 범위는 `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`이다. 범위가 없으면 CPE의 버전 칸과 같은 버전만 해당한다.
- 버전 칸이 `*`이고 범위도 없는 기록은 "모든 버전"이다. 취약으로 보고 수정본 없음으로 둘지 정해야 한다.
- 수정본: NVD는 고친 버전을 따로 적지 않는다. `versionEndExcluding`을 업스트림에서 고친 버전으로 보인다(정한 것 5). 그 저장소에 그 버전이 올라왔는지는 알 수 없다.

## 함께 있어야 하는 조건

NVD는 설정을 노드로 적는다. 노드 안의 CPE는 OR이나 AND로 묶이고, CPE마다 취약한 것(`vulnerable: true`)과 조건일 뿐인 것이 나뉜다. "이 제품이 이 운영체제에서 돌 때"(Running On/With)는 두 노드가 AND로 묶인다.

- OR만 있으면 그대로 대조한다.
- AND로 묶인 조건이 운영체제(`o:`)면, Linux일 때만 해당하고 Windows, macOS 같은 다른 운영체제면 해당하지 않는다.
- 그 밖의 조건(함께 쓰는 다른 제품)은 확인할 수 없다. 취약으로 볼지 `확인 불가`로 둘지 정해야 한다.

## 자료 받기와 저장

- **받는 곳:** NVD의 JSON 2.0 파일. 연도별 `nvdcve-2.0-<연도>.json.gz`(2002년부터, 하루 한 번 갱신), 최근 변경 `nvdcve-2.0-modified.json.gz`(2시간마다 갱신), 파일마다 크기와 SHA-256이 든 `.meta`가 있다.
  - 처음에 연도별 파일을 모두 받는다. 그 뒤에는 `modified` 파일만 받는다. 이 파일이 다루는 기간(NVD 안내로는 최근 8일, 만들 때 다시 확인)보다 오래 갱신하지 못했으면 연도별 파일을 다시 받는다.
  - `.meta`의 SHA-256이 같으면 받지 않는다. 받은 파일이 `.meta`와 다르면 버리고 이전 자료를 둔다.
  - API를 쓰지 않는다. 키가 없으면 30초에 5번까지라 처음 받기가 느리고, 키를 쓰면 비밀 값을 하나 더 관리해야 한다. 파일 요청에는 파일 이름만 들어가고 서버 정보는 없다 (VUL-01, SEC-04).
- **저장:** 데이터 폴더의 `nvd.db`에 둔다. OSV처럼 공개 자료이고 다시 받을 수 있다. 한 번의 갱신은 한 트랜잭션이다.
  - 응용 프로그램(`a:`)의 CPE 기준을 모두 저장하는 안과, 대응표에 있는 제품만 저장하는 안이 있다. 모두 저장하면 표에 제품을 더해도 다시 받지 않아도 된다. 크기는 받아 보고 잰다.
  - 철회된 CVE(`Rejected`)는 뺀다.
- **언제 받나:** 점검할 때 OSV와 함께 갱신한다. 대조는 저장된 자료와 스냅숏만 읽는다. 서버에도 NVD에도 접속하지 않는다 (AGT-03, CHK-06).
- **출처 표시:** NVD API 이용 약관은 "This product uses the NVD API but is not endorsed or certified by the NVD."를 보이라고 한다. 파일에도 해당하는지는 약관을 다시 확인한다. README와 화면의 정보에 출처를 적는다(정한 것 8, [출처 표시](#출처-표시)).

## 빠지는 것

- **CPE가 없는 CVE는 대조할 수 없다.** NIST는 2026-04-15부터 KEV에 든 것, 연방 정부가 쓰는 소프트웨어, 중요 소프트웨어(EO 14028)의 CVE만 우선 분석한다. 2026-03-01 전에 분석하지 못한 CVE는 일정에서 빠졌다. 새 CVE 대부분이 CPE 없이 남을 수 있다는 분석도 있다. 이런 CVE는 걸리지 않는다.
  - 모르는 CVE는 하나씩 보일 수 없다. 그래서 NVD로 대조한 소프트웨어에 "NVD에 제품 정보가 없는 CVE는 대조하지 못한다"를 붙인다(정한 것 6).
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
2. 배포판 밖 저장소의 deb, rpm을 대응표로 대조한다. 시험용 SSH 서버에 nginx.org 저장소의 패키지를 둔 시험을 더한다 (#201).
3. 직접 설치한 프로그램을 파일에 적힌 버전으로 대조한다. 만들었다 (2026-12-22, #199).

## 정한 것 (2026-12-21, #108)

#108에서 권장안대로 정했다.

| # | 정할 것 | 정한 것 |
|---|---|---|
| 1 | 범위 | 배포판 밖 저장소의 deb와 rpm만. 직접 설치한 프로그램은 2026-12-22에 더했다 |
| 2 | 이름을 CPE로 맞추는 방법 | A. 검토한 대응표. 표에 없으면 지금처럼 "Not checked" |
| 3 | 첫 대응표의 제품 | nginx(nginx.org), PostgreSQL(PGDG), MariaDB, MySQL(Oracle 저장소), Redis, docker-ce와 containerd.io. Docker Engine의 CPE는 `docker:docker`와 `mobyproject:moby`로 나뉘어 있어 표를 만들 때 확인한다 |
| 4a | 버전이 `*`이고 범위도 없는 "모든 버전" 기록 | 취약, 수정본 없음. 발견에 "NVD에 버전 범위가 없다"를 붙인다. 2단계에서 실제 자료로 55개 판을 대조했을 때 이 때문에 걸린 것은 0건이라 그대로 둔다 |
| 4b | 운영체제가 아닌 다른 제품이 함께 있어야 하는 조건 | 확인 불가. 이유는 "다른 제품이 함께 있어야 해당하는데 확인할 수 없다" (CHK-04) |
| 5 | `versionEndExcluding`을 수정본으로 볼지 | 본다. "업스트림에서 고친 버전"으로 표시하고, 작업 지시서에 "그 저장소에 아직 없을 수 있다"를 붙인다 |
| 6 | CPE가 없는 CVE를 놓친다는 것을 알리는 방법 | NVD로 대조한 패키지가 있는 서버 보고서에 한 줄 안내. 서버 상태는 바꾸지 않는다 |
| 7 | 저장 범위 | 응용 프로그램(`a:`) CPE가 있는 기록 전부. 1단계에서 크기를 재고(아래), 너무 크면 대응표의 제품만 저장하도록 바꾼다 |
| 8 | 출처 표시 | README와 웹 화면에 NVD 문구. 아래 "출처 표시"를 본다 |

## 1단계: 받기와 저장

`advisories` 모듈에 만들었다.

- **`NvdClient`:** `https://nvd.nist.gov/feeds/json/cve/2.0/`에서 `nvdcve-2.0-<연도 또는 modified>.meta`와 `.json.gz`를 받는다. 요청에는 파일 이름만 들어간다.
  - 받은 파일을 풀어 `.meta`의 크기, SHA-256과 비교한다. SHA-256은 압축을 푼 JSON의 것이다(2026-12-21 확인). 다르면 버리고 `AdvisoryError`를 낸다.
  - 새해 초에 그해 파일이 아직 없으면(404) 그 해만 건너뛴다. 다른 파일이 없으면 실패다.
- **`NvdUpdater`:**
  - 처음, 자료 형식(`FORMAT`)이 바뀌었을 때, 마지막 갱신이 7일보다 오래되었을 때는 2002년부터 올해까지의 연도별 파일과 `modified`를 본다. 그 밖에는 `modified`만 본다. `modified`는 최근 8일의 변경을 담으므로 하루의 여유를 두었다.
  - 파일마다 지난번에 넣은 `.meta`의 SHA-256을 기억한다. 같으면 받지 않는다.
  - 받은 파일은 임시 폴더에 두고, 저장은 이벤트 루프 밖의 스레드에서 한다.
- **`NvdStore`:** 데이터 폴더의 `nvd.db`에 둔다. SQLite는 파일 하나에 한 번에 하나만 쓸 수 있고, 처음 저장은 2분 넘게 걸린다([크기](#크기-2026-12-21)). OSV와 같은 파일이면 그동안 점검의 OSV 갱신이 잠금을 기다리다 실패하므로 파일을 나눴다.
  - `nvd_cves`: CVE마다 NVD의 마지막 수정 시각과, 영어 설명, 공개 시각, 설정(노드와 CPE와 버전 범위)을 JSON으로 둔다. CVSS에서는 심각도만 남기고 참고 링크는 버린다([심각도](advisories.md#심각도)).
  - `nvd_products`: 취약한(`vulnerable: true`) 응용 프로그램 CPE의 vendor와 product. 2단계가 대응표의 제품으로 기록을 찾는다(`NvdStore.find`).
  - 한 번의 갱신은 한 트랜잭션이다. 파일을 읽지 못하거나 저장하지 못하면 되돌려 이전 자료가 남는다.
  - 같은 CVE의 두 사본 중 NVD가 나중에 고친 것을 남긴다. 연도별 파일은 하루에 한 번, `modified`는 2시간마다 갱신되어 연도별 파일이 더 오래된 사본을 가질 수 있기 때문이다.
  - 철회된(`Rejected`) 기록과 응용 프로그램 CPE가 없는 기록은 내용 없이 수정 시각만 남긴다. 더 오래된 사본이 그 기록을 되살리지 못하게 하기 위해서다.
- 파일은 수백 MB의 JSON이라 통째로 읽지 않고 `ijson`으로 기록 하나씩 읽는다. 의존성에 `ijson`을 더했다.
- **언제 받나:** 점검할 때 OSV와 함께 받는다. 다만 대응표에 있는 패키지가 있는 서버를 점검할 때만 받는다(2단계). `vuln-agent nvd update`로 따로 받을 수도 있다.

### 크기 (2026-12-21)

2026-12-21에 연도별 파일 25개(2002~2026년)와 `modified`를 모두 받아 쟀다.

| 항목 | 값 |
|---|---|
| 받은 양 | 압축으로 약 266MB (팀장님 확인) |
| 처음 받기와 저장 | 26개 파일, 약 5분 (이 PC, Windows) |
| 바로 다시 갱신 | 0.7초. `modified`의 `.meta`가 같아 아무것도 받지 않았다 |
| 기록 | 450,702개 중 251,487개를 남겼다. 나머지는 철회되었거나 응용 프로그램 CPE가 없다 |
| 제품 | 취약한 응용 프로그램 CPE 333,487줄, 서로 다른 vendor:product 65,963개 |
| `nvd.db` 크기 | **336MB**. 그중 기록의 JSON이 233MB다 |
| 처음 저장할 때 쓰기 잠금 | 약 130초 (Linux에서 다시 잼). OSV의 갱신은 잠금을 120초까지만 기다린다 |

- 큰 몫은 설정이다. 커널, 펌웨어처럼 한 CVE에 CPE가 수백 개인 기록이 있다.
- 대응표의 제품만 남기면 훨씬 작아진다. 그 대신 표에 제품을 더할 때마다 연도별 파일을 다시 받아야 한다(약 5분).
- 첫 대응표 후보의 기록 수: `oracle:mysql` 1,328, `mariadb:mariadb` 430, `postgresql:postgresql` 212, `redis:redis` 46, `f5:nginx` 41, `docker:docker` 37, `mobyproject:moby` 21, `nginx:nginx` 2. nginx는 예전 기록도 대부분 F5 이름으로 바뀌어 있다. 2단계에서 표를 만들 때 본다.

### 출처 표시

- NVD 이용 약관의 문구는 API를 쓰는 서비스에 대한 것이다: "This product uses the NVD API but is not endorsed or certified by the NVD." 파일을 받는 경우는 따로 적혀 있지 않다(2026-12-21 확인).
- 그래서 API 대신 자료를 쓴다는 뜻으로 "This product uses data from the NVD but is not endorsed or certified by the NVD."를 README와 `vuln-agent nvd update`의 출력에 넣었다.
- 웹 화면에는 따로 정보 칸이 없다. 그래서 NVD로 대조한 패키지가 있는 서버의 결과에 이 문구를 함께 보인다(2단계).
- NVD의 이름은 출처를 밝히는 데만 쓴다. 약관은 NVD의 이름으로 보증을 암시하지 말고, 내용을 바꿨다면 NVD를 출처로 적지 말라고 한다. 저장할 때 필드를 고르기만 하고 내용은 바꾸지 않는다.

## 2단계: 대조

### 수집

- 수집기(dpkg, rpm)가 배포판 밖 저장소의 패키지를 이름, 버전, 출처와 함께 스냅숏에 남긴다(`Inventory.outside`, `snapshot_outside_packages` 표, 마이그레이션 0024). 출처는 deb는 저장소 Release 파일의 Origin, rpm은 Vendor다. "Not checked"를 만들 때 쓰던 것과 같다.
- 이 표가 생기기 전의 스냅숏에는 버전이 없다. 그런 서버는 다시 수집할 때까지 지금처럼 "Not checked"로 보인다.

### 대응표

`advisories/nvd_products.py`에 둔다. 저장소와 패키지 이름이 둘 다 맞아야 대조한다. 같은 이름이라도 PPA처럼 수정을 옛 버전에 옮겨 담을 수 있는 저장소의 것은 오탐이 나므로 대조하지 않는다.

| 제품 | deb (Origin) | rpm (Vendor) | NVD의 CPE |
|---|---|---|---|
| nginx | `nginx` (nginx) | `nginx` (NGINX Packaging &lt;nginx-packaging@f5.com&gt;) | `f5:nginx`, `f5:nginx_open_source`, `nginx:nginx` |
| PostgreSQL | `postgresql-<판>` (apt.postgresql.org) | `postgresql<판>-server` (PostgreSQL Global Development Group) | `postgresql:postgresql` |
| MariaDB | `mariadb-server` (MariaDB) | `MariaDB-server` (MariaDB Foundation) | `mariadb:mariadb` |
| MySQL | `mysql-community-server` (MySQL) | `mysql-community-server` (Oracle and/or its affiliates) | `oracle:mysql`, `oracle:mysql_server`, `mysql:mysql` |
| Redis | `redis-server` (packages.redis.io) | 없음 | `redis:redis`, `redislabs:redis` |
| Docker Engine | `docker-ce` (Docker) | `docker-ce` (Docker) | `docker:docker`, `mobyproject:moby` |
| containerd | `containerd.io` (Docker) | `containerd.io` (Vendor 없음) | `linuxfoundation:containerd` |

- Origin과 Vendor는 2026-12-21에 각 저장소의 Release 파일과 패키지 목록(repodata)에서 읽었다.
- 프로그램이 든 패키지만 넣었다. 라이브러리와 플러그인(`postgresql16-libs`, `nginx-module-njs`)은 넣지 않는다. 한 프로그램이 CVE마다 발견 하나를 내게 하기 위해서다.
- Redis의 rpm 저장소는 확인하지 못해 넣지 않았다.
- Docker의 `containerd.io` rpm에는 Vendor가 없다. 이름이 Docker 저장소에만 있는 것이라 Vendor 없음도 받는다.
- 제품을 더하려면 이 표에 줄을 더하는 PR을 낸다. NVD 자료는 다시 받지 않아도 된다(정한 것 7).

### 버전

- 설치된 버전에서 epoch와 마지막 `-` 뒤의 리비전을 빼고, 앞의 숫자와 점만 쓴다. `1:11.4.3+maria~deb12` → `11.4.3`, `3:29.9.3-1.el9` → `29.9.3`.
- 출시 전 판(`17~rc1`, `28.0.0~rc.1`, `17beta1`)은 비교하지 않고 확인 불가로 둔다. 17로 읽으면 17에서 고친 취약점이 없는 것처럼 보인다(CHK-04).
- 비교는 점과 `-`로 나눠 숫자는 숫자로, 글자는 글자로 한다. 빠진 자리는 0이다(`16` = `16.0`). 숫자와 글자가 맞서면 비교할 수 없다.

### 판정

CVE의 설정 하나라도 성립하면 취약이다. 설정 안의 노드와 CPE는 AND, OR로 묶이고, 알 수 없는 값은 확인 불가로 남긴다(세 값 논리).

- 패키지의 CPE가 취약(`vulnerable: true`)이고 범위가 버전을 덮으면 성립한다. 범위가 없으면 CPE의 버전 칸과 같아야 한다.
- 버전 칸이 `*`이고 범위가 없으면 모든 버전이다. 취약, 수정본 없음으로 본다(정한 것 4a).
- 버전 칸 뒤의 업데이트 칸에 `rc1`, `beta1` 등이 있으면 출시된 판의 기록이 아니므로 덮지 않는다. 예: `redis:redis:7.0:rc1`은 7.0.0의 기록이 아니다. `*`와 `-`는 출시된 판이다.
- 대상 소프트웨어 칸이 Windows, macOS, iOS, Android면 덮지 않는다. 예: Windows용 Docker만 해당하는 `docker:docker`.
- 다른 제품의 취약 CPE는 이 패키지와 상관이 없다. 같은 OR 노드에 있어도 이 패키지를 확인 불가로 만들지 않는다. AND로 묶여 함께 있어야 하면, 그 제품이 취약한 것이든 조건일 뿐이든 아래처럼 확인 불가다.
- 운영체제 조건은 Linux 서버에서 성립한다고 본다. Windows, macOS, BSD, Solaris, AIX, HP-UX, Android, ChromeOS면 성립하지 않는다.
- 운영체제가 아닌 다른 제품이 함께 있어야 하면 확인 불가다(정한 것 4b). 패키지의 CPE가 버전을 덮지 않거나 다른 설정이 이미 성립하면 확인 불가로 남기지 않는다.
- 범위를 비교할 수 없거나 설치된 버전을 읽을 수 없으면 확인 불가다(CHK-04).
- 서버 하나에서 50개까지만 대조하고, 넘으면 확인 불가를 남긴다 (2026-12-21 정함). 패키지 이름과 버전은 서버가 답한 것이라, 같은 프로그램을 수만 판 있다고 답하면 점검이 멈춘다(SEC-06). MySQL 하나를 대조하는 데 0.2초가 걸리고 기록이 1,700개쯤이다.
- 다음 두 가지는 버전을 덮지 않는다고 본다 (2026-12-21 정함). 둘 다 확인 불가로 두면 이 서버들이 늘 확인 불가가 된다.
  - 버전 칸이 `-`(해당 없음)인 CPE. 대응표 제품의 기록 중 3건이었고, 모두 배포판 포장의 문제였다(Debian의 postgresql-common 스크립트, Debian redis의 Lua 등).
  - 숫자로 시작하지 않는 버전이나 범위. 같은 CPE 아래 다른 이름 체계를 쓴 것이다. 예: `f5:nginx` 아래의 NGINX Plus `r22`~`r27`.

### 결과

- 발견의 생태계는 `NVD`, 번호는 CVE, 패키지와 버전은 서버의 이름과 설치된 버전이다.
- 수정 상태가 둘 더 있다. `fixed upstream`은 NVD의 `versionEndExcluding` 중 가장 낮은 것이다(정한 것 5). `no version range`는 범위가 없는 기록이다(4a). 범위의 끝을 포함하거나(`versionEndIncluding`) 버전 하나만 적은 기록은 `none`이다.
- 대조한 패키지는 "Not checked"에서 빠지고, 보고서에 "Checked against NVD"와 "CVEs that NVD gives no product data for are not found." 한 줄이 붙는다(정한 것 6). 서버 상태는 바꾸지 않는다.
- 작업 지시서는 명령을 만들지 않는다. 그 저장소에 고친 버전이 올라왔는지 모르므로, 버전을 정해 설치하는 명령은 틀릴 수 있다. "그 저장소에 아직 없을 수 있다"와 대안을 적는다. 업그레이드 시험도 하지 않는다.
- 알림, 정기 점검, 다시 판정은 OSV의 발견과 같다.

### 받기와 실패

- 대응표에 있는 패키지가 있는 서버를 점검할 때만 NVD를 받는다. 없으면 266MB를 받지 않는다.
- 받기는 한 번에 하나씩 한다. 처음 받는 동안 시작한 점검은 기다렸다가, 새로 받지 않고 그 자료를 쓴다.
- 받기가 실패하면 OSV처럼 보고서에 `확인 불가 (advisories outdated)`가 붙고, 이전 자료로 대조한다.
- 받은 적이 없으면 대응표에 있는 패키지마다 `확인 불가 (no advisory data)`다.

### 실제 자료로 본 결과 (2026-12-21)

받은 자료로 몇 판을 대조해 봤다.

- 최신 판(nginx 1.30.7, PostgreSQL 17.12, Docker 29.1.0)은 발견이 없었다.
- 오래된 판은 업스트림의 수정 버전이 있는 발견이 대부분이었다. 예: nginx 1.24.0은 30건(`fixed upstream` 23건), PostgreSQL 16.0은 57건, MariaDB 10.6.0은 63건.
- MySQL은 Oracle의 분기 패치 기록이 "이 판까지"(`versionEndIncluding`)로 적어 수정본 없음(`none`)이 많다. MySQL 8.4.7은 123건이었다.
- "모든 버전"(4a)으로 걸린 것은 이 표본에서 0건이었다.

### 남은 것

#108을 닫으며 남은 것을 다른 이슈로 넘겼다 (2026-12-21).


### 시험용 SSH 서버의 시험 (#201)

`tests/advisories/test_nvd_over_ssh.py`가 수집부터 보고서까지 이어서 본다. 테스트는 인터넷 없이 돌아야 해서 nginx.org 저장소를 받지 않는다.

- 시험 폴더에 apt update와 설치가 남기는 것을 만든다: dpkg의 상태 파일, 저장소 세 곳의 Release 파일(`Origin: Debian`, `nginx`, `Docker`)과 Packages 파일, sources.list.
- 시험용 SSH 서버의 `bin`에 둔 `dpkg-query`와 `apt-cache`는 이 컴퓨터의 진짜 프로그램을 `DPKG_ADMINDIR`과 `APT_CONFIG`로 시험 폴더를 읽게 해서 실행한다. 수집기의 명령은 그대로다.
- `apt-cache policy`는 받은 상태 파일의 경로를 저장소 목록에 적는다. 수집기는 서버의 `/var/lib/dpkg/status`만 저장소가 아니라고 보므로, 대역이 이 경로를 서버의 것으로 바꿔 적는다. 바꾸지 않으면 nginx가 "an unnamed repository"에서 온 것이 된다.
- nginx는 NVD로 대조되어 발견이 나오고 "Not checked"에서 빠진다. 대응표에 없는 Docker 저장소의 tini는 남는다.
- `dpkg-query`나 `apt-cache`가 없으면 Debian 계열 Linux에서는 실패하고, Fedora처럼 원래 없는 배포판에서는 건너뛴다.

## 분류에 넣기 (AGT-05)

2단계에서는 분류가 OSV 기록만 읽어서, NVD 발견은 분류에서 조용히 빠졌다(보고서와 알림에는 나왔다). #108 댓글로 방법을 여쭙고 시작했다 (2026-12-21).

- **기록:** 분류할 취약점은 `AdvisoryEvent.from_reports`가 고르고, 발견마다 `pick_record`로 기록을 찾는다. 둘에 선택 인자 `nvd: NvdStore | None`을 더했다. ecosystem이 `NVD`인 발견은 `NvdStore.get`으로 CVE 번호의 기록을 읽는다. 분류 명령(`ClassificationJob`)과 관리자의 **새 취약점 검토** 화면이 같은 저장소를 넘겨, 둘이 같은 기록으로 같은 질문을 만든다.
- **분류용 기록(`nvd_advisory`):** 번호는 CVE 번호, 별칭은 없다. ecosystem은 `NVD`, 패키지는 보고서의 패키지 이름(예: `nginx`)이고 NVD의 제품 이름이 아니다. 요약은 NVD의 영어 설명, 공개 시각은 NVD의 `published`다. NVD는 시간대 없이 UTC로 쓰므로 UTC로 읽고, 읽을 수 없으면 공개 시각이 없는 것으로 본다(새 것이 아니다).
- **모델로 가는 것:** 지금처럼 번호, 별칭, ecosystem, 패키지, 요약만 간다. CPE와 버전 범위, 서버 이름과 판은 가지 않는다 (SEC-04). 설명은 OSV 요약과 같은 외부 입력으로 다룬다 (SEC-06).
- **새 것과 KEV:** OSV와 같다. 공개 시각이 `VULN_AGENT_NEW_SINCE`보다 뒤면 새 것, CVE 번호가 KEV 목록에 있으면 KEV다.
- **OSV와 함께 나온 CVE:** 같은 CVE가 배포판 패키지(OSV)와 NVD에서 함께 나오면 번호 하나로 묶고 OSV 기록을 쓴다. 장소를 ecosystem 이름순으로 보면 `Debian`에서는 OSV가 먼저지만 `Ubuntu`, `Red Hat`에서는 `NVD`가 먼저라, 서버 배포판에 따라 질문이 달라진다. 그래서 `NVD` 장소는 맨 뒤에 본다.
- **자료가 없을 때:** NVD 자료를 받지 않았거나 기록이 없으면 OSV에서 철회된 기록처럼 빠지기만 하고 오류는 내지 않는다. 발견은 보고서와 알림에 그대로 있다.

## 참고

- [NVD Data Feeds](https://nvd.nist.gov/vuln/data-feeds), [Changes to Feeds and APIs](https://nvd.nist.gov/general/news/changes-to-feeds-and-apis)
- [NVD 이용 약관](https://nvd.nist.gov/developers/terms-of-use), [Start Here (요청 한도)](https://nvd.nist.gov/developers/start-here)
- [NIST Updates NVD Operations (2026-04)](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)
- [Vulnerability Detail Pages (설정 노드)](https://nvd.nist.gov/vuln/vulnerability-detail-pages)
