# 취약점 자료와 패키지 대조 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 OSV 자료 받기, 8개 배포판의 패키지 수집과 대조를 만들었다. 2026-12-17에 Python과 npm 라이브러리(VUL-03, VUL-04), 악성 패키지(VUL-05), 점검하지 않은 소프트웨어 보고(CHK-07)를 더했다. 2026-12-20에 Ruby, PHP, .NET 라이브러리를 더하고, Java, Go, Rust를 분석하는 방법을 제안했다. 2026-12-22에 Go와 Rust 프로그램, Java 라이브러리를 더했다(#13). 실행 중인 컨테이너의 dpkg와 apk 패키지를 더했다(#200). 직접 설치한 프로그램은 파일에 적힌 버전으로 NVD와 대조한다(#199). 2026-12-23에 취약점의 설명을 저장해 왜 취약한지 보이게 했다 |
| 관련 요구사항 | [VUL-01](../requirements/VUL-01-vulnerability-data.md), [VUL-02](../requirements/VUL-02-distro-package-matching.md), [VUL-03](../requirements/VUL-03-library-discovery.md), [VUL-04](../requirements/VUL-04-library-matching.md), [VUL-05](../requirements/VUL-05-malicious-packages.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [CHK-07](../requirements/CHK-07-uncovered-software.md), [SEC-03](../requirements/SEC-03-no-attacks-or-load.md) |

## 흐름

```mermaid
flowchart LR
    server[(대상 서버)] -->|dpkg-query, rpm, apk DB| collector[패키지 수집기]
    collector -->|판 이름이 붙은 패키지| snapshot[(스냅숏)]
    osv[(OSV 버킷)] -->|all.zip, 바뀐 레코드| updater[갱신기]
    updater --> store[(advisories.db)]
    snapshot --> matcher[대조기]
    store --> matcher
    matcher --> report[보고서]
```

1. 수집기가 서버의 패키지 목록을 읽는다. 패키지마다 판 이름(예: `Debian:12`)을 붙인다.
2. 점검할 때마다 갱신기가 스냅숏에 나온 판들의 자료를 최신으로 만든다.
3. 대조기는 저장된 자료와 스냅숏만으로 판정한다. 서버에도 OSV에도 접속하지 않는다 (AGT-03).

## 판 이름

OSV는 배포판의 자료를 판보다 잘게 나눈다. RHEL은 저장소마다(`baseos`, `appstream`, `crb` …), SLES는 모듈마다 생태계 이름이 따로 있다. 설치된 rpm이 어느 저장소나 모듈에서 왔는지는 rpm만으로 알 수 없다. 그래서 같은 판의 이름들을 판 이름 하나로 묶어서 저장하고 대조한다 (`Ecosystem.release`).

| 배포판 | os-release | 판 이름 | 묶는 OSV 이름 |
|---|---|---|---|
| Debian | `debian` 12 | `Debian:12` | `Debian:12` |
| Ubuntu LTS | `ubuntu` 22.04 | `Ubuntu:22.04:LTS` | 같은 이름, `Ubuntu:Pro:22.04:LTS` |
| Ubuntu 그 밖 | `ubuntu` 25.10 | `Ubuntu:25.10` | 같은 이름 |
| RHEL | `rhel` 9.4 | `Red Hat:enterprise_linux:9` | `Red Hat:enterprise_linux:9::<저장소>` 전부 |
| Rocky Linux | `rocky` 9.3 | `Rocky Linux:9` | 같은 이름 |
| AlmaLinux | `almalinux` 9.4 | `AlmaLinux:9` | 같은 이름 |
| SLES | `sles`, `sles_sap` 15.5 | `SUSE:Linux Enterprise Server 15 SP5` | `… Server 15 SP5`, `… Server 15 SP5-LTSS`, `… Server for SAP Applications 15 SP5`, `… Module for <모듈> 15 SP5` |
| openSUSE | `opensuse-leap` 15.6 | `openSUSE:Leap 15.6` | 같은 이름, `openSUSE:Leap 15.6 NonFree` |
| openSUSE | `opensuse-tumbleweed` | `openSUSE:Tumbleweed` | 같은 이름 |
| Alpine | `alpine` 3.20.3 | `Alpine:v3.20` | 같은 이름 |

- 같은 판이라면 저장소나 모듈이 달라도 수정본은 대개 같은 빌드다. 그래서 한 레코드가 같은 판의 여러 저장소나 모듈에 나오면, 그중 하나에서라도 설치된 버전이 수정본 이상이면 취약하지 않다고 본다.
- 묶지 않는 것: RHEL의 EUS·E4S(`rhel_eus`, `rhel_e4s`), Ubuntu FIPS, Leap Micro, SLE Micro. 버전이 다른 흐름을 따른다. EUS에 고정한 RHEL 서버는 본선의 수정본과 비교되므로, 이미 고친 취약점도 취약하다고 나올 수 있다.
- `VERSION_ID`가 없거나(Debian testing, Alpine edge) 형식이 다르면 판 이름을 만들 수 없어 `확인 불가`다. 비슷한 판의 자료를 대신 쓰지 않는다 (VUL-02).

## 패키지 이름과 버전

OSV가 쓰는 이름을 따른다.

| 수집기 | 배포판 | 이름 | 버전 |
|---|---|---|---|
| dpkg | Debian, Ubuntu | 소스 패키지 | 소스 버전 |
| rpm | RHEL, Rocky, Alma | 바이너리 패키지 | `epoch:version-release` (epoch 0은 생략) |
| rpm | SLES, openSUSE | 소스 rpm | `version-release` |
| apk | Alpine | origin | apk 버전 |

- 설치가 끝나지 않은 deb(`half-configured`, `unpacked`, `triggers-pending` 등)도 설치된 것으로 본다. 파일이 이미 있어 실행될 수 있고, apt도 그렇게 본다. `not-installed`와 `config-files`만 뺀다.
- 목록 명령이 오류 없이 끝났어도 패키지가 하나도 없으면 확인 불가다. 그대로 두면 대조할 것이 없어 이상 없는 서버로 보인다. 이름이나 버전을 읽지 못한 줄은 개수를 확인 불가로 남긴다 (CHK-04).
- rpm의 `gpg-pubkey`는 rpm이 믿는 키라서 뺀다. 소스 rpm의 이름이 없는 다른 패키지는 자기 이름을 소스로 본다.
- 서명된 커널(`linux-signed-*`)은 커널 이름(Debian은 `linux`나 `linux-6.1`(Debian 11의 새 커널), Ubuntu는 `linux-hwe-6.8`처럼 `-signed`만 뺀 이름)으로 바꾼다. Debian의 서명 소스는 `6.1.76+1`처럼 버전이 따로 있어서, 바이너리 버전(`6.1.76-1`)을 쓴다.
- 버전 비교는 각 패키지 관리자의 알고리즘을 그대로 옮겼다: dpkg의 `verrevcmp`, rpm의 `rpmvercmp`(물결표와 캐럿 포함), apk-tools의 `version.c`.

### 실행 중인 커널만 (VUL-02)

| 수집기 | 규칙 |
|---|---|
| dpkg | 설치된 `linux-image-*`의 소스를 커널 소스로 본다. 그 소스에서 나온 패키지 중 `linux-image-<uname -r>`과 버전이 같은 것만 남긴다. 실행 중이 아닌 커널, 그 모듈과 헤더, 최신 커널을 따라가는 메타패키지가 빠진다 |
| rpm | 소스가 `kernel` 또는 `kernel-*`인 패키지 중 `uname -r`과 맞는 것만 남긴다. RHEL은 `5.14.0-427.13.1.el9_4.x86_64`, SUSE는 `5.14.21-150500.55.39-default` 꼴이다. SUSE의 `kernel-default-base`는 커널의 release 뒤에 자기 release를 붙이므로(`150500.55.39.1.150500.6.17.2`), 서비스 팩 코드(`150500`)가 다시 나오는 곳 앞까지를 커널의 release로 본다. 펌웨어(`kernel-firmware`)와 라이브 패치(`kernel-livepatch-*`)는 커널로 보지 않는다 |
| apk | `linux-<flavor>`(lts, virt, edge …)를 커널로 본다. apk는 커널을 한 버전만 두므로, 업그레이드한 뒤 재시작하지 않았으면 설치된 패키지는 실행 중인 커널이 아니다. 그때는 `uname -r`(`6.6.31-0-lts`)에서 버전(`6.6.31-r0`)을 읽는다 |

커널 패키지가 설치되어 있는데 실행 중인 커널의 패키지가 없으면 `확인 불가`(이유 `incomplete`)다. 커널 패키지가 하나도 없으면(컨테이너) 커널은 보고하지 않는다. 라이브 패치로 고친 취약점은 구분하지 못한다.

## 자료 받기 (VUL-01)

- 출처는 `https://osv-vulnerabilities.storage.googleapis.com/<생태계>/`의 `all.zip`, `modified_id.csv`, `<레코드 id>.json`이다. 요청에는 생태계 이름과 레코드 id만 들어간다. 서버 이름, 주소, 패키지 목록은 보내지 않는다.
- 같은 생태계의 판들(예: Ubuntu 20.04와 22.04)은 한 번 받아서 함께 넣는다 (`AdvisoryStore.replace_releases`).
- 처음에는 `all.zip`을 받는다. 그 뒤에는 `modified_id.csv`에서 마지막 갱신 1시간 전 이후에 바뀐 레코드를 하나씩 받는다. 1시간은 이 컴퓨터의 시계가 빠를 때를 위한 것이고, 같은 변경을 두 번 넣어도 결과는 같다.
- 바뀐 레코드가 그 생태계 전체 레코드의 10% 이상이면 `all.zip`을 다시 받는다 (2026-12-16 정함). 레코드를 하나씩 받는 양이 압축본과 같아지는 지점이 Ubuntu 11%, SUSE 23%, Debian 26%였다. 하루 사이 Ubuntu는 11%, 일주일 사이 SUSE는 99%가 바뀐 적이 있다.
- 바뀐 레코드는 그 레코드가 판에 가졌던 것을 통째로 바꾼다. 철회된 레코드, 사라진 레코드, 더는 그 판에 해당하지 않는 레코드는 빠진다.
- 한 생태계가 실패하면 그 생태계는 이전 자료를 그대로 두고, 나머지는 계속 갱신한다. 실패는 보고서에 `확인 불가 (advisories outdated)`로 남는다.

### 저장

- 데이터 폴더의 `advisories.db`(SQLite)에 둔다. 공개 자료이고 언제든 다시 받을 수 있어서, 이력을 쌓는 Postgres와 나눴다.
- 한 번의 갱신은 한 트랜잭션이다. 내려받기가 중간에 끊기면 되돌려서 이전 자료가 남는다. WAL 모드라서 갱신하는 동안에도 다른 점검이 읽을 수 있다.
- 판마다 마지막 갱신 시각을 둔다. 받았는데 레코드가 0건인 판은 `확인 불가 (OSV has no data for it)`다.
- 레코드마다 OSV의 공개 시각(`published`, UTC)을 둔다 (AGT-05, 2026-12-20). 새 취약점 분류(`vuln-agent classify`)가 기준일과 비교한다. 없거나 읽을 수 없으면 비워 두고, 그 때문에 갱신이 멈추지 않는다.
- 판마다 자료 형식 번호(`releases.format`)를 둔다. 공개 시각을 두기 전에 받은 판(형식 0)은 바뀐 레코드만 받으면 나머지 레코드에 공개 시각이 없으므로, 다음 갱신 때 한 번 `all.zip`을 다시 받는다 **(제안)**. 그동안에도 대조는 받아 둔 자료를 그대로 쓴다. 형식 2는 심각도를 둔다(#39). 형식 3은 설명을 둔다. 형식이 바뀐 뒤의 첫 점검은 자료를 한 번 다시 받는다.
- **설명 (2026-12-23):** 레코드가 왜 취약한지를 적은 `details`를 `texts` 표에 레코드마다 한 번만 둔다. 패키지마다 두면 Ubuntu 커널 레코드 하나가 백 번 넘게 겹친다. 8,000자를 넘으면 자른다. 전에는 `summary`만 저장했는데, Debian, Ubuntu, Alpine은 `summary`를 비우고 `details`에만 이유를 적는다. 그래서 화면에도 분류 모델에도 이유가 없었다.
  - `VulnerabilityTexts`가 번호 하나의 설명을 찾는다. 설명이 있는 레코드를 먼저 쓰고, 없으면 NVD를, DSA나 RHSA처럼 CVE만 적은 권고문이면 그 CVE의 설명을 10개까지 쓴다. 서버에도 인터넷에도 묻지 않는다.
  - 실제 자료로 재면 Debian은 61,253건 중 59,381건에 설명이 있고, Red Hat은 2,626건 모두 없다(2026-12-23). DB는 Debian 12 하나로 94MB다.
- CISA KEV 목록(CVE 번호만)은 분류 명령이 받아 데이터 폴더의 `kev.json`에 받은 시각과 함께 둔다. 요청에는 아무 정보도 들어가지 않는다. 정기 점검은 받지 않는다.
- 2026-12-16 기준 압축본은 Debian 92MB, Ubuntu 956MB, Red Hat 31MB, SUSE 53MB, Alpine 10MB다. Debian 12, Debian 9, Alpine 3.20을 받은 DB는 22MB였다.

### NVD (#108)

OSV에 없는 소프트웨어를 대조하려고 NVD의 기록도 데이터 폴더의 `nvd.db`에 받아 둔다. 처음 저장하는 데 몇 분이 걸리고 그동안 파일이 잠기므로, 점검이 쓰는 `advisories.db`와 나눴다. 배포판 밖 저장소의 deb와 rpm 중 검토한 대응표에 있는 것을 NVD로 대조한다. 받기, 저장, 대조는 [NVD로 대조하기](nvd-matching.md)에 있다. 대응표에 있는 패키지가 있는 서버를 점검할 때만 받는다.

## 대조

- 레코드마다, 같은 판의 OSV 생태계(저장소, 모듈, Ubuntu Pro)마다 나온 항목이 모두 설치된 버전을 포함할 때만 취약하다.
- 한 레코드가 같은 OSV 생태계에 같은 패키지를 여러 번 적으면, 그 항목들은 범위 하나의 목록으로 본다. 그중 하나라도 설치된 버전을 포함하면 그 생태계에서 취약하다. GitHub의 레코드(GHSA)는 취약한 범위마다 항목을 따로 둔다. 예를 들어 guzzle의 GHSA-w248-ffj2-4v5q는 4.0.0~6.5.7과 7.0.0~7.4.4를 두 항목에 적는다. 2026-12-20 전에는 이런 항목도 저장소처럼 "모두 포함할 때만"으로 읽어서, PyPI와 npm에서도 두 번째 범위의 버전을 놓쳤다.
- 범위는 OSV의 `introduced`, `fixed`, `last_affected`를 차례로 짝지어 읽는다. Alpine처럼 `fixed`가 연달아 나오면 첫 번째에서 닫힌다. 비교할 수 있는 범위가 없으면(git 커밋 범위) 나열된 `versions`와 같은 버전만 해당한다.
- 수정 상태는 구독 없이 받을 수 있는 수정본이 있으면 `available`(가장 낮은 수정본), Ubuntu Pro에만 있으면 `ubuntu pro only`, 없으면 `none`이다. 보고서는 이 셋을 나눠 보여 준다.
- 비교할 수 없는 버전은 그 패키지만 `확인 불가 (incomplete)`다. 자료가 없는 판의 패키지들은 `확인 불가 (no advisory data)` 하나로 묶는다.
- 같은 입력이면 결과와 그 순서가 같다 (AGT-03).

## 심각도

발견마다 심각도(`매우 높음`, `높음`, `보통`, `낮음`)를 붙인다(#39, 2026-12-22 정함). 코드가 취약점 레코드에서 읽고, 모델은 쓰지 않는다(AGT-03). 판정은 바꾸지 않는다.

1. 패키지를 내놓는 쪽이 매긴 것을 먼저 쓴다. 그 배포판이 패키지를 어떻게 빌드하고 쓰는지 알기 때문이다. Ubuntu의 우선순위, GitHub 레코드의 `database_specific.severity`, AlmaLinux 보안 공지(`ALSA-`) 제목 앞의 말이 있다.
2. 없으면 CVSS 벡터에서 계산한다. 레코드에 있는 가장 새 CVSS 버전을 쓰고, 같은 버전이 여럿이면 높은 것을 쓴다. 계산은 `cvss` 라이브러리가 한다.
3. NVD로 찾은 발견은 NVD 레코드의 `baseSeverity`를 쓴다. NVD가 매긴 것을 다른 곳이 매긴 것보다 먼저 쓴다.
4. 아무것도 없으면 비워 둔다. `낮음`으로 바꾸지 않는다. 목록에서는 `높음`과 `보통` 사이에 둔다. 아직 아무도 매기지 않은 새 취약점이 덜 중요한 것 뒤로 밀리지 않게 하려는 것이다.

순서는 악성, 고칠 수 있는지, 심각도 차례다. 관리자는 정한 날까지 심각도를 낮춰 보이게 할 수 있다([AGT-04](../requirements/AGT-04-model-check-limits.md)).

2026-12-22에 레코드를 6천 개까지 뽑아 세어 보니 Alpine과 Rocky Linux는 대부분, Debian의 CVE 레코드는 약 5분의 4에 심각도가 있었다. Debian의 DSA·DLA 공지에는 없다. 심각도를 넣기 전에 받은 자료는 다음 점검 때 처음부터 다시 받고, 저장된 발견의 심각도는 그 서버를 다시 판정할 때 채워진다.

## 쓰는 중인지 (#99)

과거 취약점은 수만 건이라 취약점마다 모델에 묻지 않는다. 대신 코드가 발견마다 "그 취약점이 든 것이 이 서버에서 돌고 있는가"를 붙인다(`Finding.exposure`, 2026-12-22 정함). 모델도 관리자의 검토도 필요 없다(AGT-03).

| 무엇 | 어떻게 아는가 | 붙는 말 |
|---|---|---|
| 커널 CVE | 커널 팀의 CVE 기록에 적힌 고친 소스 파일 → 그 파일이 들어가는 모듈 → 스냅숏의 `kernel.modules` | 모듈이 올라와 있음(내장 포함), 올라와 있지 않음, 올라오지 못하게 막힘 |
| 서버 프로그램 | 패키지 이름의 서비스 표(`packages/package_services.py`) → 스냅숏의 `services.running` | 서비스 실행 중, 실행 중이 아님 |

**판정은 바꾸지 않는다.** 올라와 있지 않은 모듈은 커널이 필요할 때 스스로 올릴 수 있고, 꺼진 서비스는 다시 켤 수 있다. 그래서 "안전하다"고 쓰지 않고, 알림에서도 빼지 않는다. 고칠 수 있는지와 심각도가 같을 때 쓰는 중인 것을 앞에, 쓰지 않는 것을 뒤에 둘 뿐이다.

**확실할 때만 말한다.** 다음은 비워 둔다(CHK-04).

- 고친 파일 가운데 하나라도 커널 본체에 들어가거나, 표에 없거나, 다른 코드가 함께 쓰는 헤더(`include/`)일 때. 커널 본체의 코드는 늘 돈다.
- 커널 팀의 기록이 없는 CVE. 커널 팀은 2024년부터 CVE를 직접 매겼고 그전 것은 일부만 있다.
- 한 레코드가 CVE 여럿을 묶을 때(DSA, RHSA) 올라온 모듈이 하나도 없는데 모르는 CVE가 섞여 있을 때. 하나라도 올라와 있으면 올라와 있다고 적는다.
- `/opt`에 손으로 깐 프로그램, 컨테이너 안의 패키지, 라이브러리, systemd가 없는 서버의 서비스.

**소스 파일과 모듈의 표**(`advisories/kernel_modules.json`)는 커널의 빌드 파일(Makefile, Kconfig)에서 `scripts/kernel_module_map.py`로 만든다. 4.18, 5.10, 5.15, 6.1, 6.12, 7.4를 함께 읽고, 그 파일이 있는 모든 버전에서 모듈로만 빌드될 때만 넣는다. 커널 버전이 늘면 손으로 다시 만든다. 배포판이 이름을 바꾸거나 따로 넣은 모듈은 모른다.

**커널 CVE 기록**은 [git.kernel.org의 vulns 저장소](https://git.kernel.org/pub/scm/linux/security/vulns.git)의 압축본(약 40MB)에서 파일 이름만 꺼내 데이터 폴더의 `kernel-cves.json`(약 1.3MB)에 둔다. 배포판 자료를 갱신할 때 함께 받되 7일에 한 번만 받는다. 받지 못하면 로그에 남기고 12시간 뒤에 다시 시도한다. 판정에 쓰지 않으므로 서버를 `확인 불가`로 만들지 않는다. 요청에는 아무 정보도 들어가지 않는다(VUL-01).

2026-12-22에 재 보니 커널 CVE 기록 21,348건 가운데 14,231건(67%)의 모듈을 알 수 있었다. Debian 12의 커널에서 고친 버전이 없는 CVE 866건 가운데서는 390건(45%)이다. 349건은 커널 본체나 모르는 파일에 있고, 127건은 기록이 없다.

**매개변수가 있는 점검 모양은 만들지 않는다.** 처음에는 모델이 매개변수가 있는 점검을 쓰게 하려고 했다. 그 모양의 대부분인 "모듈 X가 올라와 있다"와 "서비스가 켜져 있다"는 위에서 코드가 한다. 남은 "설정 K가 V다"는 점검 하나에 취약점 번호를 여럿 다는 것으로 된다([점검 언어](check-language.md)). 그래서 점검 언어의 뜻과 증명을 바꾸지 않는다.

## 언어별 라이브러리

Python, npm, Ruby, PHP, .NET, Java 라이브러리와 Go, Rust 프로그램은 서버의 탐색 위치(`Server.library_roots`, 기본은 `/opt`, `/srv`, `/var/www`, `/home`, `/usr/local`, `/usr/lib`)에서 찾는다. pip, npm, python, node, ruby, gem, bundle, php, composer, dotnet, go, cargo, rustc, java, mvn과 찾은 프로그램은 실행하지 않는다 (VUL-03). Ruby, PHP, .NET은 2026-12-20에, Go, Rust, Java는 2026-12-22에 더했다.

### 탐색

- 생태계마다 탐색 위치에서 `find`를 한 번씩 돌린다. 위치 아래에 따로 마운트된 로컬 파일 시스템도 찾는다.
- 탐색 위치가 링크면 링크가 가리키는 폴더를 그 폴더의 경로로 찾는다. `find`는 받은 링크 안으로 들어가지 않기 때문이다. 결과의 위치도 실제 경로다. 점검 계정이 닿을 수 없는 위치는 `확인 불가 (permission denied)`이고, 없는 위치와 끊어진 링크는 문제로 보지 않는다. 링크가 가리키는 폴더의 경로에 제어 문자나 역슬래시가 있으면 찾지 않고 건너뛴 것으로 센다 (#238, 2026-12-22).
- 네트워크 드라이브(nfs, cifs, sshfs 등)는 `/proc/mounts`의 파일 시스템 종류로 가려 건너뛴다. 이는 `find -fstype`을 쓰지 않으려는 것이다. busybox의 find에는 그 옵션이 없다. 건너뛴 드라이브는 "점검하지 않은 것"에 나온다.
- `nice -n 19`, `ionice -c 3`으로 낮은 우선순위로 돌리고, `timeout`으로 끊는다. Python과 npm은 각각 5분이다 (2026-12-17 정함). Ruby, PHP, .NET도 각각 5분으로 두었다 **(제안)**. Go와 Rust는 함께 5분이고, Java도 5분이다 (2026-12-22 정함). 위치마다 끝나면 표시를 출력한다. 그래서 시간이 다 되었을 때 어느 위치를 다 못 봤는지 알고, 찾은 것은 그대로 쓴다.
- 일곱 탐색은 차례로 돈다. 탐색 위치를 일곱 번 훑고, 모두 시간을 다 쓰면 35분이 걸린다. 한 번 훑으며 모든 생태계를 함께 찾으면 디스크를 덜 읽지만, 생태계마다 명령과 시간 제한을 나눈 지금 구조를 바꿔야 한다 (정하지 않음).
- 읽을 수 없는 디렉터리(다른 사용자의 홈 등)는 `확인 불가 (permission denied)`다. 디렉터리 이름(10개까지, 나머지는 개수)과 함께 "the scan account may not read …, so libraries there are not checked"라는 이유를 보인다. 그 안에 라이브러리가 있을 수 있어서 "점검하지 않은 것"으로 옮기지 않았다 (2026-12-17 정함). sudo 규칙과 허락이 있으면 그 안의 Python 패키지와 Ruby gem을 root로 이름만 찾는다 ([설계](root-library-reads.md), #5). 탐색 중에 지워진 파일은 문제로 보지 않는다.
- 탐색 위치는 서버 등록에서만 오고, 스크립트의 인자로 넘어간다. 절대 경로가 아니면 명령을 만들지 않는다. `-delete` 같은 값을 `find`가 동작으로 받지 않게 하기 위해서다.
- 폴더 이름은 서버에 계정이 있는 사람이면 누구나 정할 수 있다. 줄바꿈이나 구분 문자가 든 이름은 탐색 출력의 다른 줄로 보일 수 있으므로, `find`가 이름에 제어 문자가 있는 폴더에 들어가지 않고 이름 없이 `#skipped`만 내보낸다. 찾는 이름의 파일도 같다. 마운트 지점의 이름도 같다. 몇 개를 건너뛰었는지 `확인 불가`로 보인다 (SEC-06).
- 찾은 파일은 일반 파일이거나 그 링크일 때만 읽는다. 아니면 경로만 내보내고, 읽지 못한 파일로 센다. 탐색 하나가 내보내는 양은 64 MiB까지다.

| 생태계 | 무엇을 읽는가 | 이름과 버전 | 배포판이 설치한 것 |
|---|---|---|---|
| PyPI | `*.dist-info`, `*.egg-info` 폴더의 이름 | `requests-2.31.0.dist-info`의 이름에서. 옛 egg-info의 `-py2.7`은 뺀다 | `/usr/lib/python3*`, `/usr/lib64/python3*` 아래는 `INSTALLER`가 pip나 uv일 때만 넣는다 |
| npm | `node_modules/<이름>/package.json`, `node_modules/@<범위>/<이름>/package.json` | 내용에서 `name`, `version`만 꺼내고 나머지는 버린다 (CHK-06) | `/usr/share/nodejs`, `/usr/lib/nodejs`는 뺀다 |
| RubyGems | `specifications/*.gemspec`, `specifications/default/*.gemspec` 파일의 이름. 내용은 읽지 않는다 | `nokogiri-1.15.4-x86_64-linux.gemspec`의 이름에서. 이름에 `-`와 숫자가 들 수 있어서, `-` 뒤의 조각 중 처음으로 버전 꼴이면서 뒤가 비었거나 글자로 시작하는(플랫폼) 것을 버전으로 본다. 플랫폼은 뺀다 | `/usr/share/rubygems-integration`, `/usr/lib/<아키텍처>/rubygems-integration`(Debian, Ubuntu의 `ruby-*`), `/usr/share/gems`(Red Hat의 `rubygem-*`), `/usr/lib64/ruby`(SUSE)는 뺀다. `/usr/lib/ruby` 아래(Debian, Ubuntu, Alpine의 Ruby가 가진 gem)는 `cache/<이름>.gem`이 있을 때만 넣는다 |
| Packagist | 프로젝트마다 `vendor/composer/installed.json` | 내용에서 패키지마다 `name`, `version`만 꺼내고 나머지는 버린다 (CHK-06). Composer 2의 `{"packages": [...]}`와 Composer 1의 목록을 모두 읽는다 | `/usr/share` 아래는 뺀다 |
| NuGet | `*.deps.json` | 내용의 `libraries`에서 `type`이 `package`인 항목의 `이름/버전` 키만 꺼낸다. `runtimepack`(자체 포함 앱이 싣고 다니는 런타임)은 앞의 `runtimepack.`을 떼고 넣는다 **(제안)**. `project`, `reference`, `referenceassembly`는 패키지가 아니라서 뺀다 | `/usr/lib/dotnet`(Ubuntu, Alpine), `/usr/lib64/dotnet`(Red Hat), `/usr/share/dotnet`(Microsoft 저장소의 패키지)는 뺀다 |
| Maven | `*.jar`, `*.war`, `*.ear` 파일의 이름 목록과, 그 안의 `META-INF/maven/<groupId>/<artifactId>/pom.properties`, 안쪽 jar에 든 `pom.properties`의 이름. 압축은 풀지 않는다 (2026-12-22 정함) | 아래 [Java](#java) | `/usr/share/java`, `/usr/share/maven-repo`(Debian의 `lib*-java`), `/usr/lib/jvm`(JDK)은 뺀다 (2026-12-22 정함) |

- 내용을 읽는 `package.json`, `installed.json`, `deps.json`은 한 파일에 1MiB까지만 읽는다. 잘렸거나 JSON으로 읽을 수 없는 파일은 개수를 `확인 불가`로 보인다. 패키지가 수백 개인 Composer 프로젝트의 `installed.json`은 1MiB를 넘을 수 있고, 그런 프로젝트는 `확인 불가`가 된다.
- 위치는 패키지가 있는 폴더다. `site-packages`, `node_modules`, gem 홈(`specifications`가 든 폴더, 예: `vendor/bundle/ruby/3.2.0`), Composer의 `vendor`, `deps.json`이 든 앱 폴더다. 같은 라이브러리가 여러 곳에 있으면 각각 보고한다 (VUL-04).
- Yarn PnP처럼 `node_modules`를 만들지 않는 설치는 찾지 못한다 (VUL-03 미정 사항).
- Bundler가 git에서 받은 gem(`bundler/gems/<이름>-<커밋>`)은 버전이 없어 찾지 않는다. PyPI의 개발용 설치와 같다.
- Composer의 `dev-main`, `1.0.x-dev` 같은 dev 버전은 브랜치의 어느 커밋이라 범위와 비교할 수 없다. 패키지는 찾아 두고, 그 패키지의 레코드가 있으면 `확인 불가 (the version cannot be compared)`다. 레코드가 없으면 나오지 않는다.
- `deps.json`은 앱을 빌드할 때의 패키지 목록이다. 실행할 때는 .NET이 공유 프레임워크의 더 새 어셈블리를 쓸 수 있어서, 이미 고쳐진 것이 취약하다고 나올 수 있다. 직접 설치한 .NET(`dotnet-install.sh`로 `~/.dotnet`, `/opt/dotnet` 등)의 `Microsoft.NETCore.App.deps.json`은 런타임 패키지(`Microsoft.NETCore.App.Runtime.linux-x64`)를 적어서 런타임의 취약점도 찾는다. 직접 설치한 SDK의 도구가 든 `deps.json`도 찾는다.

배포판이 설치한 것을 가린 근거다 (2026-12-20에 확인).

- Debian 12의 `libruby3.1`은 Ruby의 기본 gem(`specifications/default`)과 함께 싣는 gem(`rake`, `minitest`, `net-imap` 등)을 `/usr/lib/ruby/gems/3.1.0/specifications`에 두고, `cache`에 `.gem`을 두지 않는다. `ruby-rack` 같은 패키지는 `/usr/share/rubygems-integration/all/specifications`, 컴파일하는 `ruby-nokogiri`는 `/usr/lib/x86_64-linux-gnu/rubygems-integration/3.1.0/specifications`에 둔다.
- Debian과 Ubuntu에서 root로 `gem install`하면 `/var/lib/gems/<버전>`에 설치된다. 기본 탐색 위치가 아니라서, 서버 등록에서 탐색 위치에 더해야 찾는다 (VUL-03 미정 사항).
- Alpine의 Ruby는 gem 폴더가 `/usr/lib/ruby/gems/<버전>`이고, root로 `gem install`해도 같은 곳에 설치한다. Alpine의 `ruby`와 `ruby-*` 패키지는 만들 때 `cache`를 지우고, `gem install`은 `.gem`을 `cache`에 남긴다. 그래서 `cache`에 `.gem`이 있는 것만 사용자가 설치한 것으로 본다. 사용자가 `cache`를 지웠으면 그 gem은 놓친다. 이 확인은 파일이 있는지만 보고 내용은 읽지 않는다.
- Debian 12에서 `vendor/composer/installed.json`을 싣는 패키지(mediawiki, zabbix-frontend-php, dokuwiki, icingaweb2 등)는 모두 `/usr/share` 아래에 둔다. 배포판의 `php-*` 라이브러리는 Composer 없이 `/usr/share/php`에 설치되어 `installed.json`이 없다. `/usr/share`는 기본 탐색 위치가 아니다.
- Ubuntu 24.04의 `dotnet8` 패키지들은 `deps.json`을 모두 `/usr/lib/dotnet` 아래에 둔다.

### Go와 Rust 프로그램 (2026-12-22 정함)

Go와 Rust는 라이브러리를 실행 파일 안에 넣어 빌드하므로, 라이브러리의 설치 기록이 서버에 따로 남지 않는다. 그래서 실행 파일에 적힌 목록을 읽는다. 두 언어를 `commands.find_programs` 하나로 찾아 탐색 위치를 한 번만 훑는다.

| 무엇 | 정한 것 |
|---|---|
| 읽을 파일 | 탐색 위치 아래에서 누구든 실행할 수 있고 64KiB보다 큰 ELF 파일. 32비트와 64비트, 두 바이트 순서를 모두 읽는다. `/opt`나 `/usr/local/bin`만 보지 않고 다른 언어처럼 탐색 위치 전부를 본다 |
| 읽는 곳 | 파일 전체를 읽지 않는다. ELF의 구역 표를 `od`로 읽고, `.go.buildinfo`, `.dep-v0`, `.comment` 구역만 1MiB까지 읽는다. 그래서 제안에 있던 파일 크기 상한은 두지 않는다. `/usr/bin`과 `/usr/lib64`를 통째로 훑는 데 약 5초가 걸렸다 (2026-12-22) |
| Go | Go 1.18부터 `.go.buildinfo`에 Go 버전과 모듈 목록을 그대로 적는다. 다른 모듈로 바꾼 것(`=>`)은 바꾼 쪽을 넣고, 폴더로 바꾼 것과 버전이 `(devel)`인 것은 앱 자신의 코드라서 뺀다 |
| Go 표준 라이브러리 | 대조한다. 모든 Go 프로그램에 들어 있고 `net/http` 같은 곳의 취약점이 많다. 빌드한 Go의 버전으로 OSV의 `stdlib`과 대조한다. `go1.22rc1`은 `1.22.0-rc.1`로 바꾼다 |
| Rust | `cargo auditable`로 빌드한 프로그램의 `.dep-v0`에서 `source`가 crates.io인 크레이트를 읽는다. 빌드할 때만 쓴 것(`kind`가 `build`)은 뺀다. `cargo install`이 남기는 `.crates2.json`에서 설치한 도구의 이름과 버전도 읽는다 |
| `Cargo.lock` | 읽지 않는다. 소스의 기록이라 서버에서 도는 것과 다를 수 있다. 다른 언어의 lock 파일도 읽지 않는다. `~/.cargo/registry`에는 받아 둔 소스마다 하나씩 있어 잘못 찾는 것도 많다 |
| 서버를 떠나는 것 | 모듈과 크레이트의 이름과 버전, Go 버전, 주 패키지의 경로. Go의 빌드 설정(`build` 줄)은 `-ldflags="-X main.token=…"`처럼 비밀 값이 들 수 있어 서버의 셸에서 버린다. `.dep-v0`는 압축된 채로 나와 수집기에서 이름과 버전만 남기고 버린다. 8MiB보다 크게 풀리면 읽지 않는다 |
| 배포판이 설치한 것 | dpkg, rpm, apk가 주인을 아는 파일은 뺀다. 탐색 위치가 링크면 실제 경로와, 등록한 위치에서 시작하는 경로로 모두 묻는다. dpkg는 패키지에 적힌 경로로만 안다. 배포판 밖 저장소의 패키지는 지금처럼 패키지로 다룬다 |
| Go 도구 모음 | `pkg/tool` 아래의 컴파일러와 링커는 빼고 `bin/go`로 한 번만 보고한다 |
| 위치 | 프로그램의 경로. `cargo install`의 기록은 그 폴더 |
| 버전 비교 | SemVer 2.0. GitHub의 기록에 `0.46`처럼 숫자가 모자란 버전이 있어 빠진 숫자는 0으로 본다. 앞의 `v`는 떼고, `+incompatible`은 비교하지 않는다. 의사 버전은 날짜 순서가 된다 |

목록이 없는 프로그램은 안전하다고 하지 않고 "점검하지 않은 것"에 경로를 보인다 (CHK-07).

- Go 1.18보다 오래된 Go로 빌드한 프로그램. 모듈 목록이 다른 곳에 있어 읽지 않는다.
- `cargo auditable` 없이 빌드한 Rust 프로그램. 대부분의 Rust 프로그램이 그렇다. `.comment`에 남은 rustc의 이름으로 알아낸다. 이 이름도 지운 프로그램은 알 수 없다.
- UPX로 압축한 것처럼 구역 표가 없는 프로그램. 무슨 언어인지도 알 수 없다.

실행은 되지만 읽을 수 없는 파일은 `확인 불가 (permission denied)`, 목록이 깨졌거나 정식 버전이 아닌 Go로 빌드한 것은 `확인 불가 (incomplete)`다. 모듈이 취약한 함수를 실제로 부르는지는 판단하지 않는다.

2026-12-22에 진짜 프로그램으로 확인했다. Go 1.26으로 amd64, 386, arm64, s390x, PIE, 심볼을 지운 것을 빌드해 `go version -m`과 같은 모듈이 나왔고, `cargo auditable` 0.7.8로 빌드한 것에서 크레이트를 찾았다. Debian의 dash와 mawk, Alpine의 busybox로 돌려도 결과가 같았다.

### Java

2026-12-22에 #13 담당자가 정한 것은 다음과 같다.

- 압축 파일(jar, war, ear)의 이름 목록과 그 안의 `META-INF/maven/*/*/pom.properties`는 읽어도 된다. 압축을 디스크에 풀거나 임시 파일을 만들지 않고, java와 mvn을 실행하지 않고, root로 실행하지 않는다.
- 압축이 있는데 쓸 수 있는 `unzip`이 없으면 `확인 불가`다. "점검하지 않은 것"이 아니다. 이유에 "unzip is not installed, so N Java archives were not read, and libraries in them are not checked"처럼 까닭과 개수를 적는다. 압축이 없는 서버에는 이 확인 불가가 나오지 않는다.
- 안쪽 jar(fat jar의 `BOOT-INF/lib`, war의 `WEB-INF/lib`, ear 안의 jar)는 파일 이름에서 artifactId와 버전을 안다. groupId는 안쪽 jar에 적힌 것을 쓰고, 적혀 있지 않으면 OSV Maven 자료에서 찾는다(아래 [대조](#대조-1)). 이를 위해 안쪽 jar의 내용을 한 번 읽어도 된다.
- 시간 제한은 5분이다. `/usr/share/java`, `/usr/share/maven-repo`, `/usr/lib/jvm`은 뺀다. 버전은 Maven의 `ComparableVersion`으로 비교한다.

만든 방법이다.

- 명령은 `find_java_packages` 하나다. `find`로 `*.jar`, `*.war`, `*.ear`를 찾고, 파일마다 한 번 열어 둔 뒤 `unzip -l /dev/fd/3`(zip 끝의 중앙 디렉터리에 든 이름 목록)을 읽는다. 목록에 `META-INF/maven/<groupId>/<artifactId>/pom.properties`가 있으면 `unzip -p /dev/fd/3 <그 이름>`으로 그 파일만 표준 출력으로 읽는다. 안쪽 jar도 아래처럼 하나씩 `unzip -p`로 읽는다. 쓰는 `unzip` 옵션은 이 둘뿐이다. `unzip`에 경로 대신 열어 둔 파일을 주는 까닭은 둘이다. 목록을 읽는 동안 누가 그 경로를 이름 붙인 파이프로 바꿔도 `unzip -p`가 5분 제한까지 기다리지 않는다. 경로에 든 `[`, `]`, `*`, `?`를 Info-ZIP `unzip`이 와일드카드로 읽지도 않는다. 그래서 이런 경로의 압축도 그대로 읽는다. Info-ZIP과 busybox의 `unzip`은 `-l`의 출력 모양이 같아서 둘 다 읽는다. busybox 1.25 전에는 이름 위의 줄표 줄이 공백으로 시작하는데 그것도 읽는다. busybox에는 `-Z1`이 없어서 쓰지 않았다 **(제안)**. busybox는 실제 서버로 시험하지 않았다.
- `pom.properties`는 64KiB까지 읽고 **(제안)**, 서버의 awk에서 `groupId`, `artifactId`, `version` 세 키의 값만 꺼낸다. 다른 줄(비밀번호 같은 값이 있을 수 있다)은 서버에서 버린다 (CHK-06, SEC-04). 값은 글자, 숫자, `._+~-`만 받고 200자까지다 **(제안)**. `${project.version}`처럼 채워지지 않은 값은 버린다. 같은 키가 여러 번 나오면 `java.util.Properties`처럼 마지막 값을 쓰고, 마지막 값을 버리면 그 키는 없다. 64KiB 안에 세 키가 다 없으면 그 압축은 읽지 못한 것으로 센다. 그룹이나 아티팩트 이름에 글자, 숫자, `._-` 말고 다른 글자가 든 `pom.properties` 경로는 읽지 않고 `#skipped`로 센다. 셰이드한 jar에 든 여러 `pom.properties`도 하나씩 읽는다.
- 압축 안 이름이 `.jar`로 끝나면 안쪽 jar다. 파일 이름(`log4j-core-2.14.1.jar`)에서 `-`로 나눈 조각 중 마지막으로 점이 든 숫자 조각(없으면 숫자로 시작하는 마지막 조각)부터 버전으로 보고, 그 바로 앞의 숫자 조각(`[0-9][0-9.]*`)도 버전에 넣는다(`foo-2.0.0-20230101.123456-1.jar`는 `foo`, `2.0.0-20230101.123456-1`). 앞은 artifactId로 본다(`log4j-core`, `2.14.1`). 숫자 조각이 없으면 `r09` 같은 조각부터 버전이다(`guava-r09.jar`). `-linux-x86_64` 같은 플랫폼 꼬리와 `-jdk15` 같은 JDK 꼬리는 뗀다 **(제안)**. Maven Central에는 json-lib 2.4가 `json-lib-2.4-jdk15.jar`로만 있어서, 꼬리를 떼지 않으면 버전이 `2.4-jdk15`가 되어 `2.4`까지 해당하는 기록을 놓친다. 위치는 `<바깥 파일>!/<안쪽 경로>`다(`/srv/shop/shop.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar`).
- 안쪽 jar의 groupId는 안쪽 jar에 든 `META-INF/maven/<groupId>/<artifactId>/pom.properties`라는 이름에서 안다. zip은 안에 든 파일의 이름을 압축하지 않고 그대로 적어 두므로, 안쪽 jar를 다시 풀지 않아도 이름이 보인다. 안쪽 jar마다 `unzip -p /dev/fd/3 <그 이름>`으로 표준 출력으로 읽고, 서버의 `grep -a -o`에서 이 이름만 남긴다. 디스크에 쓰지 않고, 안쪽 `pom.properties`의 내용은 읽지 않는다. 그 jar의 파일 이름에서 안 artifactId에 groupId가 하나만 적혀 있으면 `groupId:artifactId`로 부르고, 없거나 여럿이면 artifactId로만 부른다 **(제안)**.
- 안쪽 jar를 한꺼번에 읽지 않고 하나씩 읽는 까닭: 한 jar에 적힌 groupId를 다른 jar에 쓰면 안 된다. OkHttp 2(`com.squareup.okhttp`)와 4(`com.squareup.okhttp3`)는 artifactId가 같고, groupId가 적혀 있지 않은 `okhttp-4.9.1.jar`를 옆에 있는 OkHttp 2의 이름으로 부르면 맞는 기록이 없어서 취약한 것을 말없이 지나친다 (CHK-04). Jackson 2와 3처럼 groupId가 다른 두 판을 함께 싣는 앱도 각각 판정한다.
- 이름에 `*`, `?`, `[`, `]`, `\`가 있거나 `-`로 시작하는 안쪽 jar는 `unzip`이 와일드카드나 옵션으로 읽을 수 있어서 groupId를 찾지 않고 파일 이름으로만 안다. 파일 이름이 artifactId와 `-`로 시작하는 것만, groupId는 200자까지, jar마다 10개까지 출력한다 **(제안)**. 셰이드한 다른 라이브러리의 이름은 출력하지 않는다.
- 안쪽 jar를 읽는 비용: 안쪽 jar는 모두 끝까지 읽는다. jar 140개가 든 128MB fat jar 하나에 1.5초쯤 걸렸다(2026-12-22 실측, 클라우드 컨테이너). `grep`은 한 줄을 메모리에 담으므로, 같은 글자 수 GB를 압축한 jar가 서버의 메모리를 쓰지 못하게 `ulimit -v`로 256MiB까지만 준다 **(제안)**. 넘으면 그 안쪽 jar의 groupId만 모르고, 나머지는 그대로 찾는다. 읽는 크기에는 상한이 없다. 풀면 수십 GB가 되는 안쪽 jar가 있으면 5분 제한에 걸리고, 못 본 위치는 `확인 불가`로 보인다.
- 바깥 jar에 `pom.properties`가 없으면(Gradle로 빌드한 jar 등) 바깥 jar도 파일 이름으로 안쪽 jar처럼 다룬다 **(제안, 정하지 않음)**. 펼친 war의 `WEB-INF/lib/*.jar`가 여기에 든다. Spring Framework처럼 Gradle로 빌드한 라이브러리는 `pom.properties`가 없어서, 이것이 없으면 펼친 war의 `spring-beans-5.3.17.jar`를 놓친다. 회사 안에서 만든 모듈의 이름이 `main`, `cli`, `common`처럼 흔한 낱말이면 남의 패키지와 이름이 같을 수 있다. 그래서 파일 이름으로만 아는 jar는 배포된 버전일 때만 취약하다고 보고한다(아래 [대조](#대조-1)).
- 한 압축에서 안쪽 jar와 `pom.properties`는 합쳐 1,000개까지 본다 **(제안)**. 건너뛴 이름도 이 수에 든다. 클래스 파일 같은 다른 이름은 세지 않는다. 넘으면 그 압축은 "N Java archives hold more than 1000 libraries, and the rest are not checked"라는 `확인 불가`다.
- 열 수 없는 압축, 깨진 압축, 암호가 걸린 `pom.properties`, 세 키가 64KiB 뒤에 있는 `pom.properties`, 이름이 하나도 없는 빈 zip은 읽지 못한 것으로 세어 "N Java archives could not be read"라는 `확인 불가`다. 빈 zip을 이렇게 세는 것은 Info-ZIP이 빈 zip을 오류로 보기 때문이다 **(제안)**. Info-ZIP `unzip`은 암호를 표준 입력이 아니라 터미널에서 묻는데, 점검의 SSH 실행에는 터미널이 없어서 그 항목을 건너뛰고 바로 끝난다. 표준 입력도 `/dev/null`로 둔다. 점검이 SSH 세션에 터미널을 요청하면 이런 압축에서 5분 제한까지 기다리게 되므로, 이 탐색은 터미널 없이 실행해야 한다.
- 안쪽 이름에 제어 문자, ASCII 밖 글자, `^`(Info-ZIP이 제어 문자를 보이는 꼴), `?`(Fedora와 busybox의 `unzip`이 그런 글자를 보이는 꼴)가 들거나 1,000자를 넘으면 **(제안)** 그 이름만 건너뛰고 센다 (SEC-06). 서버의 출력에서 한 압축의 경로가 쓸 수 없는 글자를 담고 있으면 그 압축은 줄 수와 상관없이 한 번만 센다.
- 서버를 떠나는 것은 압축 경로, 안쪽 jar의 이름, 세 키의 값, 안쪽 jar에 적힌 그 jar의 groupId와 artifactId, 압축마다 읽은 결과(`listed`, `cut`, `unreadable`, `nounzip`)뿐이다.
- ear 안의 war 안에 든 jar처럼 두 겹 안쪽은 읽지 않는다. 안쪽 압축을 풀어야 하기 때문이다. 이름을 바꿨거나 이름에 버전이 없는 안쪽 jar, 셰이드하면서 `pom.properties`를 지운 라이브러리도 놓친다. JDK 자체의 취약점은 이 방법으로 찾지 못한다.

### 대조

- PyPI는 PEP 440(`packaging.version`), npm은 SemVer 2.0으로 비교한다.
- RubyGems는 `Gem::Version`의 규칙으로 비교한다. 숫자 조각과 글자 조각으로 나눠 앞에서부터 비교하고, 끝에 붙은 0은 세지 않는다(`1.0.0` = `1`). 글자 조각은 숫자보다 작아서 글자가 든 버전은 정식 판보다 이르다(`1.0.a` < `1.0.rc1` < `1.0`). `-`는 `.pre.`로 읽는다.
- Packagist는 Composer의 규칙으로 비교한다. `VersionParser::normalize`처럼 앞의 `v`를 떼고 숫자 네 개와 안정도로 바꾼 뒤(`v5.4` → `5.4.0.0`, `1.0.0RC1` → `1.0.0.0-RC1`), PHP의 `version_compare`로 비교한다. alpha < beta < RC < 정식 < patch다. dev 버전과 브랜치는 비교하지 않는다(위 참고).
- NuGet은 NuGet.Versioning의 규칙으로 비교한다. SemVer 2.0에 숫자를 네 개까지 쓰고, 빠진 숫자는 0이다(`1.0` = `1.0.0.0`). 꼬리표(`-rc.1`)는 대소문자를 가리지 않는다.
- Go와 crates.io는 SemVer 2.0으로 비교한다([위](#go와-rust-프로그램-2026-12-22-정함) 참고).
- Maven은 Maven 3.9.9의 `ComparableVersion`을 옮겨 비교한다 (2026-12-22 정함). `.`과 `-`로 나눈 숫자와 글자 조각을 비교하고, alpha < beta < milestone < rc(cr) < snapshot < 정식(`ga`, `final`, `release`) < sp다. 끝의 0과 정식 꼬리는 세지 않는다(`1.0.0` = `1` = `1-ga`). `a1`, `b2`, `m3`은 `alpha-1`, `beta-2`, `milestone-3`이다. Maven의 시험에 든 순서와 같은 값을 모두 맞춰 보았다.
- 이름은 `Ecosystem.normalize`로 맞춰서 저장하고 찾는다. PyPI는 PEP 503으로 맞춘다. `PyYAML`과 `pyyaml`은 같은 패키지다. Packagist와 NuGet은 저장소가 대소문자를 가리지 않아서 소문자로 맞춘다. `Newtonsoft.Json`과 `newtonsoft.json`은 같은 패키지다. npm과 RubyGems는 대소문자만 다른 이름을 받은 적이 있어서 그대로 둔다. Go 모듈, 크레이트, Maven의 이름도 그대로 둔다. Maven 저장소는 경로로 찾아서 대소문자를 가리고, OSV도 PyPI 말고는 이름을 맞추지 않는다(osv.dev의 `maybe_normalize_package_names`, 2026-12-22에 확인).
- groupId를 모르는 Maven 패키지(이름에 `:`이 없다. groupId가 적혀 있지 않은 안쪽 jar와 `pom.properties`가 없는 바깥 jar)는 artifactId로 OSV Maven 자료의 이름을 찾는다 (2026-12-22 정함). 하나만 맞으면 그 이름(`groupId:artifactId`)으로 대조한다. 여럿이 맞으면 "its groupId is not known, and N packages in the data have the artifactId …"라는 `확인 불가`이고, 후보는 5개까지 보이고 나머지는 개수로 적는다 **(제안)**. 같은 패키지와 버전이면 한 번만 보인다. 맞는 것이 없으면 그 artifactId를 적은 기록이 없으므로 아무것도 보고하지 않는다. 이름 목록은 대조 한 번에 한 번만 데이터베이스에서 읽어 artifactId별로 묶는다. `MAL-` 기록도 같은 길로 찾는다.
- groupId를 모르는 jar는 그 버전이 OSV 기록의 `versions`(영향받는, 실제로 배포된 버전의 목록)에 글자 그대로 있을 때만 취약하다고 보고한다 (2026-12-22 정함). 범위에는 들지만 목록에 없으면 이름만 같은 다른 라이브러리일 수 있어서, 후보 이름과 위치를 적은 `확인 불가`로 보인다. 회사 안 모듈 `common-0.0.1-SNAPSHOT.jar`를 `io.dataease:common`의 취약점으로, 정상 라이브러리 `scribejava-core`를 이름이 같은 악성 패키지로 보고하지 않기 위해서다. `okhttp-4.9.1.jar`, `spring-beans-5.3.17.jar`는 목록에 있어서 그대로 찾는다. 범위에 들지 않으면 아무것도 보고하지 않는다. groupId를 아는 jar에는 이 목록을 쓰지 않는다.
- 이 목록은 Maven 기록만 범위와 함께 저장한다. 2026-12-22 자료의 패키지 3,327개 중 351개는 목록이 없어서(실측), 파일 이름으로만 아는 jar가 여기에 맞으면 언제나 `확인 불가`다. 회사 안 모듈의 버전이 우연히 남의 패키지의 배포된 버전과 같으면 여전히 잘못 대조된다.
- 같은 artifactId와 버전의 `확인 불가`는 그 jar가 있던 곳을 3개까지 적고 나머지는 개수로 적는다 **(제안)**("…; found in /srv/shop/shop.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar and 1 more"). 관리자가 어느 압축을 열어 볼지 알 수 있게 하기 위해서다.
- 안쪽 jar에 적힌 groupId를 먼저 쓰는 까닭: OSV Maven 자료(2026-12-22 실측, `all.zip`)에는 철회된 것을 빼고 기록 7,248건, 패키지 이름 3,327개가 있고, 그중 artifactId 71개를 groupId 여럿이 쓴다. Spring Boot와 war에 흔히 드는 `log4j-core`(3개), `jackson-databind`, `jackson-core`, `snakeyaml`(3개), `tomcat-embed-core`, `commons-text`, `commons-io`, `commons-compress`, `guava`, `dom4j`, `hibernate-validator`, `groovy`, `junit`이 여기에 든다. 후보 대부분은 원래 groupId와, 그것을 다시 묶어 올린 다른 groupId(`com.guicedee.services`, `be.cylab`, `org.hudsonci.lib.guava`)이거나 다른 판(`tools.jackson.core`는 3.x만)이다. artifactId만 보면 fat jar 안의 `log4j-core-2.14.1.jar`가 취약하다고 나오지 않고 `확인 불가`가 된다. Gradle 8.14.3과 Maven 3.9.11에 든 라이브러리 등 실제 jar 191개로 재면 jar 43개는 artifactId가 자료에 있고, 그중 jar 14개가 모호하다. 14개 중 11개는 jar 자신에 groupId가 적혀 있어서 판정하고, `groovy`, `ivy`, `junit` 3개는 적혀 있지 않아 `확인 불가`로 남는다(2026-12-22 실측).
- 악성 패키지 기록(`MAL-`)은 범위나 나열된 버전에 맞는 것만 악성으로 보고한다. 보고서에서 맨 앞에 나온다 (VUL-05). 2026-12-20 기준 OSV에는 RubyGems 4,380건, NuGet 786건, Packagist 1건의 `MAL-` 기록이 있다. Maven에는 2건이 있다(2026-12-22 실측, `all.zip`).
- 자료는 같은 갱신기로 받는다. 압축본은 npm 224MB(2026-12-16 기준), PyPI 39MB, Packagist 12MB, Maven 11MB, RubyGems 5.5MB, NuGet 2.9MB(2026-12-20 기준), Go 13MB, crates.io 4MB(2026-12-22 기준)다.

## 점검하지 않은 것

찾았지만 대조할 자료나 방법이 없는 소프트웨어는 보고서의 "Not checked" 목록에 보인다. 서버 상태는 바꾸지 않고 알림에도 넣지 않는다 (CHK-07, 2026-12-17 정함). 결과 모델에서는 이유가 `not covered`인 `Unknown`이다. 수집기가 Inventory에 다른 확인 불가와 함께 담아 스냅숏에 그대로 남고, 대조기가 `ServerReport.not_covered`로 따로 옮긴다.

| 무엇 | 어떻게 찾는가 | 명령 |
|---|---|---|
| 배포판 밖 저장소의 deb | 설치된 버전을 준 저장소의 Release 파일 Origin이 Debian, Ubuntu, UbuntuESM, UbuntuESMApps가 아니다. 저장소에서 사라진 버전(보안 수정으로 바뀐 옛 버전)은 같은 패키지의 다른 버전을 준 저장소로 판단한다. 어느 저장소에도 없으면 파일로 설치한 것이다. Debian Backports는 보안 추적에서 빠져 있어 점검하지 않는다 | `apt-cache policy`, 60초 |
| 배포판 밖 vendor의 rpm | Vendor가 배포판의 것이 아니다. EPEL의 "Fedora Project", Docker, 직접 빌드한 "(none)" 등이다. 실행 중인 커널이 ELRepo 같은 다른 vendor의 것이어도 여기에 나온다 | rpm 목록에 `%{VENDOR}`, 60초 |
| 패키지 관리자 밖의 프로그램 | `/opt/*`, `/usr/local/bin/*`, `/usr/local/sbin/*` 중 `dpkg-query --search`, `rpm --query --file`, `apk info --who-owns`가 주인을 모르는 것. NVD로 대조한 [직접 설치한 프로그램](nvd-matching.md#직접-설치한-프로그램)은 빠진다 | 30초 (2026-12-17 정함) |
| 컨테이너 | `/var/lib/docker`, `/var/lib/containers`, containerd 소켓과 overlay 마운트가 있다. sudo 규칙과 허락이 있으면 실행 중인 컨테이너의 패키지를 [대조하고](#컨테이너-안의-패키지), 찾지 못하는 것만 이 목록에 남는다 | 런타임과 마운트 목록, 10초. 저장소마다 root로 5분 |
| snap, flatpak | `/var/lib/snapd/snaps/*.snap`, `/var/lib/flatpak/app/*`의 이름 | 위와 같은 명령 |
| 네트워크 드라이브 | 라이브러리 탐색이 건너뛴 마운트 지점 | 라이브러리 탐색 |

- 서버가 쓴 글(Origin, Vendor, 경로)은 출력 가능한 글자만 남기고 길이를 자른다.
- 찾는 명령이 실패하면 이 목록이 아니라 `확인 불가`다. 무엇이 범위 밖인지 모르기 때문이다.
- apk는 설치 기록에 저장소가 없어 구분하지 않는다.
- `unzip`이 없어 읽지 못한 Java 압축은 이 목록이 아니라 `확인 불가`다. 압축 안에 대조할 수 있는 라이브러리가 있기 때문이다 (2026-12-22 정함).

### 컨테이너 안의 패키지

2026-12-22에 만들었다(#200). 무엇을 root로 읽는지와 그 이유는 [root로 읽기 설계](root-library-reads.md#라-컨테이너-안의-패키지-목록을-읽는다-2026-12-22-정함-만듦)에 있다.

- 컨테이너의 `os-release`로 배포판을 정하고, 서버의 패키지와 같은 OSV 자료와 대조한다. 위치는 `container web (nginx:1.25)`처럼 컨테이너의 이름과 이미지다.
- 커널 패키지(`linux-libc-dev` 등)는 뺀다. 컨테이너는 서버의 커널을 쓴다.
- 다른 저장소의 패키지는 버전에 든 표시(`~bookworm`, `pgdg`, `+maria~`, `~bpo` 등)로 가린다. 컨테이너에서는 저장소 목록을 물을 수 없어서다. nginx, PostgreSQL, MariaDB는 NVD와 대조하고, 나머지는 "점검하지 않은 것"에 보인다 **(제안)**. 표시가 없는 다른 저장소의 패키지는 배포판 것으로 대조된다.
- 취약점을 조건으로 하는 점검(CHK-03)은 컨테이너의 취약점으로 돌지 않는다. 그 점검은 서버의 설정을 보는데 컨테이너의 설정은 읽지 않기 때문이다.
- 작업 지시서는 서버에서 실행할 명령을 만들지 않는다. 고친 버전이 든 이미지를 받거나 만들어 컨테이너를 다시 만들라고 알린다.

### 앞으로 설계할 것

| 대상 | 막힌 점 | 정할 것 |
|---|---|---|
| Java 앱의 남은 것 | 2026-12-22에 [Java](#java)를 만들었다. ear 안의 war 안에 든 jar처럼 두 겹 안쪽, 이름에 버전이 없는 jar, JDK 자체는 찾지 못한다 | 안쪽 압축을 풀지 않고 읽을 방법이 있는지. JDK의 버전을 무엇으로 대조할지 (VUL-03 미정 사항) |
| 컨테이너 안의 남은 것 | rpm 이미지는 목록이 DB라 줄로 읽을 수 없다. 언어 라이브러리는 내용을 더 읽어야 한다 | root로 어디까지 읽을지 |

## 정하지 않은 것

- 자료가 얼마나 오래되면 경고할지 (VUL-01). 지금은 갱신이 실패하면 언제나 `확인 불가`다.
- Red Hat 자료에는 설명이 없다. 같은 CVE가 받아 둔 다른 자료나 NVD에 있을 때만 이유를 보이고, 없으면 원문 링크만 준다. 설명을 얻으려고 Debian 자료나 NVD 전체를 늘 받을지 (AGT-02). CVE 하나씩 묻는 것은 서버에 무엇이 있는지 알리게 되므로 하지 않는다 (VUL-01).
- RHEL 계열, SUSE, Alpine 자료에 없는 수정본 없는 취약점을 다른 자료로 보완할지 (VUL-02).
- Ruby, PHP, .NET 탐색의 시간 제한. 각각 5분으로 두었다 (제안). 일곱 탐색을 한 번에 훑을지 (VUL-03, SEC-03).
- .NET 자체 포함 앱의 `runtimepack`을 패키지로 넣을지. 넣어 두었다 (제안).
- Composer `installed.json`의 1MiB 상한. 큰 프로젝트는 넘을 수 있다.
- Debian, Ubuntu에서 root로 `gem install`한 `/var/lib/gems`를 기본 탐색 위치에 넣을지 (VUL-03).
- Go 1.18보다 오래된 Go로 빌드한 프로그램의 모듈을 읽을지.
- groupId가 적혀 있지 않은 안쪽 jar의 artifactId를 OSV 자료의 groupId 여럿이 쓸 때. 지금은 `확인 불가`다 (2026-12-22 정함). `pom.properties`를 넣지 않고 빌드한 jar(`groovy`, `ivy`, `junit` 등)가 그렇다. 모든 후보가 같은 판정이면 그 판정을 쓰는 방법, 후보마다의 판정을 groupId와 함께 "가능한 취약점"으로 보이는 방법, 원래 groupId를 검토한 표로 두는 방법이 있다 (제안).
- `pom.properties`가 없는 바깥 jar를 파일 이름으로 읽을지. 읽어 두었다 (제안). 파일 이름에서 버전을 가르는 규칙과 플랫폼, JDK 꼬리를 떼는 규칙도 제안이다.
- 한 압축에서 보는 안쪽 jar와 `pom.properties` 1,000개, `pom.properties` 64KiB, 값 200자, 안쪽 이름 1,000자, 안쪽 jar마다 출력하는 groupId 10개, 그것을 찾는 `grep`의 메모리 256MiB의 상한, 모호한 `확인 불가`가 보이는 후보 5개와 위치 3개 (제안).
- `unzip`이 없는 서버에서 바깥 jar만이라도 파일 이름으로 대조할지. 지금은 하지 않고 `확인 불가`로만 보인다.
