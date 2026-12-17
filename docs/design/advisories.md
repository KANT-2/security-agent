# 취약점 자료와 배포판 패키지 대조 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 OSV 자료 받기, 8개 배포판의 패키지 수집과 대조를 만들었다. 언어별 패키지(VUL-03, VUL-04)와 악성 패키지(VUL-05)는 아직 없다 |
| 관련 요구사항 | [VUL-01](../requirements/VUL-01-vulnerability-data.md), [VUL-02](../requirements/VUL-02-distro-package-matching.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [SEC-03](../requirements/SEC-03-no-attacks-or-load.md) |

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

- 같은 판이라면 저장소나 모듈이 달라도 수정본은 대개 같은 빌드다. 그래서 한 레코드가 같은 판에 여러 번 나오면, 그중 하나에서라도 설치된 버전이 수정본 이상이면 취약하지 않다고 본다.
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

- 서명된 커널(`linux-signed-*`)은 커널 이름(Debian은 `linux`, Ubuntu는 `linux-hwe-6.8`처럼 `-signed`만 뺀 이름)으로 바꾼다. Debian의 서명 소스는 `6.1.76+1`처럼 버전이 따로 있어서, 바이너리 버전(`6.1.76-1`)을 쓴다.
- 버전 비교는 각 패키지 관리자의 알고리즘을 그대로 옮겼다: dpkg의 `verrevcmp`, rpm의 `rpmvercmp`(물결표와 캐럿 포함), apk-tools의 `version.c`.

### 실행 중인 커널만 (VUL-02)

| 수집기 | 규칙 |
|---|---|
| dpkg | 설치된 `linux-image-*`의 소스를 커널 소스로 본다. 그 소스에서 나온 패키지 중 `linux-image-<uname -r>`과 버전이 같은 것만 남긴다. 실행 중이 아닌 커널, 그 모듈과 헤더, 최신 커널을 따라가는 메타패키지가 빠진다 |
| rpm | 소스가 `kernel` 또는 `kernel-*`인 패키지 중 `uname -r`과 맞는 것만 남긴다. RHEL은 `5.14.0-427.13.1.el9_4.x86_64`, SUSE는 `5.14.21-150500.55.39-default` 꼴이다. 펌웨어(`kernel-firmware`)와 라이브 패치(`kernel-livepatch-*`)는 커널로 보지 않는다 |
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
- 2026-12-16 기준 압축본은 Debian 92MB, Ubuntu 956MB, Red Hat 31MB, SUSE 53MB, Alpine 10MB다. Debian 12, Debian 9, Alpine 3.20을 받은 DB는 22MB였다.

## 대조

- 레코드마다, 같은 판에 나온 항목이 모두 설치된 버전을 포함할 때만 취약하다.
- 범위는 OSV의 `introduced`, `fixed`, `last_affected`를 차례로 짝지어 읽는다. Alpine처럼 `fixed`가 연달아 나오면 첫 번째에서 닫힌다. 비교할 수 있는 범위가 없으면(git 커밋 범위) 나열된 `versions`와 같은 버전만 해당한다.
- 수정 상태는 구독 없이 받을 수 있는 수정본이 있으면 `available`(가장 낮은 수정본), Ubuntu Pro에만 있으면 `ubuntu pro only`, 없으면 `none`이다. 보고서는 이 셋을 나눠 보여 준다.
- 비교할 수 없는 버전은 그 패키지만 `확인 불가 (incomplete)`다. 자료가 없는 판의 패키지들은 `확인 불가 (no advisory data)` 하나로 묶는다.
- 같은 입력이면 결과와 그 순서가 같다 (AGT-03).

## 정하지 않은 것

- 자료가 얼마나 오래되면 경고할지 (VUL-01). 지금은 갱신이 실패하면 언제나 `확인 불가`다.
- RHEL 계열, SUSE, Alpine 자료에 없는 수정본 없는 취약점을 다른 자료로 보완할지 (VUL-02).
