# 취약점 자료와 패키지 대조 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 OSV 자료 받기, 8개 배포판의 패키지 수집과 대조를 만들었다. 2026-12-17에 Python과 npm 라이브러리(VUL-03, VUL-04), 악성 패키지(VUL-05), 점검하지 않은 소프트웨어 보고(CHK-07)를 더했다. 2026-12-20에 Ruby, PHP, .NET 라이브러리를 더하고, Java, Go, Rust를 분석하는 방법을 제안했다. Java, Go, Rust, 컨테이너 안, 직접 설치한 프로그램의 버전은 아직 없다 |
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
- 서명된 커널(`linux-signed-*`)은 커널 이름(Debian은 `linux`, Ubuntu는 `linux-hwe-6.8`처럼 `-signed`만 뺀 이름)으로 바꾼다. Debian의 서명 소스는 `6.1.76+1`처럼 버전이 따로 있어서, 바이너리 버전(`6.1.76-1`)을 쓴다.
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
- 판마다 자료 형식 번호(`releases.format`)를 둔다. 공개 시각을 두기 전에 받은 판(형식 0)은 바뀐 레코드만 받으면 나머지 레코드에 공개 시각이 없으므로, 다음 갱신 때 한 번 `all.zip`을 다시 받는다 **(제안)**. 그동안에도 대조는 받아 둔 자료를 그대로 쓴다.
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

## 언어별 라이브러리

Python, npm, Ruby, PHP, .NET 라이브러리는 서버의 탐색 위치(`Server.library_roots`, 기본은 `/opt`, `/srv`, `/var/www`, `/home`, `/usr/local`, `/usr/lib`)에서 찾는다. pip, npm, python, node, ruby, gem, bundle, php, composer, dotnet은 실행하지 않는다 (VUL-03). Ruby, PHP, .NET은 2026-12-20에 더했다.

### 탐색

- 생태계마다 탐색 위치에서 `find`를 한 번씩 돌린다. 위치 아래에 따로 마운트된 로컬 파일 시스템도 찾는다.
- 네트워크 드라이브(nfs, cifs, sshfs 등)는 `/proc/mounts`의 파일 시스템 종류로 가려 건너뛴다. 이는 `find -fstype`을 쓰지 않으려는 것이다. busybox의 find에는 그 옵션이 없다. 건너뛴 드라이브는 "점검하지 않은 것"에 나온다.
- `nice -n 19`, `ionice -c 3`으로 낮은 우선순위로 돌리고, `timeout`으로 끊는다. Python과 npm은 각각 5분이다 (2026-12-17 정함). Ruby, PHP, .NET도 각각 5분으로 두었다 **(제안)**. 위치마다 끝나면 표시를 출력한다. 그래서 시간이 다 되었을 때 어느 위치를 다 못 봤는지 알고, 찾은 것은 그대로 쓴다.
- 다섯 탐색은 차례로 돈다. 탐색 위치를 다섯 번 훑고, 모두 시간을 다 쓰면 25분이 걸린다. 한 번 훑으며 다섯 생태계를 함께 찾으면 디스크를 덜 읽지만, 생태계마다 명령과 시간 제한을 나눈 지금 구조를 바꿔야 한다 (정하지 않음).
- 읽을 수 없는 디렉터리(다른 사용자의 홈 등)는 `확인 불가 (permission denied)`다. 디렉터리 이름(10개까지, 나머지는 개수)과 함께 "the scan account may not read …, so libraries there are not checked"라는 이유를 보인다. 그 안에 라이브러리가 있을 수 있어서 "점검하지 않은 것"으로 옮기지 않았다 (2026-12-17 정함). 탐색 중에 지워진 파일은 문제로 보지 않는다.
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

### 대조

- PyPI는 PEP 440(`packaging.version`), npm은 SemVer 2.0으로 비교한다.
- RubyGems는 `Gem::Version`의 규칙으로 비교한다. 숫자 조각과 글자 조각으로 나눠 앞에서부터 비교하고, 끝에 붙은 0은 세지 않는다(`1.0.0` = `1`). 글자 조각은 숫자보다 작아서 글자가 든 버전은 정식 판보다 이르다(`1.0.a` < `1.0.rc1` < `1.0`). `-`는 `.pre.`로 읽는다.
- Packagist는 Composer의 규칙으로 비교한다. `VersionParser::normalize`처럼 앞의 `v`를 떼고 숫자 네 개와 안정도로 바꾼 뒤(`v5.4` → `5.4.0.0`, `1.0.0RC1` → `1.0.0.0-RC1`), PHP의 `version_compare`로 비교한다. alpha < beta < RC < 정식 < patch다. dev 버전과 브랜치는 비교하지 않는다(위 참고).
- NuGet은 NuGet.Versioning의 규칙으로 비교한다. SemVer 2.0에 숫자를 네 개까지 쓰고, 빠진 숫자는 0이다(`1.0` = `1.0.0.0`). 꼬리표(`-rc.1`)는 대소문자를 가리지 않는다.
- 이름은 `Ecosystem.normalize`로 맞춰서 저장하고 찾는다. PyPI는 PEP 503으로 맞춘다. `PyYAML`과 `pyyaml`은 같은 패키지다. Packagist와 NuGet은 저장소가 대소문자를 가리지 않아서 소문자로 맞춘다. `Newtonsoft.Json`과 `newtonsoft.json`은 같은 패키지다. npm과 RubyGems는 대소문자만 다른 이름을 받은 적이 있어서 그대로 둔다.
- 악성 패키지 기록(`MAL-`)은 범위나 나열된 버전에 맞는 것만 악성으로 보고한다. 보고서에서 맨 앞에 나온다 (VUL-05). 2026-12-20 기준 OSV에는 RubyGems 4,380건, NuGet 786건, Packagist 1건의 `MAL-` 기록이 있다.
- 자료는 같은 갱신기로 받는다. 압축본은 npm 224MB(2026-12-16 기준), PyPI 39MB, Packagist 12MB, RubyGems 5.5MB, NuGet 2.9MB(2026-12-20 기준)다.

### Java, Go, Rust (제안)

2026-12-20에 .NET의 방법을 정하면서 남은 세 언어의 방법을 제안한다. 아직 만들지 않았고, 아래의 "정할 것"을 관리자가 정해야 한다 (VUL-03 미정 사항). 세 언어 모두 지금의 원칙을 그대로 따른다.

- 서버에서는 읽기만 하고, 명령은 `access/commands.py`에만 둔다. java, mvn, go, cargo, rustc는 실행하지 않는다. root로 실행하지 않고, 임시 파일도 만들지 않는다 (SEC-01, SRV-05).
- 탐색 위치, 낮은 우선순위, 네트워크 드라이브 건너뛰기, 위치마다 끝 표시, 읽을 수 없는 디렉터리의 `확인 불가`는 위의 탐색과 같다.
- 서버를 떠나는 것은 패키지 이름과 버전, 위치뿐이다. 내용을 읽으면 서버의 셸에서 키만 꺼내거나, npm처럼 수집기 안에서 꺼내고 버린다 (CHK-06, SEC-04).

세 언어는 Python이나 Ruby처럼 설치 기록이 파일 이름으로 남지 않는다. 압축 파일이나 실행 파일의 안을 읽어야 한다. 그래서 지금보다 더 많이 읽게 되고, 이것을 허락할지부터 정해야 한다.

#### Java (OSV `Maven`)

| 항목 | 제안 |
|---|---|
| 읽을 것 | 탐색 위치 아래의 `*.jar`, `*.war`, `*.ear`. 펼친 war의 `WEB-INF/lib/*.jar`는 그냥 jar로 찾는다 |
| 명령 | `find`로 파일을 찾고, 파일마다 `unzip -Z1`(zip의 중앙 디렉터리에 든 이름 목록)과 `unzip -p <파일> 'META-INF/maven/*/*/pom.properties'`(수 KB의 작은 파일)를 읽는다. 압축을 풀어 쓰지 않는다 |
| 이름과 버전 | Maven의 이름은 `groupId:artifactId`다. 바깥 파일과 그 안에 합쳐진(셰이드된) 라이브러리는 `pom.properties`의 `groupId`, `artifactId`, `version` 세 키만 서버의 셸(awk)에서 꺼낸다. fat jar의 `BOOT-INF/lib/`와 war의 `WEB-INF/lib/` 안에 든 jar는 이름 목록의 파일 이름(`log4j-core-2.14.1.jar`)에서 artifactId와 버전만 안다. 안쪽 jar의 `pom.properties`는 안쪽 jar를 풀어야 읽을 수 있어서 읽지 않는다 |
| groupId 찾기 | 안쪽 jar는 artifactId로 OSV Maven 자료의 이름을 찾는다. 하나만 맞으면 그 이름으로 대조하고, 여럿이 맞으면 `확인 불가`로 둔다 |
| 서버를 떠나는 것 | 파일 경로, 안쪽 jar의 이름, 세 키의 값 |
| 비용 | 중앙 디렉터리는 파일 끝에 있어서 큰 fat jar도 조금만 읽는다. Tomcat에 앱 20개, 앱마다 jar 150개면 `unzip`이 3,000번 돈다. OSV Maven 압축본은 11MB(2026-12-20 기준)다 |
| 서버에 필요한 것 | Info-ZIP의 `unzip`. 최소 설치한 Debian, RHEL에는 없을 수 있다. busybox의 `unzip`은 `-Z1`이 없어서 `-l`의 출력을 읽어야 한다 |
| 버전 비교 | Maven의 `ComparableVersion`을 옮긴다. alpha < beta < milestone < rc < snapshot < 정식 < sp이고, `-`와 `.`을 구분한다 |
| 배포판이 설치한 것 | `/usr/share/java`, `/usr/share/maven-repo`(Debian의 `lib*-java`), `/usr/lib/jvm`(JDK)은 뺀다 |
| 위험 | 이름을 바꿨거나 이름에 버전이 없는 안쪽 jar는 놓친다. 셰이드하면서 `pom.properties`를 지운 라이브러리도 놓친다. artifactId가 같은 다른 groupId는 구분하지 못해 `확인 불가`가 는다. JDK 자체의 취약점은 이 방법으로 찾지 못한다 |
| 정할 것 | 압축 안의 이름 목록과 `pom.properties`를 읽어도 되는지. `unzip`이 없는 서버를 `확인 불가`로 볼지, "점검하지 않은 것"으로 볼지. 안쪽 jar의 groupId를 OSV 자료로 찾을지. 시간 제한(제안 5분) |

#### Go (OSV `Go`)

| 항목 | 제안 |
|---|---|
| 읽을 것 | Go로 빌드한 실행 파일. 모듈로 빌드한 실행 파일에는 모듈 목록(build info)이 들어 있다(Go 1.12부터). 대상은 "패키지 관리자 밖의 프로그램"(CHK-07)으로 찾은 `/opt/*`, `/usr/local/bin/*`, `/usr/local/sbin/*`과, 탐색 위치 아래의 실행 파일 중 ELF인 것 |
| 명령 | 파일마다 처음 4바이트를 `head -c 4`로 읽어 ELF인지 보고, `LC_ALL=C grep -a`로 build info의 `dep<탭><모듈><탭><버전>`, `=>`(바꾼 모듈), `mod`(주 모듈) 줄만 꺼낸다. Go 버전(`go1.21.3`)은 build info 머리(`\xff Go buildinf:` 뒤)의 문자열을 `tail -c`, `head -c`, `od`로 읽는다. `go version -m`은 Go가 있어야 해서 쓰지 않는다 |
| 서버를 떠나는 것 | 모듈 경로와 버전, Go 버전. 체크섬(`h1:`)과 빌드 설정(`build` 줄의 경로와 플래그)은 서버의 셸에서 버린다 |
| 비용 | `grep`은 실행 파일을 끝까지 읽는다. Go 실행 파일은 수십~수백 MB라서 세 언어 중 디스크를 가장 많이 읽는다. 크기 상한(제안 256MiB)과 대상 위치를 좁히는 것이 필요하다. OSV Go 압축본은 13MB(2026-12-20 기준)다 |
| 서버에 필요한 것 | `grep -a`(GNU와 busybox 모두 있다), `head`, `tail`, `od` |
| 버전 비교 | Go의 semver. 앞의 `v`, 의사 버전(`v0.0.0-20210101000000-abcdef123456`), `+incompatible`을 다룬다. Go 표준 라이브러리의 취약점은 OSV의 `stdlib` 패키지와 Go 버전으로 대조한다 |
| 배포판이 설치한 것 | dpkg, rpm, apk가 주인을 아는 파일은 뺀다. 배포판 밖 저장소의 패키지(docker-ce 등)는 지금처럼 "점검하지 않은 것"에 둔다 |
| 위험 | `garble`로 가렸거나 UPX로 압축한 실행 파일, 모듈 없이 빌드한 옛 실행 파일은 build info가 없어 놓친다. Go인지도 알 수 없다. 모듈이 취약한 함수를 실제로 부르는지는 판단하지 않는다 |
| 정할 것 | 실행 파일의 안을 읽어도 되는지. 대상 위치(패키지 관리자 밖의 프로그램만인지, 탐색 위치 전부인지). 크기 상한과 시간 제한(제안 5분). `stdlib`을 대조할지 |

#### Rust (OSV `crates.io`)

| 항목 | 제안 |
|---|---|
| 읽을 것 | 1) 배포한 소스 폴더의 `Cargo.lock`. 2) `cargo auditable`로 빌드한 실행 파일의 `.dep-v0` 구역(압축한 의존성 목록). 3) `cargo install`이 남기는 `~/.cargo/.crates2.json`(설치한 도구의 이름과 버전) |
| 명령 | 1)과 3)은 npm처럼 1MiB까지 읽고, 수집기에서 `name`, `version`, `source` 키만 꺼낸다. `source`가 crates.io인 것만 대조한다. 2)는 ELF의 구역 머리를 `od`로 읽어 `.dep-v0`의 위치를 찾고, 그 구역만 `tail -c`, `head -c`로 읽는다. 압축은 에이전트에서 푼다. `readelf`, `objdump`는 binutils라서 없는 서버가 많다 |
| 서버를 떠나는 것 | 크레이트의 이름과 버전. 2)는 압축된 구역(수 KB)이 서버를 떠나고, 수집기에서 이름과 버전만 남긴다 |
| 비용 | `Cargo.lock`은 수십 KB다. 2)는 구역만 읽어서 가볍지만, 실행 파일을 고르는 데 Go와 같은 `find`가 든다. OSV crates.io 압축본은 4MB(2026-12-20 기준)다 |
| 서버에 필요한 것 | `od`, `head`, `tail` |
| 버전 비교 | SemVer 2.0. npm과 같은 규칙이다 |
| 배포판이 설치한 것 | `/usr/share/cargo/registry`(Debian의 `librust-*-dev`, 소스)는 뺀다. 패키지 관리자가 주인인 실행 파일은 배포판 자료로 대조한다 |
| 위험 | Rust 실행 파일은 보통 의존성 목록을 남기지 않는다. `cargo auditable` 없이 빌드한 실행 파일만 있는 서버에서는 찾지 못한다. `Cargo.lock`은 실행 파일이 아니라 소스의 기록이라서, 빌드하지 않았거나 다르게 빌드한 것과 다를 수 있다 |
| 정할 것 | `Cargo.lock`을 설치 기록으로 볼지. 지금 다른 생태계는 lock 파일을 읽지 않는다. 실행 파일의 ELF 구역을 읽어도 되는지. 의존성 목록이 없는 Rust 실행 파일을 "점검하지 않은 것"으로 보일지. Rust인지 알아내기도 어렵다 |

제안하는 순서는 Java, Go, Rust다. Java는 fat jar 안의 log4j처럼 영향이 큰 사례가 많고 `unzip` 하나로 된다. Go는 실행 파일을 읽는 범위를 먼저 정해야 한다. Rust는 서버에 기록이 남지 않는 경우가 많다. 탐색이 여덟 개로 늘면 차례로 도는 시간도 늘어서, 탐색을 한 번에 훑을지도 함께 정해야 한다.

## 점검하지 않은 것

찾았지만 대조할 자료나 방법이 없는 소프트웨어는 보고서의 "Not checked" 목록에 보인다. 서버 상태는 바꾸지 않고 알림에도 넣지 않는다 (CHK-07, 2026-12-17 정함). 결과 모델에서는 이유가 `not covered`인 `Unknown`이다. 수집기가 Inventory에 다른 확인 불가와 함께 담아 스냅숏에 그대로 남고, 대조기가 `ServerReport.not_covered`로 따로 옮긴다.

| 무엇 | 어떻게 찾는가 | 명령 |
|---|---|---|
| 배포판 밖 저장소의 deb | 설치된 버전을 준 저장소의 Release 파일 Origin이 Debian, Ubuntu, UbuntuESM, UbuntuESMApps가 아니다. 저장소에서 사라진 버전(보안 수정으로 바뀐 옛 버전)은 같은 패키지의 다른 버전을 준 저장소로 판단한다. 어느 저장소에도 없으면 파일로 설치한 것이다. Debian Backports는 보안 추적에서 빠져 있어 점검하지 않는다 | `apt-cache policy`, 60초 |
| 배포판 밖 vendor의 rpm | Vendor가 배포판의 것이 아니다. EPEL의 "Fedora Project", Docker, 직접 빌드한 "(none)" 등이다. 실행 중인 커널이 ELRepo 같은 다른 vendor의 것이어도 여기에 나온다 | rpm 목록에 `%{VENDOR}`, 60초 |
| 패키지 관리자 밖의 프로그램 | `/opt/*`, `/usr/local/bin/*`, `/usr/local/sbin/*` 중 `dpkg-query --search`, `rpm --query --file`, `apk info --who-owns`가 주인을 모르는 것 | 30초 (2026-12-17 정함) |
| 컨테이너 | `/var/lib/docker`, `/var/lib/containers`, containerd 소켓이 있다. 컨테이너 목록은 root나 docker 그룹이 있어야 볼 수 있어 만들지 않는다 | 위와 같은 명령 |
| snap, flatpak | `/var/lib/snapd/snaps/*.snap`, `/var/lib/flatpak/app/*`의 이름 | 위와 같은 명령 |
| 네트워크 드라이브 | 라이브러리 탐색이 건너뛴 마운트 지점 | 라이브러리 탐색 |

- 서버가 쓴 글(Origin, Vendor, 경로)은 출력 가능한 글자만 남기고 길이를 자른다.
- 찾는 명령이 실패하면 이 목록이 아니라 `확인 불가`다. 무엇이 범위 밖인지 모르기 때문이다.
- apk는 설치 기록에 저장소가 없어 구분하지 않는다.

### 앞으로 설계할 것

| 대상 | 막힌 점 | 정할 것 |
|---|---|---|
| Java 앱 | jar, war 안의 라이브러리(fat jar의 `BOOT-INF/lib`)는 압축 안에 있다. 서버에서 java를 실행할 수 없다 | [Java, Go, Rust](#java-go-rust-제안)에 제안했다. 압축 안을 읽어도 되는지, `unzip`이 없는 서버의 보고 (VUL-03 미정 사항, #13) |
| 컨테이너 안 | 컨테이너 파일은 root만 읽는다 | root로 읽는 sudo 규칙(SRV-05)으로 overlay 안의 dpkg, rpm, apk 기록을 읽는 방법. 규칙이 없는 서버의 보고. [설계안](root-library-reads.md)은 컨테이너 목록만 root로 읽고 안은 점검하지 않기를 제안한다 **(제안)**. #200 |
| 직접 설치한 프로그램의 버전 | OSV에는 nginx, Tomcat 같은 단독 프로그램 자료가 없다 | 버전을 알아낼 방법, 그리고 NVD/CPE 같은 다른 자료를 쓸지. 오탐이 늘 수 있다. 배포판 밖 저장소의 deb, rpm은 검토한 이름 대응표로 NVD와 대조한다([NVD로 대조하기](nvd-matching.md), #108). `/opt`의 프로그램은 #199 |

## 정하지 않은 것

- 자료가 얼마나 오래되면 경고할지 (VUL-01). 지금은 갱신이 실패하면 언제나 `확인 불가`다.
- RHEL 계열, SUSE, Alpine 자료에 없는 수정본 없는 취약점을 다른 자료로 보완할지 (VUL-02).
- Ruby, PHP, .NET 탐색의 시간 제한. 각각 5분으로 두었다 (제안). 다섯 탐색을 한 번에 훑을지 (VUL-03, SEC-03).
- .NET 자체 포함 앱의 `runtimepack`을 패키지로 넣을지. 넣어 두었다 (제안).
- Composer `installed.json`의 1MiB 상한. 큰 프로젝트는 넘을 수 있다.
- Debian, Ubuntu에서 root로 `gem install`한 `/var/lib/gems`를 기본 탐색 위치에 넣을지 (VUL-03).
- Java, Go, Rust를 분석하는 방법 ([제안](#java-go-rust-제안), VUL-03).
