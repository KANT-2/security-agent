# 조치 설계: 영향 분석, 업그레이드 시험, 작업 지시서, 연결

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-18. 영향 분석(#59), 업그레이드 시험(#60), 작업 지시서(#61), CLI와 에이전트 연결(#62)을 만들었다 |
| 관련 이슈 | #34의 설계 코멘트와 결정, #59, #60, #61, #62 |
| 관련 요구사항 | [AGT-02](../requirements/AGT-02-explain-results.md), [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [CHK-06](../requirements/CHK-06-facts-and-snapshots.md), [SEC-01](../requirements/SEC-01-read-only.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md), [VUL-02](../requirements/VUL-02-distro-package-matching.md) |

## 정한 것

- 새 모듈 `remediation`을 `scan` 다음, `assistant` 앞에 둔다. #60과 #61도 여기에 들어간다.
- 영향 분석은 코드가 만든다. 저장된 발견(`ReportStore.open_findings`), 서버마다 최신 스냅숏, 취약점 자료의 별칭만 쓰고, 서버에 접속하지 않는다.
- 서버는 등록 이름으로만 나온다. 주소는 영향 분석에 들어오지 않는다.

## 영향 분석 (`ImpactAnalyzer`)

해결되지 않은 발견을 취약점으로 묶는다. OSV 레코드 번호는 배포판마다 달라서(`DEBIAN-CVE-…`, `UBUNTU-CVE-…`), 레코드가 CVE 하나만 가리키면 그 CVE로 묶는다. DSA나 USN처럼 CVE 여럿을 묶은 레코드와 CVE가 없는 레코드는 자기 번호로 따로 둔다. `Impact.records`에 찾은 레코드가 남고, 서버마다 어느 레코드로 찾았는지도 남는다.

서버마다 다음을 담는다(`ServerImpact`).

| 항목 | 출처 |
|---|---|
| 패키지, 설치된 버전, 고친 버전, 수정 상태, 위치, 레코드 | 발견 |
| 버전의 시각(`found_at`) | 그 발견을 마지막으로 찾은 스냅숏의 수집 시각 |
| 기준 시각(`collected_at`) | 최신 스냅숏의 수집 시각. 서비스와 커널은 여기서 온다 |
| 다시 시작할 것(`Restart`) | 패키지 이름의 표 |
| 관련 서비스와 실행 여부 | 표의 서비스 이름 → 사실 목록의 `service` 항목(`key = running`) → 스냅숏 |
| 재부팅 대기 | 커널 발견이면 실행 중인 커널과 설치된 커널을 비교 |
| 무시됨 | 관리자가 이 서버에서 이 취약점을 무시했는지. 무시해도 목록에 남는다 |

악성 패키지가 맨 앞이다(VUL-05). 고친 버전이 없어도 앞에 둔다. 그다음은 고칠 수 있는 취약점, 그다음은 심각도가 높은 순서, 그다음은 영향받는 서버가 많은 순서다. 서버 수는 발견 수가 아니라 서버의 수다. RHEL 커널처럼 한 서버에 같은 취약점의 발견이 여럿일 수 있어서다. 심각도는 영향받는 서버들에서 가장 높은 것이다([심각도](advisories.md#심각도)).

### 알 수 없는 서버

발견이 없다고 그 취약점이 없는 것은 아니다. 다음 서버는 등록 이름과 이유를 "Not known for"에 함께 적는다(`Impact.not_known`, CHK-04).

| 서버 | 어떻게 아는가 |
|---|---|
| 정기 점검의 결과가 아직 없는 서버 | `judged_servers`에 등록한 뒤의 줄이 없다. 이 표는 서버마다 결과를 마지막으로 저장한 때를 둔다. 발견이 없는 서버는 다른 표에 줄이 없어서, 이 표가 없으면 점검한 적 없는 서버와 구분할 수 없다 |
| 마지막 정기 점검이 일부를 확인하지 못한 서버 | `unknown_results`에 해결되지 않은 줄이 있다 |

- 대화에서 한 점검(`scan_server`)과 `vuln-agent scan`은 발견을 저장하지 않으므로 점검한 것으로 치지 않는다.
- 그런 서버가 있으면 "그 취약점이 있는 서버는 없다"고 하지 않는다. 작업 지시서도 그 서버에 "해당하지 않는다"고 하지 않는다.

### 다시 시작할 것

| `Restart` | 언제 |
|---|---|
| `REBOOT` | 커널 패키지. Debian·Ubuntu의 `linux`, `linux-signed*`, `linux-aws*`, `linux-azure*`, `linux-gcp*`, `linux-hwe*`, `linux-oem*`, `linux-lowlatency*`, `linux-raspi*`, `linux-oracle*`, `linux-ibm*`, `linux-gke*`, `linux-nvidia*`, `linux-kvm*`, `linux-vmware*`, `linux-realtime*`, `linux-6.1` 같은 버전이 붙은 이름, `linux-image-*`. Red Hat·SUSE의 `kernel`, `kernel-*`(`kernel-firmware*`, `kernel-livepatch*` 제외). Alpine의 `linux-lts`, `linux-virt`, `linux-edge`, `linux-stable`, `linux-rpi*` |
| `SERVICES` | 표에 있는 서버 프로그램(`openssh-server` → `ssh`, `sshd` 등) |
| `LIBRARY_USERS` | 공유 라이브러리(`openssl`, `libc6` 등). 쓰는 서비스를 다시 시작하라고 안내한다 |
| `APPLICATION` | 언어별 패키지. 그 위치의 애플리케이션 |
| `UNKNOWN` | 표에 없는 패키지 |

표는 `packages/package_services.py`에 있다. 서비스마다 사실이 따로 없으면 `services.running`(실행 중인 systemd 서비스의 목록)으로 실행 여부를 안다. 라이브러리를 쓰는 프로세스를 정확히 찾으려면 `/proc/*/maps`를 읽는 사실이 필요해서, 사실 목록을 늘릴 때 다시 정한다.

### 확인 불가

확인하지 못한 것은 `unknowns`에 이유와 함께 남는다. 서비스가 비어 있어도 `unknowns`가 있으면 "영향 없음"이 아니다(CHK-04).

- 등록한 뒤 모은 스냅숏이 없다: `snapshot`, `not collected`
- 최신 스냅숏이 그 패키지를 읽지 못했다(접속 실패 등): 패키지 이름, `incomplete`. 버전은 `found_at`의 것이라 그사이 바뀌었을 수 있다
- 서비스의 사실이 사실 목록에 없다: 그 서비스 이름, `not collected`. 이름마다 따로 본다. 예를 들어 RHEL에는 `ssh` 유닛이 없어서 `ssh`가 꺼져 있어도, 사실 목록에 없는 `sshd`는 확인 불가로 남는다
- 사실 목록에는 있지만 수집하지 못했다: 스냅숏의 `missing`에 있는 이유
- 커널 목록을 읽지 않았다: `installed kernels`, `not collected`
- 라이브러리를 쓰는 프로세스: `library users`, `not collected`. 프로세스를 읽지 않으니 다시 시작할 서비스가 없다는 뜻이 아니다
- 언어별 패키지를 쓰는 애플리케이션: `application`, `not collected`
- 표에 없는 패키지: `restart`, `not collected`

스냅숏은 시간만으로는 만료하지 않고, 수집한 뒤 셸 접속이나 패키지 변경이 있으면 정기 점검이 다시 수집한다(CHK-06). 그래서 수집 시각만 보여 준다.

## 설치된 커널

대조에는 실행 중인 커널만 쓴다(VUL-02). 재부팅 대기를 알려면 설치된 커널도 알아야 해서, 수집기가 설치된 커널들의 릴리스(`uname -r` 형태)를 `Inventory.kernels`에 담고 `snapshots.installed_kernels`에 저장한다(마이그레이션 `0011`). 읽지 않았으면 NULL이고, 커널 패키지가 없는 컨테이너는 빈 목록이다.

| 수집기 | 커널 패키지 | 릴리스 |
|---|---|---|
| dpkg | `linux-image-<릴리스>` (`linux-image-amd64` 같은 메타패키지 제외) | `6.1.0-21-amd64` |
| rpm (Red Hat 계열) | `kernel`, `kernel-core`, `kernel-rt(-core)`, `kernel-debug(-core)` | `5.14.0-427.13.1.el9_4.x86_64`, 디버그 커널은 `+debug` |
| rpm (SUSE) | `kernel-<종류>`. 최소 설치에서 `kernel-default` 대신 있는 `kernel-default-base`는 `default`로 본다 | `5.14.21-150500.55.39-default` |
| apk | `linux-<종류>` | `6.6.32-0-lts` |

비교는 rpmvercmp처럼 한다. 구분자는 무시하고 숫자는 숫자로, 글자는 글자로 비교하며, 숫자가 글자보다 새것이다. 그래서 `4.18.0-305.3.1.el8_4`가 `4.18.0-305.el8`보다 새것이다. 실행 중인 커널과 종류가 같은 커널끼리만 비교한다. 종류는 릴리스에서 숫자를 뺀 글자들이다(`amd64`와 `rt-amd64`는 다르다). 재부팅해도 다른 종류의 커널로 바뀌지는 않기 때문이다.

## 업그레이드 시험 (`UpgradeAnalyzer`)

고친 버전으로 올렸을 때 무엇이 바뀌는지를 서버가 아닌 곳에서 본다. 대상 서버에서는 아무것도 실행하지 않는다(SEC-01). #34에서 정한 대로, 정적 분석은 항상 하고 컨테이너 모의 실행은 설정했을 때만 한다.

### 정적 분석 (항상)

두 버전만 보고 `ChangeKind`를 정한다(`version_change.py`).

| 종류 | 뜻 | 예 |
|---|---|---|
| `patch` | 배포판의 수정 번호만 바뀌었다. 같은 상위 버전에 수정을 옮겨 넣은 것이다 | `3.0.2-0ubuntu1.12` → `3.0.2-0ubuntu1.15` |
| `upstream` | 상위 버전이 같은 주 버전 안에서 바뀌었다 | `3.0.11-1~deb12u2` → `3.0.13-1~deb12u1` |
| `major` | 주 버전이 바뀌었다. 0.x에서는 부 버전이 바뀌어도 그렇다(semver). 배포판의 epoch가 바뀐 것도 여기다 | `3.2.25` → `4.2.2`, `0.21.1` → `0.28.0` |
| `unknown` | 고친 버전이 없거나 버전을 읽지 못했다 | |

- 배포판 패키지는 마지막 하이픈 뒤를 수정 번호로 본다. Debian의 revision, RPM의 release, Alpine의 `-rN`이다.
- 주 버전은 상위 버전의 첫 숫자다.

### 모의 실행 (설정했을 때만)

`VULN_AGENT_UPGRADE_TEST_RUNTIME`에 `docker`나 `podman`을 적으면 켜진다. 비어 있으면 `NoUpgradeTester`가 쓰이고, 모의 실행은 `확인 불가`이며 이유로 설정 방법을 알려 준다(CHK-04).

- 에이전트가 도는 호스트에서, 서버의 배포판·릴리스와 같은 공식 이미지로 새 컨테이너를 띄운다. 컨테이너는 끝나면 지운다.
  - 메모리 1 GB, 프로세스 512개로 제한한다.
  - 10분을 넘기면 멈추고 지운다.
- 패키지 관리자의 모의 실행으로 함께 설치, 업그레이드, 삭제될 패키지를 읽는다.

| 생태계 | 이미지 | 명령 |
|---|---|---|
| Debian, Ubuntu | `debian:<릴리스>`, `ubuntu:<릴리스>` | `apt-get update` 뒤 `apt-get install -s <패키지>=<버전>` |
| Red Hat | `registry.access.redhat.com/ubi<주 버전>/ubi` | `dnf install --assumeno <패키지>-<버전>` |
| Rocky Linux, AlmaLinux | `rockylinux/rockylinux:<주 버전>`, `almalinux:<주 버전>` | 같음 |
| openSUSE | `opensuse/leap:<릴리스>`, `opensuse/tumbleweed` | `zypper install --dry-run <패키지>=<버전>` |
| Alpine | `alpine:<릴리스>` | `apk update` 뒤 `apk add --simulate <패키지>=<버전>` |
| PyPI | `python:3-slim` | `pip install --dry-run --only-binary :all: --report - <패키지>==<버전>` |
| npm | `node:lts-slim` | `npm install --dry-run --ignore-scripts <패키지>@<버전>` |

- 컨테이너에서 패키지의 코드는 돌리지 않는다. pip는 모의 실행에서도 소스 배포판(sdist)을 빌드해 의존성을 읽고, 빌드하면 패키지의 코드가 돈다. 그래서 wheel만 쓰고, wheel이 없는 버전은 저장소에 없는 것과 같이 `확인 불가`다. npm은 설치 스크립트를 끈다.
- 배포판 패키지는 서버에 깔린 다른 패키지의 이름을 함께 준 시험도 한다. 방법과 한계는 [관리자 점검 설계](admin-scan.md#서버에-깔린-다른-패키지에-미치는-것)에 있다.
- Ubuntu Pro와 SUSE Linux Enterprise는 구독이 있어야 저장소를 쓸 수 있어 이미지가 없다. `확인 불가`다.
- 결과는 세 가지다(`SimulationOutcome`).
  - `passed`: 패키지 관리자가 설치할 수 있다고 했다.
  - `failed`: 오류를 냈다. 오류 첫 줄을 200자까지 남긴다.
  - `unknown`: 이미지가 없다, 런타임을 실행하지 못했다, 시간을 넘겼다, 이미지의 저장소에 그 패키지나 버전이 없다, 출력을 읽지 못했다.
    - 저장소에 없는 것은 실패가 아니다. 서버가 다른 저장소를 쓸 수 있고, 발견의 패키지 이름이 소스 패키지 이름일 수도 있기 때문이다.
- 새 시스템에서 시험하므로 서버의 다른 패키지, 설정, 데이터는 없다. `passed`는 "그 릴리스의 새 시스템에서 패키지 관리자 수준으로 문제가 없다"까지만 말한다. 서비스가 다시 잘 뜨는지는 모른다.
- 시험 환경을 쓰려면 런타임과 배포판 저장소에 닿는 인터넷이 필요하다.

### 서버에서 온 값 (SEC-06)

패키지 이름과 버전은 서버에서 온 외부 입력이다.

- 생태계마다 쓰는 글자만 통과시킨다(`is_safe_package`). 하이픈으로 시작하면 옵션으로 읽히므로 막는다.
- 통과하지 못하면 시험하지 않고 `확인 불가`로 둔다. 이유는 "허용하지 않는 글자가 있다"이다.
- 명령은 인자 목록으로 넘긴다. 이 호스트의 셸을 거치지 않는다.
- 컨테이너 안에서 `sh -c`가 필요한 배포판(apt, dnf, apk)은 정해진 스크립트를 쓴다. 패키지는 스크립트 글이 아니라 `"$1"` 인자로만 들어간다.

### 시험 결과 저장 (`UpgradeTestStore`)

- 마이그레이션 `0015`의 `upgrade_tests`에 생태계(릴리스 포함), 패키지, 고친 버전마다 하나를 남긴다. 같은 것이 다른 서버에 있으면 다시 시험하지 않는다.
- `passed`와 `failed`만 남긴다. `unknown`은 나중에 시험 환경을 갖추면 다시 시험할 수 있게 남기지 않는다.
- 앱 역할은 읽기와 추가만 한다(`grant_log`). 이미 있으면 처음 것이 남는다.
- 시간이 아니라 고친 버전 수만큼 늘어나서 파티션을 나누지 않는다.
- 남기지 못해도 결과는 돌려준다. 다음에 다시 시험할 뿐이다. 로그에는 오류 종류만 남긴다.
- 저장소의 내용은 시간이 지나며 바뀌지만, 결과를 다시 시험하는 기간은 아직 정하지 않았다.

## 작업 지시서 (`RunbookWriter`)

취약점 하나, 서버 하나마다 관리자가 따라 할 지시서(`Runbook`)를 만든다. 지시서는 안내다. 에이전트는 아무것도 실행하지 않고, 명령을 `access/commands.py`에 넣지 않는다(SEC-01, AGT-02). 절차와 명령은 모두 코드가 만든다.

### 지시서에 들어가는 것

1. 패키지마다(`RunbookStep`)
   - 설치된 버전 → 고친 버전, 바뀌는 정도, 업그레이드 시험 결과, 함께 지워지거나 바뀔 패키지(#60)
   - 업그레이드, 확인, 되돌리기 명령
   - 알아 둘 것: 되돌리기에 필요한 것, 확인할 버전 같은 것
2. 재시작: 서비스는 `systemctl restart`, 커널은 재부팅, 라이브러리는 그것을 쓰는 서비스를 찾는 명령을 안내한다. 같은 것은 한 번만 넣는다.
3. 확인: `vuln-agent scan <서버>`를 돌려 목록에서 빠지는지 본다.
4. 모델이 쓴 설명: 따로 제목을 두고 인용으로 넣는다(아래).

`Runbook.markdown()`이 Markdown으로 만든다. 화면은 HTML을 끈 Markdown으로 보여 준다(SEC-06).

### 패키지 관리자별 명령 틀 (`PackageManager`)

Debian·Ubuntu, SUSE, Alpine의 발견은 OSV처럼 소스 패키지 이름이다. 그래서 명령이 그 소스에서 만들어진 설치된 패키지들을 찾아 올린다.

| 생태계 | 업그레이드 | 확인 | 되돌리기 | 지우기(악성) |
|---|---|---|---|---|
| Debian, Ubuntu | `apt-get update` 뒤, `dpkg-query`로 그 소스의 바이너리를 찾아 `apt-get install --only-upgrade` | `dpkg-query`로 바이너리와 버전 | `apt-get install --allow-downgrades BINARY_PACKAGE=<이전 버전>` | 같은 바이너리를 `apt-get purge` |
| Red Hat 계열 | `dnf upgrade '<패키지>-<버전>'` | `rpm -q` | `dnf downgrade` | `dnf remove` |
| SUSE, openSUSE | `zypper refresh` 뒤, `rpm -qa`로 그 소스의 바이너리를 찾아 `zypper update` | `rpm -qa`와 소스 RPM | `zypper install --oldpackage` | 같은 바이너리를 `zypper remove` |
| Alpine | `apk update` 뒤, 그 origin의 패키지를 찾아 `apk upgrade` | `apk list --installed` | `apk add 'BINARY_PACKAGE=<이전 버전>'` | 같은 패키지를 `apk del` |
| PyPI | `python3 -m pip install '<패키지>==<버전>'` | `pip show` | 이전 버전으로 설치 | `pip uninstall` |
| npm | `npm install '<패키지>@<버전>'` | `npm ls` | 이전 버전으로 설치 | `npm uninstall` |

- Go와 crates.io의 패키지는 프로그램 안에 들어 있어 서버에서 따로 올릴 수 없다. 지시서에는 프로그램의 위치와 함께, 프로그램의 새 버전을 설치하거나 고친 버전으로 다시 빌드하라는 안내를 넣는다 (2026-12-22).
- RubyGems, Packagist, NuGet(2026-12-20에 대조를 더함)과 Maven(2026-12-22에 대조를 더함)은 아직 명령이 없다. Maven은 jar를 바꾸는 패키지 관리자가 서버에 없어서 명령을 만들 수 없다. 대신 위치(`Installed at /srv/shop/shop.jar!/BOOT-INF/lib/log4j-core-2.14.1.jar.`)를 안내에 넣어 어느 jar를 바꿔야 하는지 보인다. 명령이 없는 생태계에도 위치를 보인다 **(제안)**. 지시서에는 위치와, 설치한 방법대로 고친 버전으로 올리라는 안내(`No commands are known for …`)가 들어간다. 모의 실행을 켜도 이미지가 없어 `확인 불가 (no test image for …)`다.
- 소스로 찾은 패키지는 `packages=$(…); sudo zypper update ${packages:?none is installed}`처럼 넘긴다. 이름 없는 `zypper update`와 `apk upgrade`는 서버 전체를 올리므로, 찾은 것이 없으면 셸이 명령을 시작하지 않고 실패로 끝낸다. 설정만 남은 Debian 패키지(`rc`)는 설치된 것으로 치지 않는다 (#236, 2026-12-22). 설치가 끝나지 않은 패키지(`half-configured` 등)는 수집기와 같이 설치된 것으로 본다.
- 커널은 이미지와 새 커널을 데려오는 패키지의 소스가 다르다. Debian·Ubuntu에서는 `linux-signed-amd64`, `linux-signed`, `linux-meta`도 `linux`로 보고(`linux-meta-aws`는 `linux-aws`) 함께 올린다. Ubuntu가 커널마다 만드는 NVIDIA 모듈(`linux-restricted-modules`)도 같다. 빠지면 새 커널로 켰을 때 GPU 드라이버가 없다. 새 커널은 옛 커널 옆에 설치되며, `linux-image-amd64`나 `linux-generic` 같은 패키지가 없는 서버에는 새 커널이 저절로 오지 않는다는 안내를 넣는다. SUSE 커널의 소스는 `.nosrc.rpm`으로 끝난다 (#236, #237, 2026-12-22).
- 어느 명령도 `-y`를 붙이지 않는다. 관리자가 함께 바뀌는 패키지를 보고 고른다.
- 소스 이름과 origin은 정규식이 아니라 `awk`의 칸 비교로 찾는다. `libstdc++`의 `+`가 정규식 문자로 읽히지 않게 하기 위해서다.
- 되돌리기의 `BINARY_PACKAGE`는 확인 명령이 보여 주는 패키지마다 바꿔 쓴다. 셸 문법이 아닌 낱말이라, 그대로 복사해 실행해도 파일을 읽거나 만들지 않고 패키지를 찾지 못해 끝난다.

- 고친 버전이 없으면(`none`) 명령을 넣지 않고 완화 방법을 찾아보라고 안내한다.
- Ubuntu Pro에서만 있으면(`ubuntu pro only`) `pro attach`로 받거나 완화 방법을 찾으라고 안내한다.
- 재시작할 서비스를 찾는 명령: `needrestart -r l`(apt), `dnf needs-restarting -s`, `zypper ps -s`.

### 악성 패키지 (`MAL-`)

악성 패키지는 고친 버전을 기다릴 버그가 아니다. 지시서는 업그레이드 대신 이렇게 쓴다.

1. 지우는 명령과, 지워졌는지 보는 확인 명령. 되돌리기는 없다. 업그레이드 시험도 하지 않는다.
2. requirements, package.json, 잠금 파일, 이미지에서도 빼라는 안내. 그러지 않으면 다음 배포에 돌아온다.
3. `## Respond`: 서버가 침해되었다고 본다.
   - 그 코드가 읽을 수 있던 비밀 값을 바꾼다.
   - 남긴 흔적(프로세스, 예약 작업, systemd 유닛, `authorized_keys`, 낯선 연결)을 찾는다.
   - 찾았거나 배제할 수 없으면 서버를 다시 만든다.
   - 어떻게 들어왔는지 찾는다.
4. 재시작 대신, 그 코드를 불러 쓰던 것을 재시작하거나 멈추라는 안내.

모델 설명에도 `malicious_package`를 보내, 지우고 침해된 것으로 다루라고 설명하게 한다.

### 서버에서 온 값 (SEC-06)

- 패키지 이름과 버전은 `is_safe_package`를 통과해야 명령에 들어간다. 통과하지 못하면 자리 표시를 넣지 않고 명령을 빼며, 서버에서 확인하라는 안내만 붙는다. 이전 버전만 통과하지 못하면 되돌리기 명령만 뺀다.
  - 명령 안에 `<이름>` 같은 자리 표시를 두면 셸이 리다이렉션으로 읽어 파일을 읽거나 만든다(#136 리뷰).
- 제목과 재시작 안내 같은 글에도 서버의 패키지 이름과 버전은 한 낱말일 때만 그대로 넣는다. 아니면 `[check the package name]`, `[check the version]`이 대신 들어간다. 줄바꿈이 든 이름이 가짜 코드 블록을 만들지 못하게 하기 위해서다.
- 서비스 이름, 서버 이름, 취약점 번호도 정해진 글자만 넣는다.
- 언어별 패키지의 위치는 평범한 절대 경로일 때만 보여 준다.
- 패키지 관리자의 오류 문장은 한 줄로 줄이고 백틱을 바꿔, 코드 블록을 열지 못하게 한다.

### 모델이 쓴 설명 (`RunbookExplainer`)

모델을 부르므로 `assistant` 모듈에 둔다. `remediation`은 모델 없이 동작한다(AGT-03).

- 모델에 보내는 것: 취약점 번호와 요약, 패키지마다 이름·생태계·버전·수정 상태·바뀌는 정도·시험 결과·함께 바뀔 패키지, 재부팅과 서비스 재시작 여부. 웹 화면에서 부르면 파급효과의 개수와 종류를 더한다([관리자가 점검하는 흐름 설계](admin-scan.md#모델의-설명)).
- 보내지 않는 것: 서버 이름과 주소, 위치, 서비스 이름, 명령, 사실 값, 파일 내용(SEC-04).
  - 지시서는 서버 하나의 것이라, #34에서 정한 "서버 A" 같은 바꾼 이름도 필요 없어 아예 보내지 않는다.
- 요약은 외부 자료라 `<data>` 안에 이스케이프해서 넣고, 지시로 읽지 말라고 적는다.
- 작업은 `explain`이고, 모델은 `VULN_AGENT_TASK_MODEL`이다.
- 모델의 답은 `explanation`에 글로만 남는다. 명령과 판정은 바꾸지 않는다. Markdown에서는 "Explanation written by a model" 아래 인용으로 넣는다.
- 모델이 없거나 거부하거나 실패하면 설명 없이 지시서가 나온다. `explanation_note`가 이유를 말하고, 다른 모델은 쓰지 않는다(MDL-04). 오류는 종류만 남긴다.
- 설명이 그 취약점이나 패키지, 서버가 지금 안전하다고 말하면(`SafetyClaims`, AGT-02) 설명을 버리고 이유를 남긴다. "올리면 안전해요"처럼 고친 뒤를 말하거나, "재시작해도 접속에는 영향이 없어요"처럼 작업을 말하는 문장은 괜찮다.
- `ModelCallLog`를 주면 호출의 사용량을 본문 없이 남긴다(#69).

## CLI와 에이전트 연결 (`Remediation`)

명령줄과 에이전트가 같은 `Remediation`으로 읽는다. 저장된 발견, 스냅숏, 취약점 자료만 읽고 아무것도 바꾸지 않는다.

- 취약점은 CVE로도, OSV 레코드 id(`DEBIAN-CVE-…`, `DSA-…`)로도 찾는다. 해결되지 않은 발견이 없으면 `RemediationError`다.
- 서버 이름은 `ServerStore.get()`으로만 확인한다(SEC-02). 등록되지 않은 이름은 `ServerError`, 그 서버에 영향이 없으면 `RemediationError`로 거부한다.
- 거부는 전용 오류인 `RemediationError`로만 낸다. `LookupError`를 잡으면 코드 버그의 `KeyError`, `IndexError`까지 거부처럼 보여 묻히기 때문이다(#137 리뷰).
- `Application`이 만들고, 업그레이드 시험기는 `VULN_AGENT_UPGRADE_TEST_RUNTIME`로 고른다. 설정을 쓸 수 없으면 다른 명령은 멈추지 않는다. 모의 실행만 그 이유와 함께 `확인 불가`가 된다.

### 명령줄

| 명령 | 하는 일 |
|---|---|
| `vuln-agent impact <취약점>` | 영향받는 서버마다 패키지, 버전, 수정 상태, 재시작, 확인 불가를 보여 준다 |
| `vuln-agent runbook <취약점> [서버]` | 서버마다 작업 지시서를 Markdown으로 출력한다. 서버를 생략하면 영향받는 모든 서버 |
| `vuln-agent runbook … --explain` | `VULN_AGENT_TASK_MODEL`의 모델이 쓴 설명을 붙인다. 이 옵션이 없으면 모델을 부르지 않는다(CHK-05) |

출력은 제어 문자를 이스케이프한다. 서버와 모델에서 온 글이 섞여 있기 때문이다(SEC-06).

### 에이전트 도구

| 도구 | 하는 일 |
|---|---|
| `explain_impact(advisory_id)` | `vuln-agent impact`와 같은 글을 돌려준다 |
| `get_runbook(advisory_id, server)` | 그 서버의 지시서를 Markdown으로 돌려준다. 모델 설명은 붙이지 않는다. 대화의 모델이 직접 설명한다 |

- 대화에서는 업그레이드를 모의 실행하지 않는다. 저장된 시험 결과만 보여 주고, 없으면 "`vuln-agent runbook`으로 시험한다"는 이유와 함께 `unknown`이다(#137 리뷰).
  - 모의 실행은 패키지마다 몇 분씩 걸린다. 이벤트 루프 하나로 도는 웹에서 돌리면 그동안 모든 사용자의 화면이 멈춘다.
  - 대화의 모델이 에이전트 호스트에 컨테이너를 띄우게 하지 않는다. `unknown`은 저장하지 않으므로, 같은 질문마다 다시 띄우게 되기도 한다.
  - 그래서 `Remediation`은 지시서 작성기를 둘 갖는다. 명령줄의 것은 모의 실행을 하고, 대화의 것(`stored_runbooks`)은 같은 저장소를 읽기만 한다.

- 둘 다 읽기만 한다. 실행, 설치, 업그레이드, 재시작을 하는 도구는 없다(AGT-02).
- 결과에는 등록 이름만 있고 주소와 파일 내용은 없다(SEC-04). 결과는 대화의 다른 도구 결과처럼 가려진다.
- 거부는 `Rejected: …`로 끝나는 실패한 도구 호출이다.
- 시스템 프롬프트에 "지시서의 명령을 get_runbook이 준 그대로 전하고, 바꾸거나 더하거나 빼지 않는다"를 더했다.
- 자동 작업(`TaskAgent`)에는 이 도구들을 주지 않는다.
