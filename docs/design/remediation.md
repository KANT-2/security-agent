# 조치 설계: 영향 분석

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-17. 영향 분석(#59)을 만들었다. 업그레이드 시험(#60), 작업 지시서(#61), CLI와 에이전트 연결(#62)은 남았다 |
| 관련 이슈 | #34의 설계 코멘트, #59 |
| 관련 요구사항 | [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [CHK-06](../requirements/CHK-06-facts-and-snapshots.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [VUL-02](../requirements/VUL-02-distro-package-matching.md) |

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
| 억제됨 | 관리자가 이 서버에서 이 취약점을 억제했는지. 억제해도 목록에 남는다 |

악성 패키지가 맨 앞이다(VUL-05). 고친 버전이 없어도 앞에 둔다. 그다음은 고칠 수 있는 취약점, 그다음은 영향받는 서버가 많은 순서다. 서버 수는 발견 수가 아니라 서버의 수다. RHEL 커널처럼 한 서버에 같은 취약점의 발견이 여럿일 수 있어서다. 심각도는 아직 없다(#34의 3번).

### 다시 시작할 것

| `Restart` | 언제 |
|---|---|
| `REBOOT` | 커널 패키지. Debian·Ubuntu의 `linux`, `linux-signed*`, `linux-aws*`, `linux-azure*`, `linux-gcp*`, `linux-hwe*`, `linux-oem*`, `linux-lowlatency*`, `linux-raspi*`, `linux-image-*`. Red Hat·SUSE의 `kernel`, `kernel-*`(`kernel-firmware*`, `kernel-livepatch*` 제외). Alpine의 `linux-lts`, `linux-virt`, `linux-edge`, `linux-stable`, `linux-rpi*` |
| `SERVICES` | 표에 있는 서버 프로그램(`openssh-server` → `ssh`, `sshd` 등) |
| `LIBRARY_USERS` | 공유 라이브러리(`openssl`, `libc6` 등). 쓰는 서비스를 다시 시작하라고 안내한다 |
| `APPLICATION` | 언어별 패키지. 그 위치의 애플리케이션 |
| `UNKNOWN` | 표에 없는 패키지 |

표는 `remediation/package_services.py`에 있다. 라이브러리를 쓰는 프로세스를 정확히 찾으려면 `/proc/*/maps`를 읽는 사실이 필요해서, 사실 목록을 늘릴 때 다시 정한다.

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

스냅숏을 믿을 기간은 아직 정하지 않았다(CHK-06). 그래서 오래된 스냅숏을 확인 불가로 바꾸지 않고 수집 시각만 보여 준다.

## 설치된 커널

대조에는 실행 중인 커널만 쓴다(VUL-02). 재부팅 대기를 알려면 설치된 커널도 알아야 해서, 수집기가 설치된 커널들의 릴리스(`uname -r` 형태)를 `Inventory.kernels`에 담고 `snapshots.installed_kernels`에 저장한다(마이그레이션 `0011`). 읽지 않았으면 NULL이고, 커널 패키지가 없는 컨테이너는 빈 목록이다.

| 수집기 | 커널 패키지 | 릴리스 |
|---|---|---|
| dpkg | `linux-image-<릴리스>` (`linux-image-amd64` 같은 메타패키지 제외) | `6.1.0-21-amd64` |
| rpm (Red Hat 계열) | `kernel`, `kernel-core`, `kernel-rt(-core)`, `kernel-debug(-core)` | `5.14.0-427.13.1.el9_4.x86_64`, 디버그 커널은 `+debug` |
| rpm (SUSE) | `kernel-<종류>`. 최소 설치에서 `kernel-default` 대신 있는 `kernel-default-base`는 `default`로 본다 | `5.14.21-150500.55.39-default` |
| apk | `linux-<종류>` | `6.6.32-0-lts` |

비교는 rpmvercmp처럼 한다. 구분자는 무시하고 숫자는 숫자로, 글자는 글자로 비교하며, 숫자가 글자보다 새것이다. 그래서 `4.18.0-305.3.1.el8_4`가 `4.18.0-305.el8`보다 새것이다. 실행 중인 커널과 종류가 같은 커널끼리만 비교한다. 종류는 릴리스에서 숫자를 뺀 글자들이다(`amd64`와 `rt-amd64`는 다르다). 재부팅해도 다른 종류의 커널로 바뀌지는 않기 때문이다.
