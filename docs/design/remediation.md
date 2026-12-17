# 조치 설계: 영향 분석

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-17. 영향 분석(#59)을 만들었다. 업그레이드 시험(#60), 작업 지시서(#61), CLI와 에이전트 연결(#62)은 남았다 |
| 관련 이슈 | #34의 설계 코멘트, #59 |
| 관련 요구사항 | [AGT-03](../requirements/AGT-03-deterministic-verdicts.md), [CHK-04](../requirements/CHK-04-unknown-results.md), [CHK-06](../requirements/CHK-06-facts-and-snapshots.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [VUL-02](../requirements/VUL-02-distro-package-matching.md) |

## 정한 것

- 새 모듈 `remediation`을 `scan` 다음, `assistant` 앞에 둔다. #60과 #61도 여기에 들어간다.
- 영향 분석은 코드가 만든다. 저장된 발견(`ReportStore.open_findings`)과 서버마다 최신 스냅숏만 쓰고, 서버에 접속하지 않는다.
- 서버는 등록 이름으로만 나온다. 주소는 영향 분석에 들어오지 않는다.

## 영향 분석 (`ImpactAnalyzer`)

해결되지 않은 발견을 취약점 번호로 묶는다. 서버마다 다음을 담는다(`ServerImpact`).

| 항목 | 출처 |
|---|---|
| 패키지, 설치된 버전, 고친 버전, 수정 상태, 위치 | 발견 |
| 기준 시각 | 최신 스냅숏의 수집 시각 |
| 다시 시작할 것(`Restart`) | 패키지 이름의 표 |
| 관련 서비스와 실행 여부 | 표의 서비스 이름 → 사실 목록의 `service` 항목(`key = running`) → 스냅숏 |
| 재부팅 대기 | 커널 발견이면 실행 중인 커널과 설치된 커널을 비교 |
| 억제됨 | 관리자가 이 서버에서 이 취약점을 억제했는지. 억제해도 목록에 남는다 |

고칠 수 있는 취약점이 먼저, 그다음은 영향받는 서버가 많은 순서다. 심각도는 아직 없다(#34의 3번).

### 다시 시작할 것

| `Restart` | 언제 |
|---|---|
| `REBOOT` | 커널 패키지(`linux-image-*`, `kernel` 등) |
| `SERVICES` | 표에 있는 서버 프로그램(`openssh-server` → `ssh`, `sshd` 등) |
| `LIBRARY_USERS` | 공유 라이브러리(`openssl`, `libc6` 등). 쓰는 서비스를 다시 시작하라고 안내한다 |
| `APPLICATION` | 언어별 패키지. 그 위치의 애플리케이션 |
| `UNKNOWN` | 표에 없는 패키지 |

표는 `remediation/package_services.py`에 있다. 라이브러리를 쓰는 프로세스를 정확히 찾으려면 `/proc/*/maps`를 읽는 사실이 필요해서, 사실 목록을 늘릴 때 다시 정한다.

### 확인 불가

확인하지 못한 것은 `unknowns`에 이유와 함께 남는다. 서비스가 비어 있어도 `unknowns`가 있으면 "영향 없음"이 아니다(CHK-04).

- 등록한 뒤 모은 스냅숏이 없다: `snapshot`, `not collected`
- 서비스의 사실이 사실 목록에 없다: 서비스 이름들, `not collected`
- 사실 목록에는 있지만 수집하지 못했다: 스냅숏의 `missing`에 있는 이유
- 커널 목록을 읽지 않았다: `installed kernels`, `not collected`

스냅숏을 믿을 기간은 아직 정하지 않았다(CHK-06). 그래서 오래된 스냅숏을 확인 불가로 바꾸지 않고 수집 시각만 보여 준다.

## 설치된 커널

대조에는 실행 중인 커널만 쓴다(VUL-02). 재부팅 대기를 알려면 설치된 커널도 알아야 해서, 수집기가 설치된 커널들의 릴리스(`uname -r` 형태)를 `Inventory.kernels`에 담고 `snapshots.installed_kernels`에 저장한다(마이그레이션 `0010`). 읽지 않았으면 NULL이다. 수집기는 아직 빈칸이라 채울 때 함께 모은다.

릴리스는 숫자는 숫자로, 나머지는 글자로 비교한다(`6.1.0-9` < `6.1.0-18`).
