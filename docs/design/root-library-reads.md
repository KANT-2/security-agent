# root로 라이브러리와 컨테이너 안 읽기 설계

| 항목 | 값 |
|---|---|
| 상태 | 설계안 **(제안)**. 2026-12-20에 썼다. 코드는 없다 |
| 관련 이슈 | #5, #13, #108 |
| 관련 요구사항 | [SRV-05](../requirements/SRV-05-root-access-request.md), [VUL-03](../requirements/VUL-03-library-discovery.md), [CHK-07](../requirements/CHK-07-uncovered-software.md), [CHK-06](../requirements/CHK-06-facts-and-snapshots.md), [SEC-01](../requirements/SEC-01-read-only.md) |

## 남은 것

- **읽을 수 없는 라이브러리 폴더:** 라이브러리 탐색은 점검 계정으로 돈다. 다른 사용자의 홈처럼 읽을 수 없는 디렉터리는 `확인 불가 (permission denied)`로 이름과 함께 보고하고, 그 서버는 취약점이 없어도 `확인 불가`가 된다 ([라이브러리 탐색](advisories.md#탐색)).
- **컨테이너:** 런타임(Docker, Podman, containerd)이 있다는 것만 "점검하지 않은 것"으로 보고한다. 컨테이너와 이미지의 파일은 root만 읽을 수 있고(`/var/lib/docker`, `/var/lib/containers/storage`, `/var/lib/containerd`), 컨테이너 목록도 root나 docker 그룹이 있어야 볼 수 있다 ([점검하지 않은 것](advisories.md#점검하지-않은-것)).

## 지켜야 할 결정 (2026-12-19)

1. 서버에는 프로그램을 두지 않고 sudo 규칙만 둔다.
2. 규칙마다 프로그램 하나를 절대 경로로, 인자를 모두 적는다. 와일드카드를 쓰지 않는다.
3. root로는 파일 내용을 읽지 않는다. 지금 root로 하는 것은 파일 속성(`stat`), sshd 인증 기록(점검 계정의 awk를 거친다), sshd 설정(`sshd -T`)뿐이다.
4. root로 읽은 것도 수집기가 사실 목록의 키만 남기고 버린다.

이 설계는 1, 2를 그대로 지킨다. 3을 바꾸는 안(다)도 비교를 위해 적었지만 추천하지 않는다.

## 생태계마다 필요한 것

| 무엇 | 이름과 버전이 있는 곳 | root로 필요한 것 |
|---|---|---|
| PyPI | `*.dist-info`, `*.egg-info` 폴더의 **이름** | 이름만 |
| RubyGems | `specifications/*.gemspec` 파일의 **이름** | 이름만 |
| npm | `package.json`의 내용 | 내용 |
| Packagist | `vendor/composer/installed.json`의 내용 | 내용 |
| NuGet | `*.deps.json`의 내용 | 내용 |
| Maven | jar, war, ear의 이름 목록과 그 안의 `pom.properties`, 안쪽 jar에 든 `pom.properties`의 이름(2026-12-22 정함) | 내용 |
| 컨테이너 안의 배포판 패키지 | dpkg의 `status`, rpm DB, apk의 `installed`의 내용. 위치는 이미지 레이어와 컨테이너마다 다르다 | 내용. 경로를 미리 알 수 없다 |

결정 3을 지키면 root로 읽을 수 있는 것은 PyPI와 RubyGems뿐이다.

## 안

### 가. root로 이름만 찾는다 (추천)

탐색 위치마다, 이름으로 찾는 생태계마다 `find` 규칙을 하나씩 둔다. 인자가 모두 고정되어 있어 `-exec`, `-delete` 같은 동작을 붙일 수 없고, 파일 내용은 읽지 않는다.

```
scan ALL=(root) NOPASSWD: /usr/bin/find /home -xdev -name \*.dist-info -print -prune
scan ALL=(root) NOPASSWD: /usr/bin/find /home -xdev -name \*.egg-info -print -prune
scan ALL=(root) NOPASSWD: /usr/bin/find /home -xdev -name \*.gemspec -path \*/specifications/\* -print
```

- 인자의 `*`는 `\*`로 적어 sudo가 글자 그대로 맞추게 한다. 그래서 규칙에 와일드카드가 없다(결정 2). 위 줄은 `visudo -cf -`가 받아들인다(2026-12-20 확인). sudo가 `\*`를 글자 그대로 맞추는지는 시험용 SSH 서버에서 실제 sudo로 확인해야 한다.
- 점검 계정은 `sudo -n /usr/bin/find …`의 출력을 지금의 탐색 스크립트처럼 받아 거른다. root로는 `find`만 돈다. sshd 인증 기록을 점검 계정의 awk로 받는 것과 같다.
- 폴더 이름에 줄바꿈이 있으면 `-print`의 출력에서 다른 줄로 보인다. 점검 계정의 탐색은 그런 폴더를 건너뛰고 개수를 남긴다(SEC-06). root 규칙도 같게 해야 하므로, 만들 때 `-print` 대신 이름 사이에 NUL을 두는 `-print0`을 쓰고 받는 쪽에서 거른다 **(제안)**.
- 규칙의 수는 탐색 위치 × 3이다. 기본 위치 여섯 곳이면 18줄이다. 탐색 위치가 바뀌면 규칙도 바뀐다(사실 목록의 파일이 바뀌면 `stat` 규칙이 바뀌는 것과 같다).
- 점검 계정으로 먼저 찾고, 읽을 수 없는 디렉터리가 있던 위치만 root로 다시 찾는다. 규칙이 있는지는 지금처럼 `sudo -n -l <명령>`으로 묻는다.
- 모든 점검이 라이브러리를 찾으므로 sshd 설정처럼 **계속**과 **거부** 중에서만 고른다. 서버 화면의 **sudo 규칙**에서 정한다.
- 경로(다른 사용자의 홈 아래 폴더 이름)는 지금처럼 라이브러리의 위치로 스냅숏에 남는다. 내용은 없다.
- npm, Packagist, NuGet, Maven은 그대로 `확인 불가`다. 이유에 "root로는 이름만 찾으므로 내용이 필요한 npm, PHP, .NET, Java 라이브러리는 점검하지 못했다"를 더한다.

### 나. 관리자가 점검 계정에 읽기 권한을 준다 (ACL)

에이전트가 읽지 못한 디렉터리마다 `setfacl -R -m u:scan:rX <디렉터리>`를 출력하고, 관리자가 검토해 서버에서 실행한다. root 권한을 더하지 않고, 지금의 탐색이 npm, PHP, .NET, Java까지 그대로 읽는다.

- 읽을 수 없는 디렉터리는 대개 홈 전체(`/home/alice`)다. 그 안의 어디에 라이브러리가 있는지는 읽기 전에 모르므로, 권한도 홈 전체에 주게 된다. 그러면 점검 계정이 `.env`, 키, 메일까지 읽을 수 있고, 점검 계정의 키가 새면 그 내용도 샌다.
- 그래서 에이전트가 기본으로 내놓지는 않고, 관리자가 라이브러리 폴더를 알 때 그 폴더에만 주도록 안내하는 데 그친다 **(제안)**.

### 다. 내용 읽기를 좁게 허용한다 (결정 3을 바꿈, 추천하지 않음)

```
scan ALL=(root) NOPASSWD: /usr/bin/find /home -xdev -type f -name package.json -path \*/node_modules/\* -exec /usr/bin/head -c 1048576 {} +
```

- 인자는 고정이지만, 그 위치에 쓸 수 있는 사용자는 누구나 `node_modules/x/package.json`을 만들 수 있다. `find`가 일반 파일인지 본 뒤 `head`가 열기 전에 그 파일을 `/etc/shadow`로 가는 링크로 바꾸면 root가 그 내용을 읽어 수집기로 보낸다. JSON이 아니라서 버려지지만 내용은 이미 서버를 떠났다. `dd iflag=nofollow`는 마지막 이름만 막고, 중간 디렉터리를 바꿔치는 것은 막지 못한다.
- 결정 3은 바로 이런 일을 막으려고 정했다. 그래서 추천하지 않는다.

### 라. 컨테이너 목록을 root로 읽는다 (추천)

```
scan ALL=(root) NOPASSWD: /usr/bin/docker ps --all --no-trunc --format\={{.ID}}|{{.Image}}|{{.Names}}|{{.State}}
scan ALL=(root) NOPASSWD: /usr/bin/podman ps --all --no-trunc --format\={{.ID}}|{{.Image}}|{{.Names}}|{{.State}}
```

- "점검하지 않은 것"에 런타임의 흔적 대신 컨테이너마다 이름, 이미지, 상태를 보인다. 무엇을 따로 점검해야 하는지 알 수 있다.
- `--format`으로 이 네 값만 받는다. 명령줄과 환경 변수에는 비밀번호가 있을 수 있어서 받지 않는다. 위 줄은 `visudo -cf -`가 받아들인다(2026-12-20 확인). `=`는 sudoers 규칙대로 `\=`로 적는다.
- containerd만 있는 서버(Kubernetes 노드)는 `ctr`의 출력에 명령줄이 섞이지 않는지 먼저 확인해야 해서 넣지 않았다 **(제안)**.
- 목록은 서버 상태를 바꾸지 않는다(CHK-07).

### 컨테이너 안은 점검하지 않는다 (추천)

컨테이너 안의 패키지 목록은 이미지 레이어의 파일 내용이다. 경로가 레이어와 컨테이너마다 달라 와일드카드 없이 규칙에 적을 수 없고(결정 2), 내용을 root로 읽어야 한다(결정 3). 다른 길도 막혀 있다.

| 길 | 막히는 이유 |
|---|---|
| `docker exec <컨테이너> cat /var/lib/dpkg/status` | 컨테이너 안에서 프로그램을 실행한다. 인자가 컨테이너마다 달라 규칙에 적을 수 없다 |
| `docker image save`, `docker export` | 이미지 전체를 꺼낸다. 비밀이 든 파일도 함께 나온다 |
| `docker sbom`, `docker scout` 같은 플러그인 | 서버에 설치해야 한다 (SEC-01, SRV-03) |
| 레이어의 `status` 파일을 `find … -exec`로 읽기 | 다와 같은 링크 바꿔치기. 컨테이너 안의 사용자도 레이어에 링크를 만들 수 있다 |

그래서 컨테이너 안은 "점검하지 않은 것"으로 두고, 이미지는 레지스트리나 CI의 이미지 점검으로 확인하라고 보고서에서 안내한다 **(제안)**.

## 정할 것

1. 가(root로 이름만 찾기)를 받을지. 받으면 PyPI와 RubyGems만 읽을 수 없는 폴더 안까지 찾는다.
2. 읽을 수 없는 폴더 안의 npm, PHP, .NET, Java를 `확인 불가`로 둘지, 나(ACL 안내)를 함께 둘지.
3. 라(컨테이너 목록)를 받을지, 어느 런타임까지 넣을지(Docker, Podman, containerd).
4. 컨테이너 안은 점검하지 않는 것으로 정할지.
5. 가와 라의 허락을 **계속**과 **거부**로만 받을지(sshd 설정과 같게).
