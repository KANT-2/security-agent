# VUL-03 언어별 패키지 수집

| 항목 | 값 |
|---|---|
| 종류 | 기능 |
| 상태 | 확정 |
| 구현 단계 | 3b, 7 |
| 구현 상황 | 완료. Python, npm, Ruby, PHP, .NET, Go, Rust, Java를 찾는다. Go와 Rust는 실행 파일에 적힌 목록으로 찾는다(2026-12-22). Java는 jar, war, ear와 그 안의 jar를 읽는다([Java](../design/advisories.md#java)) ([설계](../design/advisories.md#언어별-라이브러리)) |

## 요구사항

Python, npm 등 언어별 패키지 관리자로 설치한 라이브러리를 서버에서 찾아야 한다.

## 이유

서비스 코드가 쓰는 라이브러리는 대부분 배포판 패키지 관리자에 나오지 않는다.

## 세부 조건

- Python과 npm을 먼저 지원하고, 이후 Ruby와 PHP, 그다음 Java, Go, .NET, Rust 순서로 넓힌다.
- 대상 서버에서 `pip`나 `npm`을 실행하지 않고 설치 기록 파일만 읽는다.
- 기본 탐색 위치는 `/opt`, `/srv`, `/var/www`, `/home`, `/usr/local`, `/usr/lib`이고 서버마다 바꿀 수 있다.
- 네트워크 드라이브는 제외하고, 낮은 우선순위로 실행하며 시간 제한을 둔다. 건너뛴 네트워크 드라이브는 점검하지 않은 것으로 보고한다 (CHK-07).
- 탐색하지 못한 위치를 보고한다.
- 점검 계정이 읽을 수 없는 디렉터리(다른 사용자의 홈 등)는 `확인 불가`로 두고, 디렉터리 이름과 함께 "점검 계정이 읽을 수 없어 그 안의 라이브러리를 점검하지 못했다"는 이유를 보인다 (2026-12-17 정함). 그 안에 라이브러리가 있을 수 있으므로 서버 상태를 바꾸지 않는 "점검하지 않은 것"(CHK-07)으로 옮기지 않는다. 이런 서버는 취약점이 없어도 `확인 불가`가 되므로, 보고서만 보고도 왜 그런지 알 수 있게 이유를 적는다.
- Java는 jar, war, ear 압축의 이름 목록과 그 안의 `META-INF/maven/*/*/pom.properties`를 읽는다. 안쪽 jar는 groupId를 알려고 하나씩 읽되 그 안에 든 `pom.properties`의 이름만 남긴다. 압축을 디스크에 풀거나 임시 파일을 만들지 않고, `java`, `mvn`을 실행하지 않고, root로 실행하지 않는다. 시간 제한은 5분이고 `/usr/share/java`, `/usr/share/maven-repo`, `/usr/lib/jvm`은 뺀다 (2026-12-22 정함).
- Java 압축이 있는데 쓸 수 있는 `unzip`이 없으면 `확인 불가`로 두고, "unzip이 설치되어 있지 않아 Java 압축 N개를 읽지 못했다"는 이유를 보인다. "점검하지 않은 것"으로 옮기지 않는다. 압축이 없는 서버에는 나오지 않는다 (2026-12-22 정함).
- fat jar의 `BOOT-INF/lib`, war의 `WEB-INF/lib`, ear 안에 든 안쪽 jar는 파일 이름에서 artifactId와 버전을 알아낸다. groupId는 안쪽 jar에 적힌 것을 쓰고, 적혀 있지 않으면 대조할 때 찾는다(VUL-04) (2026-12-22 정함).
- 직접 설치하거나 빌드한 소프트웨어와 컨테이너는 찾아서 "점검하지 않은 것"으로 보고한다 (CHK-07). 그 안의 패키지를 점검하는 방법은 따로 설계한다 (2026-12-17 정함. 전에는 대상이 아니었다).

## 인수 기준

- [x] 가상환경 여러 개에 설치된 같은 라이브러리의 서로 다른 버전을 모두 찾는다.
- [x] 중첩된 `node_modules` 안의 패키지를 찾는다.
- [x] 수집하는 동안 대상 서버에서 `pip`, `npm`, `python`, `node`가 실행되지 않는다.
- [x] 시간 제한에 걸리면 탐색을 멈추고, 확인하지 못한 위치를 보고한다.
- [x] Bundler의 `vendor/bundle` 여러 곳에 설치된 같은 gem의 서로 다른 버전을 모두 찾는다.
- [x] Composer 프로젝트마다 `vendor/composer/installed.json`에 적힌 패키지를 찾는다. Composer 1과 2의 형식을 모두 읽는다.
- [x] .NET 앱의 `deps.json`에서 NuGet 패키지를 찾고, 앱 자신의 프로젝트와 파일로 참조한 어셈블리는 뺀다.
- [x] 수집하는 동안 대상 서버에서 `ruby`, `gem`, `bundle`, `php`, `composer`, `dotnet`이 실행되지 않는다.
- [x] Go 프로그램에서 모듈과 표준 라이브러리의 버전을 찾고, 비밀 값이 들 수 있는 빌드 설정은 서버 밖으로 내보내지 않는다.
- [x] `cargo auditable`로 빌드한 Rust 프로그램의 크레이트와 `cargo install`로 설치한 도구를 찾는다.
- [x] 목록이 없는 Go, Rust 프로그램을 점검하지 않은 것으로 보고한다.
- [x] 수집하는 동안 대상 서버에서 `go`, `cargo`, `rustc`와 찾은 프로그램이 실행되지 않는다.
- [x] jar, war, ear의 `pom.properties`에서 `groupId`, `artifactId`, `version`만 꺼내고, 그 파일의 다른 줄은 서버를 떠나지 않는다.
- [x] Spring Boot fat jar의 `BOOT-INF/lib`, war의 `WEB-INF/lib`, ear 안에 든 jar를 파일 이름으로 찾고, 위치를 `<바깥 파일>!/<안쪽 경로>`로 보인다.
- [x] 안쪽 jar에 groupId가 적혀 있으면 그것으로 `groupId:artifactId`를 안다. 같은 압축의 다른 jar에 적힌 groupId는 쓰지 않는다. 안쪽 jar가 없는 압축은 끝까지 읽지 않는다.
- [x] 수집하는 동안 대상 서버에서 `java`, `mvn`이 실행되지 않고, 압축이 풀리거나 파일이 생기지 않는다.
- [x] `unzip`이 없는 서버에 Java 압축이 있으면 개수와 까닭을 적은 `확인 불가`가 나오고, 압축이 없으면 나오지 않는다.
- [x] 읽지 못한 압축(깨진 파일, 암호 걸린 `pom.properties`, 세 키가 64KiB 뒤에 있는 `pom.properties`)과 안쪽 jar와 `pom.properties`가 합쳐 1,000개를 넘는 압축은 개수를 `확인 불가`로 보인다.

## 미정 사항

- 탐색 시간 제한의 값. Python과 npm 탐색 각각 5분으로 정했다 (2026-12-17). Java 탐색도 5분으로 정했다 (2026-12-22). Ruby, PHP, .NET 탐색도 각각 5분으로 두었다 (제안). Go와 Rust는 한 번에 찾고 5분이다 (2026-12-22).
- `pom.properties`가 없는 바깥 jar(Gradle로 빌드한 jar 등)를 파일 이름으로 읽을지. 지금은 읽는다 (제안). `main-1.0.jar`처럼 흔한 낱말인 회사 안 모듈이 남의 패키지(`org.openrefine:main`)로 잘못 대조될 수 있어서, `-SNAPSHOT` 버전이나 한 낱말 artifactId를 빼거나 `확인 불가`로 보일지도 정해야 한다 ([설계](../design/advisories.md#java)). 파일 이름에서 버전을 가르는 규칙과 플랫폼 꼬리(`-linux-x86_64`), JDK 꼬리(`-jdk15`)를 떼는 규칙도 제안이다.
- groupId가 적혀 있지 않은 안쪽 jar(Gradle이나 Ant로 빌드했거나, Maven에서 그 파일을 빼고 빌드한 것)의 artifactId를 OSV 자료의 groupId 여럿이 쓸 때 어떻게 판정할지. 지금은 `확인 불가`다 ([설계](../design/advisories.md#정하지-않은-것)).
- 상한들 (제안): 한 압축에서 보는 안쪽 jar와 `pom.properties` 1,000개, `pom.properties` 64KiB, 값 200자, 안쪽 이름 1,000자, 안쪽 jar마다 출력하는 groupId 10개, 그것을 찾는 `grep`의 메모리 256MiB, 모호한 `확인 불가`가 보이는 후보 5개와 위치 3개.
- JDK 자체의 버전을 무엇으로 대조할지. 지금은 `/usr/lib/jvm`을 빼고 대조하지 않는다.
- ear 안의 war 안에 든 jar처럼 두 겹 안쪽에 든 jar. 지금은 찾지 못한다.
- busybox `unzip`. 출력 모양은 맞췄지만 실제 busybox 서버로 시험하지 않았다.
- .NET 자체 포함 앱이 싣고 다니는 런타임(`deps.json`의 `runtimepack`)을 패키지로 볼지. 지금은 본다 (제안).
- Debian, Ubuntu에서 root로 `gem install`한 gem이 있는 `/var/lib/gems`를 기본 탐색 위치에 넣을지. 지금은 넣지 않아서, 서버 등록에서 더해야 찾는다.
- `node_modules`를 만들지 않는 Yarn PnP의 지원 여부. 지금 설계로는 찾지 못한다.

## 관련 요구사항

- [VUL-04](VUL-04-library-matching.md): 언어별 패키지 대조
- [SEC-03](SEC-03-no-attacks-or-load.md): 공격과 부하 금지
- [CHK-04](CHK-04-unknown-results.md): 확인 불가 보고
