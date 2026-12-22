# VUL-04 언어별 패키지 대조

| 항목 | 값 |
|---|---|
| 종류 | 기능 |
| 상태 | 확정 |
| 구현 단계 | 3b, 7 |
| 구현 상황 | 일부. Python(PEP 440), npm(SemVer 2.0), Ruby(`Gem::Version`), PHP(Composer), .NET(NuGet.Versioning), Go와 Rust(SemVer 2.0), Java(Maven `ComparableVersion`) 완료. 다른 생태계는 VUL-03을 따라 넓힌다 |

## 요구사항

수집한 라이브러리가 알려진 취약점에 해당하는지 생태계별 자료로 판정해야 한다.

## 이유

배포판 자료에는 언어별 패키지의 취약점이 없고, 버전 규칙도 생태계마다 다르다.

## 세부 조건

- 버전 비교는 생태계마다 정해진 규칙을 따른다.
- 배포판이 설치한 라이브러리는 배포판 자료로만 대조한다.
- CVE 번호가 없는 취약점도 다룬다. npm 취약점의 약 17%가 여기에 해당한다.
- 취약점마다 라이브러리가 발견된 위치를 보고한다.
- 취약한 기능을 실제로 쓰는지는 판단하지 않는다.
- Java 안쪽 jar는 그 안에 적힌 groupId로 대조한다. 적혀 있지 않으면 artifactId로 OSV Maven 자료의 이름을 찾는다. 하나만 맞으면 그 이름으로 대조하고, 여럿이 맞으면 후보 이름(몇 개까지만)과 함께 `확인 불가`로 두고, 맞는 것이 없으면 보고하지 않는다 (2026-12-22 정함).

## 인수 기준

- [x] Python과 npm에서 취약한 버전과 수정된 버전을 구분한다.
- [x] Ruby, PHP, .NET, Go, Rust에서 취약한 버전과 수정된 버전을 구분한다.
- [x] Java에서 Maven의 규칙(`1.0-alpha-1` < `1.0-rc1` < `1.0` < `1.0-sp1`, `1.0` = `1.0.0` = `1-ga`)으로 취약한 버전과 수정된 버전을 구분한다.
- [x] groupId가 적혀 있지 않은 Java 안쪽 jar의 artifactId가 자료에서 하나의 groupId에만 있으면 그 이름으로 판정하고, 여럿에 있으면 후보를 적은 `확인 불가`로, 없으면 아무것도 보고하지 않는다.
- [x] 취약한 범위가 여러 구간으로 나뉜 취약점을 정확히 판정한다. GitHub 레코드처럼 구간마다 항목을 따로 둔 것도 포함한다.
- [x] Debian의 `python3-requests`처럼 배포판이 설치한 라이브러리는 PyPI 자료로 판정하지 않는다.
- [x] Debian의 `ruby-*`, Ubuntu의 `dotnet8`처럼 배포판이 설치한 라이브러리는 RubyGems, NuGet 자료로 판정하지 않는다.

## 미정 사항

- groupId가 적혀 있지 않은 안쪽 jar의 artifactId를 여러 groupId가 쓸 때. 2026-12-22의 OSV Maven 자료에는 groupId 여럿이 쓰는 artifactId가 71개 있다(실측, 철회된 기록은 뺀다). 지금은 `확인 불가`다. 후보 모두가 같은 판정이면 그 판정을 쓰는 방법 등을 제안했다 ([설계](../design/advisories.md#정하지-않은-것), 제안). 보이는 후보는 5개, 위치는 3개까지다 (제안).
- 파일 이름으로만 아는 jar의 artifactId가 흔한 낱말일 때(`common`, `api`, `main`, `cli`). 회사 안 모듈이 남의 패키지로 잘못 대조될 수 있다 (VUL-03 미정 사항).

## 관련 요구사항

- [VUL-03](VUL-03-library-discovery.md): 언어별 패키지 수집
- [VUL-05](VUL-05-malicious-packages.md): 악성 패키지 탐지
