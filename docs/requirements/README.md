# 요구사항 목록

요구사항 하나에 문서 하나이며, 형식은 [TEMPLATE.md](TEMPLATE.md)를 따른다.

구조는 [스냅숏 설계](../design/snapshot.md)를, 웹 화면은 [웹 설계](../design/web.md)를 따른다.

| 상태 | 뜻 | 개수 |
|---|---|---|
| 확정 | 사용자가 직접 정했다 | 19 |
| 초안 | 작성자가 넣었고 사용자가 따로 확인하지 않았다 | 17 |
| 제안 | 사용자의 결정을 기다린다 | 1 |
| 설계 필요 | 내용을 아직 정하지 않았다 | 0 |

## 구현 단계

| 단계 | 내용 | 상태 |
|---|---|---|
| 0 | 개발환경, 모델 계층 | 완료. 실제 모델 호출은 키가 없어 미확인 |
| 1 | 점검 언어 | 완료. 해석기(Lean 4)와 증명, 앱에 잇기, 취약점 번호, 관리자의 초안 돌려 보기 완료 |
| 2a | 서버 등록, 점검 활성화, 사실 수집과 스냅숏 | 서버 등록과 접속 시험, 호스트 키 확인, 점검 활성화와 스냅숏의 저장소, 스냅숏을 믿는 조건, 파일·서비스·포트·HTTP·sshd 설정·커널을 읽는 probe, 첫 사실 목록과 알려진 취약점의 점검에 쓸 항목, Samba·nginx 설정 완료. Tomcat, httpd, BIND 설정은 #206 |
| 2b | root 권한 요청 | 도우미 대신 명령마다 인자까지 정한 sudo 규칙으로 정함(2026-12-19). 결정 저장소, 묻는 화면, 파일 속성과 sshd 기록·설정 읽기 완료 |
| 3a | 배포판 취약점 대조 (deb, rpm, apk) | 완료 |
| 3b | 언어별 패키지 대조 (Python, npm) | 완료. 점검하지 않은 소프트웨어 보고(CHK-07) 일부 |
| 4 | 에이전트 | 진행 중. 대화와 도구, 훅, 메모리, 압축, 가림, 실패 처리, 도구 결과 구분, 대화 기록(메시지, 도구 호출, 모델 호출, #69. 웹 대화는 로그인한 사용자의 것으로) 완료. 새 취약점 분류(#63~#67)는 분류 명령(`vuln-agent classify`), 작업 에이전트로 옮긴 분류, 결과를 기본 대화와 알림 채널로 보내기, 관리자가 답을 정하고 보는 API와 그 화면(#166)까지 완료. 조치 영향 분석(#59) 완료. 대화 밖 작업을 돌리는 작업 에이전트(#78)와 그 모델 호출 기록 완료. 대화에서 점검 작성(#33) 완료 |
| 5 | 웹 화면, 모델 선택 | 진행 중. 대화, 스트리밍, 모델 선택, 점검 활성화 요청, root 권한 요청, 서버 등록과 접속 시험, 도구 결과 표시, 정기 점검 결과를 기본 대화에 먼저 올리기와 결과 받기 설정(WEB-02), 로그인(비밀번호와 OTP, QR 등록), 사용자 관리, 사용자별로 나누기, 개발 모드, 답마다 판정 표시, 초당 60프레임 확인 완료 |
| 6 | 정기 실행과 알림, 점검 자동 작성 | 알림 채널과 정기 실행(3시간마다, 바뀌었을 수 있는 서버만 다시 수집) 완료, 점검 자동 작성 완료(#52. 하루에 한 번 웹 서버가 새 취약점을 분류하고 점검을 초안으로 쓴다). 실제 모델과 메일 서버로는 미확인 |
| 7 | Ruby, PHP, .NET, Java, Go, Rust | 진행 중. Ruby, PHP, .NET 완료(2026-12-20). Go, Rust 완료(2026-12-22). Java는 방법 제안만 있음 |
| 8 | 조치 모드 | 완료(2026-12-22). 작업 계정, 승인한 명령의 실행과 기록, 조치 대화와 승인 화면, 출력을 보고 보내기, 작업 지시서로 조치, 관리자 셸. 실제 모델로는 확인하지 않음 |

## 서버 등록과 접속 (SRV)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [SRV-01](SRV-01-server-registration.md) | 서버 등록 | 확정 | 2a |
| [SRV-02](SRV-02-ssh-host-verification.md) | SSH 접속과 호스트 키 확인 | 초안 | 2a |
| [SRV-03](SRV-03-ssh-key-restriction.md) | SSH 키 용도 제한 | 초안 | 2a |
| [SRV-04](SRV-04-check-activation.md) | LLM이 작성한 점검의 활성화 | 확정 | 2a |
| [SRV-05](SRV-05-root-access-request.md) | root 권한 요청 | 초안 | 2b |

## 점검 (CHK)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [CHK-01](CHK-01-internal-checks.md) | 서버 내부 상태 점검 | 확정 | 2a |
| [CHK-02](CHK-02-external-checks.md) | 외부 점검 | 확정 | 2a |
| [CHK-03](CHK-03-check-language.md) | 점검 언어 | 확정 | 1 |
| [CHK-04](CHK-04-unknown-results.md) | 확인 불가 보고 | 초안 | 2a |
| [CHK-05](CHK-05-command-line.md) | 명령줄 실행 | 초안 | 2a, 3a, 3b |
| [CHK-06](CHK-06-facts-and-snapshots.md) | 사실 목록과 스냅숏 | 초안 | 2a, 3a, 3b |
| [CHK-07](CHK-07-uncovered-software.md) | 점검하지 않은 소프트웨어 보고 | 확정 | 3a, 3b |

## 취약점 대조 (VUL)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [VUL-01](VUL-01-vulnerability-data.md) | 취약점 자료 수집 | 초안 | 3a |
| [VUL-02](VUL-02-distro-package-matching.md) | 배포판 패키지 대조 | 확정 | 3a |
| [VUL-03](VUL-03-library-discovery.md) | 언어별 패키지 수집 | 확정 | 3b, 7 |
| [VUL-04](VUL-04-library-matching.md) | 언어별 패키지 대조 | 확정 | 3b, 7 |
| [VUL-05](VUL-05-malicious-packages.md) | 악성 패키지 탐지 | 초안 | 3b |
| [VUL-06](VUL-06-new-vulnerability-alerts.md) | 새 취약점 알림 | 확정 | 3a, 3b |

## 에이전트 (AGT)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [AGT-01](AGT-01-write-checks.md) | 자연어로 점검 작성 | 확정 | 4 |
| [AGT-02](AGT-02-explain-results.md) | 결과 설명과 조치 안내 | 초안 | 4 |
| [AGT-03](AGT-03-deterministic-verdicts.md) | 판정에 LLM을 쓰지 않음 | 초안 | 2a, 3a, 3b |
| [AGT-04](AGT-04-model-check-limits.md) | LLM이 작성한 점검의 검증과 제한 | 초안 | 4 |
| [AGT-05](AGT-05-automatic-checks.md) | 새 취약점의 점검 자동 작성 | 확정 | 6 |

## 조치 (REM)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [REM-01](REM-01-approved-commands.md) | 관리자가 승인한 명령 실행 | 확정 | 8 |
| [REM-02](REM-02-administrator-shell.md) | 관리자 셸 | 확정 | 8 |

## 모델 (MDL)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [MDL-01](MDL-01-model-selection.md) | 모델 선택 | 확정 | 5 |
| [MDL-02](MDL-02-openai-compatible.md) | OpenAI API 호환 서버 지원 | 확정 | 0 |
| [MDL-04](MDL-04-no-automatic-fallback.md) | 모델 자동 전환 금지 | 초안 | 4, 5 |

## 보안과 제약 (SEC)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [SEC-01](SEC-01-read-only.md) | 대상 서버 읽기 전용 | 확정 | 모든 단계 |
| [SEC-02](SEC-02-registered-servers-only.md) | 등록된 서버만 점검 | 초안 | 2a |
| [SEC-03](SEC-03-no-attacks-or-load.md) | 공격과 부하 금지 | 초안 | 2a, 3b |
| [SEC-04](SEC-04-model-data-minimization.md) | 모델로 보내는 정보 제한 | 초안 | 4 |
| [SEC-05](SEC-05-langsmith-redaction.md) | LangSmith 기록 가리기 | 초안 | 0 |
| [SEC-06](SEC-06-untrusted-input.md) | 외부 입력을 믿지 않음 | 초안 | 2a, 4 |

## 웹 (WEB)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [WEB-01](WEB-01-web-interface.md) | 웹 화면 | 확정 | 5 |
| [WEB-02](WEB-02-chat-delivery.md) | 결과를 채팅으로 먼저 전달 | 확정 | 5 |

## 운영 (OPS)

| 번호 | 요구사항 | 상태 | 구현 단계 |
|---|---|---|---|
| [OPS-01](OPS-01-scheduled-scans.md) | 정기 점검 | 제안 | 6 |
| [OPS-02](OPS-02-notification-channels.md) | 알림 채널 | 확정 | 6 |
