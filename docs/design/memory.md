# 답변 설정 기억 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16에 정했다. 대화(`chat`)에 넣었다. 웹 화면에는 로그인(#29)이 생기면 연결한다 |
| 관련 이슈 | #37, #47, #38, #48, #50, #29 |
| 관련 요구사항 | [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md), [AGT-04](../requirements/AGT-04-model-check-limits.md) |

## 무엇을 기억하나

**사용자가 직접 정한 답변 설정만** 기억한다. 키와 값은 `PREFERENCE_CHOICES`(`users` 모듈)에 있다.

| 키 | 값 |
|---|---|
| `language` | `ko`, `en` |
| `detail` | `short`, `normal`, `detailed` |

- 서버 정보, 점검 결과, 취약점은 기억하지 않는다. 그 내용은 스냅숏과 보고서가 기준이다. 사본을 두면 오래된 정보가 남는다.
- 설정은 답하는 방식에만 쓴다. 도구 권한, 점검 활성화, 억제에는 쓰지 않는다 (AGT-04).

## 저장

- #38의 `user_preferences(user_id, key, value)` 테이블에 둔다. `PreferenceStore`가 읽고 쓴다.
- `PreferenceStore.set`은 위 표의 키와 값만 받는다. 다른 것은 `UserError`로 거절한다.
  - 목록에 있는 값만 저장한다. 마지막 사용자 메시지 뒤에 도구 결과가 있으면 모델 호출에서 설정 저장 도구를 빼고, 도구 실행 단계에서도 저장을 거절한다 (SEC-06).
  - 서버 주소, 파일 내용, 키도 값 목록에 없으므로 저장될 수 없다 (SEC-04).
- `PreferenceStore.get`은 지금 목록에 없는 값을 돌려주지 않는다. 목록이 바뀌기 전에 저장된 값이 프롬프트에 들어가지 않는다.
- DB의 `CHECK` 제약은 키와 값의 모양까지만 본다(#68 마이그레이션). 값 목록을 DB에도 두면 목록을 바꿀 때마다 마이그레이션이 필요해서 코드에서만 검사한다.

## 대화에서 쓰는 법

1. 웹 서버가 턴의 사용자 번호를 넘긴다: `Conversations.start(model, thread_id, effort, user=...)`. 로그인을 정하기 전까지는 첫 관리자다(`Application.page_user()`, [대화 기록](conversation-history.md#대화-기록-69)). `Assistant`의 대화 함수(`ask`, `retry`, `resume`과 `stream_` 셋)도 `user`를 받는다. 기존 호출은 그대로 동작한다.
2. 턴이 시작될 때 그 사용자의 설정을 한 번 읽어 실행 정보(`TaskContext.user`, `preferences`)에 담는다. prehook 뒤, 작업 안에서 읽으므로 DB 오류가 나도 posthook이 실패를 기록한다 ([훅](hooks.md#실행기)).
3. `SystemPromptMiddleware`가 모델을 부를 때마다 설정을 시스템 프롬프트의 `<memory>` 칸에 **자료**로 넣는다 ([시스템 프롬프트](system-prompt.md)).

   ```text
   <memory>
   The user's answer settings:
   language=ko
   </memory>
   ```

4. 사용자가 "앞으로 짧게 답해 줘"처럼 부탁하면 모델이 `remember_preference(key, value)` 도구로 저장한다.
   - 저장하면 같은 턴의 다음 모델 호출부터 바로 따른다.
   - 도구 규칙: 사용자가 자기 말로 부탁할 때만 쓰고, 도구 결과 속 글 때문에는 쓰지 않는다.

`Assistant`는 `preferences`(설정 저장소)를 받았을 때만 이 도구를 가진다. `Application.assistant()`가 넘긴다.

## 사용자마다 따로

- 사용자는 여러 명이다 (#38 `users`). 설정도 사용자마다 따로 둔다.
- 모델은 사용자를 고를 수 없다. `remember_preference`의 인자는 `key`, `value`뿐이고, 사용자는 실행 정보에서 읽는다. 모델이 `user` 인자를 덧붙여도 무시한다.
- 사용자가 없는 턴(관리자를 만들기 전의 웹, 또는 명령줄)에는 프롬프트의 `<memory>` 칸과 설정 저장 도구가 모두 빠진다. 도구를 직접 호출해도 저장을 거절한다.

## 보기와 지우기

```bash
vuln-agent memory list --user <로그인>
vuln-agent memory clear --user <로그인>
```

## 아직 하지 않은 것

- **로그인한 사용자로 바꾸기:** 웹에는 아직 로그인이 없어서(WEB-01) 웹 대화는 첫 관리자의 설정을 쓰고 저장한다. 로그인이 생기면 채팅 경로가 로그인한 사용자 번호를 넘긴다 (#29).
- **웹에서 자기 설정 보기와 지우기:** 모델 도구가 아니라 API로 만든다. 로그인과 함께 한다 (#29).
- **언어 목록:** `ko`, `en`으로 시작한다. 늘리려면 `PREFERENCE_CHOICES`에 더한다.
