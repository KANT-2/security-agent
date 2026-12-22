# 분류 실패 처리 설계

| 항목 | 값 |
|---|---|
| 상태 | 2026-12-16 검토 반영. 팀장님이 #90 리뷰에서 1~4번을 정했다("정한 것"). pang789789 님이 #66 댓글(12/16)로 5, 7, 8, 9, 12번에 의견을 주어 반영했다. 12/17 이 설계와 12/16 결정대로 코드를 만들었다(`src/agent/assistant/`의 `ClassificationRound` 등). 처음 만든 코드는 커밋 `6b25602`이다. 12/17 분류를 `TaskAgent`(#114)로 그대로 옮기면 바뀌는 것(G1~G8), 바뀌는 테스트, 옮기기 전에 정할 것을 적었다. 12/19 보완 PR이 (a)와 G1~G6을 고쳤고, 12/20 (c)(작업 에이전트의 모델 호출 기록)를 더하고 분류를 `TaskAgent`로 옮겼다([옮긴 뒤 (2026-12-20)](#옮긴-뒤-2026-12-20)) |
| 관련 이슈 | #66 (#32의 서브 이슈), #64, #65, #67, #78, #36, #38, #41, #44, #89, #87, #95 (모두 머지됨), #99 |
| 관련 요구사항 | [AGT-05](../requirements/AGT-05-automatic-checks.md), [MDL-04](../requirements/MDL-04-no-automatic-fallback.md), [OPS-01](../requirements/OPS-01-scheduled-scans.md), [SEC-04](../requirements/SEC-04-model-data-minimization.md), [SEC-06](../requirements/SEC-06-untrusted-input.md) |

요구사항 번호(예: MDL-04), #66 본문, 닫힌 이슈 #41에서 온 문장은 이미 정해진 것이다. **(제안)** 이라고 쓴 것과 번호가 없는 것은 이 문서에서 처음 내놓는 것이고, 검토에서 바뀔 수 있다. **(12/16 결정)** 이라고 쓴 것은 #90 리뷰에서 팀장님이 정한 것이다. 그 밖의 이슈 번호는 그 이슈에서 다룬다는 뜻이고, 그 이슈의 설계도 아직 검토 중일 수 있다. 검토에서 정해 주셔야 할 것은 맨 아래 "정해지지 않은 것"에 모았다. 팀원이 의견을 준 곳에는 "pang789789 님 의견 (12/16)"처럼 누구의 의견인지 적었다. 의견은 검토가 끝나기 전까지 정해진 것이 아니다.

## 무엇을 정하는가

새 취약점이 나오면 모델이 취약점마다 세 답 중 하나를 고른다 (AGT-05, #64). 이 문서는 그 분류가 안 될 때를 정한다. 안 되는 경우는 네 가지다.

- 모델이 **거부**한다.
- **오류**가 난다. 연결, 인증, 한도, 시간 초과 같은 것이다.
- 답이 세 답 중 하나가 아니다. 이 문서는 이것을 **형식 밖의 답**이라고 부른다.
- 분류에 쓸 **모델이 없다**.

무엇을 묻는지(#64), 이력을 어디에 저장하는지(#65), 결과를 어떻게 알리는지(#67)는 각 이슈에서 정한다. 이 문서는 그 사이에서 모델을 부르고 실패를 다루는 부분만 다룬다.

이 문서에서 쓰는 말 두 가지:

- **분류 실행**은 `ClassificationRound.run`을 한 번 부르는 것이다. 분류할 취약점 목록을 받아 취약점마다 모델을 많아야 한 번 부른다. 정기 점검의 실행이나 실행 기록(`RunLogHook`, #45)과는 다른 것이다.
- **지문**은 모델에 보내는 질문 전체의 해시다. 취약점 설명이나 분류 지침이 바뀌면 지문도 바뀐다. 자세한 것은 아래 "사람 확인 필요"에 있다.

## 원칙

1. **분류가 안 돼도 정기 점검과 알림은 그대로 돈다** (OPS-01, AGT-05). 정기 점검은 분류를 부르지 않고 모델도 만들지 않는다. 대조의 발견과 알림은 분류와 상관없이 나간다.
2. **기본 답으로 채우지 않는다.** 실패한 취약점은 미분류로 남긴다 (#66).
3. **다른 모델로 바꾸거나 강도를 올려 다시 보내지 않는다** (MDL-04, #41). 한 번의 분류 실행에서 한 취약점은 한 번만 묻는다 **(제안)**.
4. **키와 주소를 남기지 않는다.** 오류는 문장을 버리고 종류만 남긴다 (AGENTS.md).
5. **모델과 제공사가 돌려준 글은 HTML로 해석하지 않는다** (SEC-06). 형식 밖의 답으로 남긴 글과 거부 사유가 여기에 든다.

## 흐름

```mermaid
flowchart TD
    start([분류할 취약점 목록]) --> history[(분류 이력<br/>#65)]
    history --> person{거부, 형식 밖의 답,<br/>요청 오류가 같은 지문으로<br/>3번 이어졌나}
    person -- 예 --> needs[사람 확인 필요<br/>다음부터 묻지 않음]
    person -- 아니오 --> model{분류에 쓸<br/>모델이 있나}
    model -- 없음 --> none[묻지 않음<br/>다음 실행으로]
    model -- 있음 --> order[새 취약점을 KEV보다 먼저<br/>묶음 안에서 오류가 이어진 것은 뒤로<br/>한 번에 묻는 수까지만 고름]
    order -. 상한을 넘은 것 .-> limit[묻지 않음<br/>다음 실행으로]
    order --> ask[하나씩 모델에 묻기]
    ask -- 세 답 중 하나 --> done[분류됨]
    ask -- 거부, 형식 밖의 답,<br/>요청 오류 --> count{거부, 형식 밖의 답,<br/>요청 오류가 3번 이어졌나}
    count -- 예 --> needs
    count -- 아니오 --> unclassified[미분류<br/>다음 실행에 다시 물음]
    ask -- 그 밖의 오류 --> unclassified
    ask -. 오류마다<br/>요청 오류 포함 .-> errors{이 실행에서 오류가<br/>3번 이어졌고<br/>물을 것이 남았나}
    errors -- 예 --> stop[실행을 멈추고<br/>남은 것은 다음 실행으로]
    ask -. 시도마다 더함 .-> saved[(분류 이력에 더함<br/>#65)]
```

## 응답마다 하는 것

| 모델의 반응 | 처리 | 이력에 남기는 것 |
|---|---|---|
| 세 답 중 하나 | 분류됨 | 답과 이유(있으면) |
| 거부 | 미분류. 같은 지문으로 3번째면 사람 확인 필요. 다음 취약점으로 간다 | 거부 사유 (`refusal_reason`이 돌려준 값, 예: `cyber`) |
| 형식 밖의 답 | 거부와 같다 | 모델이 돌려준 글과 도구 호출. 앞 2,000자까지 **(제안)** |
| 오류 | 미분류. 요청 자체가 원인인 오류는 거부처럼 같은 지문 횟수에 센다. 이 실행에서 3번째로 이어진 오류면 실행을 멈춘다 | 오류의 종류(클래스 이름)만. 문장에는 주소나 키가 섞일 수 있다 |

- 모든 시도를 분류 이력에 쌓는다. 이력은 더하기만 하고 고치지 않는다 (#65, AGENTS.md).
- 모델의 생각(thinking)은 남기지 않는다. 형식 밖의 답에는 모델이 보여 준 글과 도구 호출만 남긴다.
- 모델에는 취약점 자료만 보내므로(#64, SEC-04), 돌려준 글에 우리 서버의 정보가 실릴 일은 없다.
- 거부 사유에도 제공사가 쓴 문장이 들어 있다. 형식 밖의 답과 같이 바깥에서 온 글로 다룬다 (SEC-06).
- 모델과 제공사가 쓴 글(답의 이유, 형식 밖의 답, 거부 사유)에서 NUL 문자와 짝 없는 서로게이트(surrogate)는 한 글자씩 `U+FFFD`(�)로 바꿔 남긴다 **(제안)**. PostgreSQL의 text는 NUL을, UTF-8은 짝 없는 서로게이트를 담지 못한다. 모델이 도구 인자에 `\u0000`을 쓰면 이력 저장이 실패하고, 이력 저장은 실행을 멈추는 오류라 그 실행 전체가 끝나며, 다음 실행에서도 같은 일이 되풀이된다. 글자 수는 바뀌지 않는다.

### 답으로 보는 조건 (제안)

#32의 설계 초안(#64 설계 댓글)은 분류 모델에 도구를 주지 않는 것을 제안했다. 아직 검토에서 정해지지 않았다. 일을 하는 도구는 주지 않고, 답의 모양을 정하려고 `ClassificationAnswer`라는 도구 하나를 보인다. 이 도구는 답의 모양일 뿐이고, 불러도 아무 일도 하지 않으며 모델에게 어떤 권한도 주지 않는다. AGT-05가 말하는 점검 작성 도구와는 다르다. 답의 이름과 설명은 #64가 정한다.

- 응답에 도구 호출이 **정확히 하나** 있고, 그것이 `ClassificationAnswer`이며, `triage`가 세 값 중 하나여야 답이다. `reason`은 없어도 된다.
- 다음은 모두 형식 밖의 답이다: 글로만 답함, 세 값이 아닌 값, `triage` 없음, 다른 도구를 부름, 인자가 깨짐, 인자가 객체가 아닌 JSON(예: `"check_needed"`), 도구를 두 번 부름, 답 하나와 깨진 호출이 함께 옴.
- 인자가 객체가 아닌 JSON이면 LangChain의 OpenAI 통합(`openai`, OpenAI 호환 서버)은 호출 안에서 `AIMessage`를 만들다가 `ValidationError`를 내고 응답을 돌려주지 않는다. 코드는 위치가 `tool_calls`의 `args`뿐인 `ValidationError`를 형식 밖의 답으로 남기고, 돌려준 글에는 그 인자만 담는다 **(제안)**. 응답이 없어 토큰은 알 수 없으므로 `model_calls`에는 0으로 남는다. 다른 `ValidationError`는 오류다.
- 도구를 두 번 부르면 어느 쪽이 답인지 알 수 없으므로 첫 번째를 고르지 않는다.

### 거부를 알아내는 법

- 대화와 같은 `refusal_reason`(`src/agent/assistant/refusal.py`, #89)이 먼저 본다. LangChain의 각 제공사 통합이 만드는 거부 블록과 정규화된 종료 이유를 읽고, 내용 필터로 멈춘 답도 거부로 본다.
- 답을 읽는 파서도 거부 블록을 보면 `ModelRefusalError`를 낸다. 지금은 `refusal_reason`이 먼저 잡으므로 생기지 않지만, 생기면 이것도 거부로 남긴다. 잡지 않으면 실행 전체가 멈추기 때문이다.
- 모델이 "도와드릴 수 없습니다"처럼 글로만 답하면 거부로 알아낼 수 없다. 이것은 형식 밖의 답으로 남는다. 횟수에는 똑같이 센다.

## 계속 실패할 때

### 사람 확인 필요 (12/16 결정)

- 같은 취약점이 **같은 지문**으로 거부, 형식 밖의 답, 요청 자체가 원인인 오류를 **3번 이어서** 받으면 "사람 확인 필요"로 둔다 (#66). 그 뒤로는 자동으로 묻지 않는다. 기본 답으로 채우지 않는다.
- 답을 한 번 받으면 처음부터 센다. 그 밖의 오류(연결, 인증, 한도, 시간 초과)는 세지도 않고 끊지도 않는다.
- 분류 실행을 시작할 때 이력을 보고 미리 가른다. 그래서 "사람 확인 필요"인 취약점은 모델에 보내지 않고, 실행이 오류로 멈추거나 모델이 없어도 결과에서 빠지지 않는다.
- #65의 설계 댓글은 지문을 모델에 보여 준 내용 전체(분류 지침과 취약점 자료)의 SHA-256으로 제안했다. 여기에 `ClassificationAnswer`의 모양도 넣는 것은 이 문서의 제안이다 **(제안)**. 답의 모양이 바뀌면 모델이 보는 것도 바뀌기 때문이다. 취약점 설명이나 분류 지침이 바뀌면 지문이 달라져 다시 묻는다. 모델 이름과 강도는 지문에 들지 않아서, 관리자가 모델을 바꿔도 다시 묻지 않는다. 묻는 순서의 묶음 번호도 지문에 들지 않는다.
- pang789789 님도 모델을 바꿨다고 자동으로 다시 묻지 않는 것에 찬성했다 (12/16). 자동으로 다시 물으면 "사람 확인 필요"는 거부된 요청을 다른 모델로 넘기는 것과 결과가 같아지고(MDL-04), 그동안 분류한 것을 한꺼번에 다시 물어 비용도 든다. 다시 물을 취약점은 관리자가 고른다(아래). 대신 시도마다 어느 모델이 답했는지는 #87의 모델 호출 기록(`model_calls`의 `provider`, `model`, `effort`)에 남긴다.
- 관리자는 답을 직접 정하거나(#64) 다시 묻게 할 수 있다. 다시 묻게 하면 이력이 그 뒤의 시도만 돌려준다 (12/16 결정). 코드는 `ClassificationStore.ask_again`이 `classification_reasks` 표에 남긴다.
- 답을 직접 정하는 것은 `ClassificationStore.decide`가 `classification_decisions` 표(마이그레이션 0014)에 남긴다 (#65). 정한 답이 있으면 모델에 묻지 않으므로, "사람 확인 필요"인 취약점도 그 답으로 끝난다. 다시 묻게 하면 정한 답도 힘을 잃는다 **(제안)**. 자세한 것은 [이벤트 수신과 분류 설계](event-classification.md#관리자가-정한-답-65)에 있다.
- 둘 다 저장 쪽만 있다. API는 #32 담당이, 화면은 #29에서 만든다([정한 것](#정한-것-2026-12-18) 4번, [분류 답 정하기 API 설계](classification-admin-api.md)). 부르는 곳은 아직 없다. → API(`/api/classifications`)는 #162에서, 화면(웹 화면의 **새 취약점 검토**)은 #166에서 만들어 둘 다 이것을 부른다.
- 기본 답 대신 사람에게 넘기는 이유: 안전한 쪽의 기본 답(예: "점검 작성 필요")을 넣으면 모델이 계속 실패하는 취약점마다 점검 작성이 돌고, 무엇 때문에 그렇게 됐는지가 결과에 드러나지 않는다.

### 오류가 이어질 때 (12/16 결정)

- 연결, 인증, 한도, 시간 초과 같은 오류는 위 횟수에 세지 않는다. 연결이나 키 문제는 취약점 탓이 아니어서, 세면 모델이 며칠 꺼져 있는 동안 모든 취약점이 "사람 확인 필요"가 된다.
- 대신 한 분류 실행에서 오류가 **3번 이어지면** 실행을 멈추고, 남은 취약점은 다음 실행으로 넘긴다. 답이든 거부든 형식 밖의 답이든 응답이 하나 오면 처음부터 센다. "사람 확인 필요"로 건너뛴 취약점은 세지 않는다. 마지막 취약점에서 3번째 오류가 나면 물을 것이 남지 않았으므로 멈췄다고 하지 않는다.
- **오류가 이어진 취약점은 같은 묶음(새 취약점, KEV에만 있는 것) 안에서 뒤에 묻는다** **(제안)**. 묶음 안에서 이력의 끝에 오류가 이어진 수가 적은 것부터 묻고, 같으면 받은 순서대로 묻는다. 어떤 취약점에서 제공사가 매번 요청을 오류로 돌려보내면(예: 자료가 너무 김), 그것들이 앞에 있을 때 실행이 매번 멈추고 새 취약점이 계속 밀리기 때문이다.
- **요청 자체가 원인인 오류는 그 취약점의 실패로 센다** (12/16 결정). 입력이 너무 김, 잘못된 요청 같은 것이다. 세지 않으면 같은 오류가 매번 나는 취약점이 "사람 확인 필요"가 되지 않고, 실행마다 다시 물어 비용과 이력이 쌓인다.
  - 코드는 LangChain의 `ModelInvalidRequestError`(HTTP 400)와 `ContextOverflowError`(입력이 모델 한도를 넘음)를 요청 원인 오류로 본다 **(제안)**. lock의 Anthropic, OpenAI, Google 통합이 400과 입력 초과를 이 클래스로 낸다(테스트로 확인). 이력에는 `caused_by_request`로 남는다.
  - 다만 Google은 계정 문제도 400으로 돌려준다. 키가 틀리거나 만료됨(`ErrorInfo`의 이유 `API_KEY_INVALID`), 무료 등급을 쓸 수 없는 지역(상태 `FAILED_PRECONDITION`) 같은 것이다. 그래서 Google 오류에 `googleapis.com` 도메인의 `ErrorInfo`가 있거나 상태가 `FAILED_PRECONDITION`이면 요청 원인으로 보지 않는다 **(제안)**. 이 도메인은 Google 서비스 기반 시설의 것이고, 그 이유 목록(`google/api/error_reason.proto`)은 모두 키, 프로젝트, 결제, 한도, 정책에 관한 것이다. LangChain의 Google 통합이 Google 오류를 원인(`__cause__`)으로 붙여 주므로 거기서 읽는다(가짜 응답으로 테스트). Anthropic과 OpenAI는 키가 틀리면 401을 돌려주므로 세지 않는다.
  - 요청 오류도 오류이므로 위의 "오류가 3번 이어짐"에 센다. 그 오류로 "사람 확인 필요"가 되어도 센다 **(제안)**. 제공사가 계속 오류를 내는데 실행이 이어지지 않게 하려는 것이다.
  - 위험: 설정 탓으로 모든 요청이 400을 받으면(예: 모델이 받지 않는 인자) 실행마다 취약점 몇 개씩 횟수가 오른다. Anthropic은 크레딧이 모자랄 때도 400(`invalid_request_error`)을 돌려준다고 알려져 있어(실제로 확인하지 않음) 같은 일이 생긴다. 오류가 3번 이어지면 실행이 멈추고 결과에 오류 종류가 남으므로 관리자가 볼 수 있다.

두 한도(3번, 3번)는 12/16에 정했다. 설정으로 바꿀 수 있고, 1보다 작으면 오류로 거부한다.

### 한 번에 묻는 수 (12/16 결정, #49)

- 한 실행이 묻는 취약점 수에 상한(`max_asked`)을 둔다. 사람 확인 필요로 건너뛴 것은 세지 않는다. 상한을 넘은 것은 묻지 않고 다음 실행으로 넘기며, `stopped`는 `limit`이다 **(제안)**.
- 순서는 새 취약점이 KEV보다 먼저다 (12/16 결정, #49). 요청마다 묶음 번호(`ClassificationRequest.group`, 새 것 0, KEV에만 있는 것 1)를 두고, 묶음 안에서만 오류가 이어진 것을 뒤로 보낸다 **(제안)**. 그래서 오류가 이어진 새 취약점도 KEV 취약점보다 먼저 묻는다.
- 위험: 요청 원인이 아닌 오류(예: 시간 초과)를 매번 내는 새 취약점이 3개 이상이면, 실행이 KEV 취약점에 닿기 전에 오류로 멈출 수 있다. 결과의 `stopped`가 `errors_in_a_row`로 남는다.
- 상한의 값과 설정 이름은 아직 정하지 않았다. 코드는 인자로만 받고, 주지 않으면 상한이 없다.

## 모델이 없을 때

- 다음은 모두 "모델 없음"이다: 분류에 쓸 모델을 정하지 않음, 모르는 제공사, 모델 이름이 빠짐(`anthropic`처럼 `:` 뒤가 없음), 그 제공사에 필요한 설정이 없음(API 키, OpenAI 호환 서버라면 서버 주소).
- 이때는 아무것도 묻지 않는다. "사람 확인 필요"인 취약점은 이력을 보고 그대로 알린다. 분류 실행은 나머지를 묻지 않은 것(`not_asked`, `stopped`는 `no_model`)으로 돌려주고, 분류기가 이것을 코드의 답 "대조로 충분"으로 바꾼다(`ClassifiedEvent.without_model`) **(2026-12-20 정함)**. 모델이 없어도 서버에서 찾은 취약점은 분류해야 하기 때문이다. 이 답은 이력에 쓰지 않으므로 모델을 설정한 뒤 첫 실행에서 묻는다. 한 번에 묻는 수의 상한은 상관없다.
- 대조 결과의 알림은 그대로 나간다 (OPS-01). 정기 점검 모듈(`agent.scan`)이 모델 코드(모델 등록, 대화, 제공사 라이브러리)를 불러오지 않는 것을 테스트로 확인한다. `langchain_core`는 #86 뒤로 저장소의 LangGraph 체크포인터를 통해 불러오지만, 모델을 부르지는 않는다. 정기 점검 명령은 `agent.application`을 거쳐 `agent.assistant`를 불러오기는 하지만, 분류를 부르거나 모델을 만들지는 않는다.
- 키 없이 앱을 만들 수 있는지는 기존 `tests/test_application.py`의 `test_scanning_needs_no_model`이 보고, 정기 점검이 알림을 보내는지는 `tests/scan/test_scheduled_scan.py`가 가짜 스캐너로 본다. 키 없이 정기 점검 명령을 끝까지 돌려 기본 대화와 알림 채널까지 보는 것은 `tests/test_cli.py`의 `test_a_scheduled_scan_tells_its_results_without_any_model_key`가 본다(2026-12-20). 모델을 만들려 하면 실패하게 해 둔다.
- 분류에 쓸 모델은 정기 작업용 모델 `VULN_AGENT_TASK_MODEL`이다 **(2026-12-20 정함)**. `Application.task_agent()`가 이 설정으로 `TaskAgent`를 만들고, `ClassificationRound`는 그 `TaskAgent`를 받는다. 실행 전에 `TaskAgent.has_model`을 보고, 모델이 없거나 만들 수 없으면 아무것도 묻지 않고 이력에도 쓰지 않는다(12/18 결정 9번 (a)).
- 분류 명령(`vuln-agent classify`)은 이 설정이 없으면 그렇다고 출력하고, 모델에 묻지 않은 채 끝까지 돈다. 결과 메시지에서 코드가 답한 취약점에는 `answered by code until a model is set`이 붙는다. 정기 점검은 분류를 부르지 않는다.

## 모델을 부르는 법

### 옮긴 뒤 (2026-12-20)

분류는 작업 에이전트로 묻는다. `ClassificationRound(agent, history, ...)`가 `TaskAgent`를 받아 취약점마다 `agent.run(CLASSIFY_TASK, request.data)`를 한 번 부른다. `CLASSIFY_TASK`는 작업 `classify`, 지침 `CLASSIFICATION_INSTRUCTIONS`, 답 `ClassificationAnswer`, 도구 없음이다.

- 강도(낮음), 시간 제한과 다시 보내는 횟수, 등록된 주소 가림, 구조화 출력이나 `give_answer` 도구, 한 번만 묻기(`AnswerCheckMiddleware`)는 `TaskAgent`가 한다. 아래 "옮기기 전"의 규칙 중 이 부분은 `TaskAgent`의 같은 규칙이 대신한다.
- 결과는 이렇게 시도가 된다: `ANSWER` → 답, `INVALID` → 형식 밖의 답(돌려준 글), `REFUSAL` → 거부(사유), `ERROR` → 오류(클래스 이름, 원인이 `request`일 때만 요청이 원인). `NO_MODEL`과 `STOPPED`은 묻지 않은 것이라 이력에 쓰지 않고, 그 취약점과 남은 것을 다음 실행으로 넘긴다. `STOPPED`(예산 같은 prehook이 멈춤)는 `RoundStop.STOPPED`로 알린다 **(제안)**.
- 거부를 가르는 확인이 거부를 놓치면, 그 응답에는 답이 없으므로 형식 밖의 답(빈 글)이 된다. 옮기기 전에는 LangChain의 답 해석기가 거부로 잡았다.
- 모델 호출 기록(12/18 결정 9번 (c)): `TaskAgent`가 `ModelCallLog`를 받으면 실행의 모델 호출마다 `model_calls`에 남긴다. 작업 이름, 제공사, 모델, 보낸 강도, 토큰, 걸린 시간, 결과다. `CallTimingMiddleware`를 실패 확인(`ModelFailureMiddleware`) 안쪽, 모델 바로 옆에 두어 거부도 응답의 토큰과 함께 `refusal`로 남는다. 형식 밖의 답과 구조화 출력이 답 모양에 맞지 않은 것도 제공사는 답했으므로 `answer`로 남는다(8번 pang789789 님 의견대로). 남기지 못해도 실행은 멈추지 않고, 로그에는 오류 종류만 남긴다.
- 순서가 바뀌었다. 옮기기 전에는 시도를 이력에 먼저 더하고 `model_calls`에 남겼다. 지금은 `TaskAgent`가 실행이 끝날 때 `model_calls`에 남기고, 그다음 분류가 이력에 더한다. 이력 저장이 실패하면 실행이 멈추는 것은 같지만, 그 호출은 `model_calls`에 남는다.
- 지문은 [옮길 때의 지문](#옮길-때의-지문-1218-결정)대로 만든다(`ClassificationRequest.about`). 모델에 보내는 자료(`data`)만의 SHA-256은 따로 `data_fingerprint`로 준다. 관리자가 답을 정할 때 남기고, 결과 메시지가 자료가 바뀌었는지 본다([분류 답 정하기 API 설계](classification-admin-api.md)).
- `TaskAgent`는 실행마다 그 작업의 훅을 붙이므로, 취약점마다 `RunLogHook`이 로그를 한 줄 남긴다.

### 옮기기 전 (기록)

```python
model = create_model(spec)
model.bind_tools(
    [ClassificationAnswer],
    tool_choice="auto",
    **effort_settings(spec, model, ModelTask.CLASSIFY),
)
```

- **강도는 `classify` = 낮음(`low`)이다** (#41, main의 `ModelTask.CLASSIFY`).
- **강도를 도구와 한 번에 묶는다.** [추론 강도 설계](reasoning-effort.md)는 대화 밖 호출에 `create_task_model(spec, task)`를 쓰라고 한다. 도구 없이 부를 때는 맞다. 그런데 그 결과에 `bind_tools()`나 `with_structured_output()`을 부르면, 새 바인딩(`RunnableBinding`)이 강도를 붙이기 전의 모델 위에 만들어져 강도가 빠진다. 두 경우 모두 가짜 키로 만든 Anthropic 요청 본문에 강도(`output_config.effort`)와 생각(`thinking`)이 없는 것을 확인했다. 그래서 `create_model`로 만든 모델에 도구와 강도를 한 번에 붙인다. pang789789 님이 이 원인을 확인했고(12/16), `create_task_model`(#43)의 docstring과 추론 강도 설계에 #95로 적었다. 그래서 처음 만든 코드(`6b25602`)에서 추론 강도 설계에 더한 한 줄은 코드에 넣지 않았다.
- **도구를 강제하지 않는다** (`tool_choice="auto"`). Claude Opus 5.5, Sonnet 5.5, Fable 5.1 이상은 도구 강제(`any`, `tool`)를 400 오류로 거부한다. 다른 Claude 모델도 생각(thinking)이 켜져 있으면 거부한다. 설치된 `langchain_anthropic` 1.9.1은 강도를 보낼 때 `xhigh`를 받는 모델(예: Opus 4.7, Sonnet 5)에서 생각을 켠다. 강도를 호출마다 붙이면 `langchain_anthropic`이 도구 강제를 미리 걸러 주지 않아, 강제가 그대로 나가 400을 받는다. 그래서 분류 지침(#64)이 `ClassificationAnswer` 도구로 답하라고 이름을 불러 줘야 한다. 도구를 부르지 않은 답은 형식 밖의 답이 된다.
- `ClassificationAnswer`를 엄격한 스키마(`strict`)로 보내지 않는다 (pang789789 님 의견, 12/16). `langchain-anthropic`과 `langchain-openai`의 `bind_tools`는 `strict`를 받지만 `langchain-google-genai`는 받지 않는다(설치된 코드로 확인). 형식 밖의 답은 이미 잡고 횟수에도 세므로, 실제 모델로 얼마나 나오는지 본 뒤 정한다. 켠다면 강도처럼 제공사 클래스가 정하게 한다.
- **시간 제한을 짧게 둔다** (pang789789 님 의견, 12/16). 제공사 기본값이 길어서, 한 취약점에서 응답이 멈추면 그 실행이 오래 묶이기 때문이다.
  - lock의 `anthropic` 2.20.0과 `openai` 3.68.0은 읽기 시간 제한이 600초이고, 실패하면 2번 더 보낸다. `langchain-google-genai` 4.6.0은 기본으로 모두 6번 보낸다(처음 1번과 다시 5번).
  - `langchain-google-genai`의 `max_retries`는 처음 보내는 것까지 센 횟수이고(Google SDK의 `attempts`), 0이면 SDK 기본값(다시 5번)이 된다. Anthropic과 OpenAI는 다시 보내는 횟수다. 그래서 코드는 Google에 `max_retries + 1`을 넘겨, 같은 값이면 어느 제공사든 다시 보내는 횟수가 같게 한다 **(제안)**.
  - `create_model(spec, timeout=..., max_retries=...)`로 넘긴다. `create_model`은 이 인자를 제공사 클래스에 그대로 넘기고, Anthropic, OpenAI, Google 클래스가 모두 두 인자를 받는 것을 가짜 키로 만들어 확인했다. 값은 실제 모델로 재어 정한다(예: 120초).
  - 시간 초과는 오류다. 같은 지문 횟수에는 세지 않고 "오류가 이어짐"에만 센다.
  - SDK가 같은 모델로 다시 보내는 것은 다른 모델로 넘기는 것이 아니므로 MDL-04와 부딪히지 않는다.
  - 분류를 `TaskAgent`로 옮기면 이 값은 #78의 설정이 되어 대화 밖 작업이 같이 쓴다.
  - 코드는 `timeout`(초)과 `max_retries`를 인자로 받아 `create_model`에 넘긴다. 주지 않으면 제공사 기본값을 쓴다. Anthropic, OpenAI, Google 클래스가 두 값을 받는 것을 가짜 키로 확인하는 테스트가 있다. 값은 아직 정하지 않았다.
- 실제 모델로는 아직 불러 보지 않았다. Anthropic으로 가는 요청 모양(생각 `adaptive`, 강도 `low`, `tool_choice: auto`)은 가짜 키로 만든 요청 본문으로 확인했다.
- 분류 호출은 대화가 쓰는 가림(`Redactor`, `RedactionMiddleware`, #89)을 거치지 않는다. 취약점 자료만 보내기 때문이다. 실행 기록 훅(`RunLogHook`, #45)도 거치지 않는다. #114부터 이 훅은 모든 작업에 등록되어 있다(`registry.py`). 하지만 훅을 부르는 것은 `TaskRunner`이고, 분류는 `TaskRunner` 밖에서 돈다. #87이 머지되었으므로 분류 호출도 모델 호출 기록(`model_calls`)에 남긴다. pang789789 님도 시도마다 어느 모델이 답했는지 알 수 있게 그렇게 하자고 했다 (5번).
- 코드는 `ModelCallLog`를 받으면 시도마다 작업 `classify`, 제공사, 모델, 보낸 강도, 토큰, 걸린 시간, 결과를 남긴다. 본문과 오류 문장은 남기지 않는다. 대화가 아니므로 대화 번호는 없다.
- 시도는 분류 이력에 먼저 더하고 그다음 `model_calls`에 남긴다. 다음 실행이 실패 횟수를 세려면 이력이 있어야 하기 때문이다. 이력 저장이 실패하면 실행이 멈추고, 그 호출은 `model_calls`에도 남지 않는다.
- `model_calls`에 남기지 못해도 실행은 멈추지 않는다 **(제안)**. 사용량은 기록일 뿐이고, 분류 이력은 이미 남았기 때문이다. 제공사가 음수 토큰 수를 주거나(`ValueError`) 그 기록만 DB 오류를 받는 경우다. 로그에는 오류 종류만 남긴다. 오류 문장에 DB 접속 정보가 섞일 수 있어서다. 멈추면 그 실행에서 분류한 것을 부른 쪽이 알 수 없고 남은 것도 묻지 않는다 (Crasnec 님 리뷰, 12/17).
  - 그 달의 파티션이 없을 때(`vuln-agent db upgrade`를 돌리지 않음)는 다르다. 파티션은 모든 월별 기록 표에 같은 달까지 한꺼번에 만들어지므로, DB에 두는 분류 이력 표(#65)도 그 달이 없어 이력 저장에서 먼저 멈춘다. 이것은 위의 규칙대로 멈추는 것이다. 이력이 없는 시도는 다음 실행이 셀 수 없기 때문이다. 이때 그 실행은 모델을 한 번 부르고 아무것도 남기지 못하며, 결과 대신 오류가 부른 쪽에 간다.
- 형식 밖의 답은 pang789789 님 의견대로 `answer`로 남긴다 **(제안)**. 형식 밖이었다는 것은 분류 이력에 남는다. kyeju 님이 정하면 바꾼다 (8번).
- 거부와 형식 밖의 답을 가르는 것은 대화와 같은 `refusal_reason`이다. 처음 만든 코드는 `model_failure_middleware.checked`를 거쳤는데, 그러면 거부된 답의 토큰을 알 수 없어서 `refusal_reason`을 직접 부른다.

## 실행의 결과

분류 실행은 `ClassificationRoundResult`를 돌려준다. 취약점 하나는 아래 중 한 곳에만 들어간다.

| 칸 | 담는 것 |
|---|---|
| `classified` | 답을 받은 시도 |
| `unclassified` | 이번에 실패한 취약점. 다음 실행에 다시 묻는다 |
| `needs_person` | 사람 확인 필요인 취약점과 그 마지막 실패 |
| `not_asked` | 묻지 않고 다음 실행으로 넘긴 취약점 번호 |
| `stopped` | 묻지 않고 넘긴 이유. 모델이 없으면 넘긴 것이 없어도(예: 모두 사람 확인 필요이거나 목록이 비었을 때) `no_model`이다. 오류가 이어져 남은 것을 넘겼으면 `errors_in_a_row`이다. 한 번에 묻는 수의 상한 때문에 넘겼으면 `limit`이다. 마지막으로 물은 것에서 3번째 오류가 났는데 상한 때문에 남은 것만 있으면 `limit`이다. `TaskAgent`의 prehook(예: 토큰 예산)이 실행을 멈췄으면 `stopped`이다 **(제안)**. 그 밖에는 `None`이다 |

- 미분류와 사람 확인 필요에는 실패한 시도와, 그 지문으로 몇 번째 이어진 실패인지를 함께 담는다. 오류는 횟수에 세지 않으므로 오류일 때는 그 전까지의 횟수다.
- 이 실행은 다음 실행을 부르지 않는다. 다음 실행은 웹 서버가 하루 뒤에 돌리거나 관리자가 `vuln-agent classify`를 돌릴 때다. 그때 이벤트를 새로 만들므로 `unclassified`와 `not_asked`도 다시 들어간다(아직 새 것이거나 KEV에 있으면).
- 이어진 실패의 횟수와 마지막 실패는 공개 함수 `failures_in_a_row`, `latest_failure`로 센다. 관리자의 분류 답 API도 같은 함수를 써서 둘이 어긋나지 않는다.

## 관리자에게 알리는 것

결과를 메시지로 만드는 것은 #67이 한다. 코드는 `classification_message`이다([이벤트 수신과 분류 설계](event-classification.md#결과-메시지로-web-02)). 분류 실행은 그에 필요한 것을 모두 결과에 담는다.

- 미분류인 취약점 번호, 실패 종류(거부, 형식 밖의 답, 오류), 몇 번째 실패인지.
- 사람 확인 필요인 취약점은 마지막 실패의 종류와 이어진 횟수를 싣는다. 모델이 돌려준 글과 거부 사유는 싣지 않는다 **(12/18 결정)**. 원문은 분류 이력에 남고, 나중에 관리자 화면(#29)에서 코드가 만든 값과 구분해 바깥에서 온 글로 보이며 HTML로 해석하지 않는다 (SEC-06). 화면은 #166에서 만들었다(웹 화면의 **새 취약점 검토** 자세히에서 `<pre>`로 글자 그대로).
- 묻지 않고 넘긴 것이 있으면 그 이유(모델 없음, 오류가 이어짐)와 넘긴 취약점 수.
- 오류는 종류만 싣는다. 정기 점검이 실패를 알릴 때 오류의 종류만 보내는 것과 같다.

지금 메시지가 싣는 것과 위와 다른 곳:

- 미분류와 사람 확인 필요는 취약점 번호, 실패 종류(거부, 형식 밖의 답, 오류의 클래스 이름), 이어진 실패 횟수를 싣는다. 요청 원인이 아닌 오류는 세지 않는다고 적고 그 전까지의 횟수를 적는다.
- 묻지 않고 넘긴 것은 넘긴 이유(모델 없음, 오류가 이어짐, 상한)와 취약점 번호를 싣는다.

## 코드 구조

코드는 모두 `src/agent/assistant/`에 있고 한 파일에 한 클래스다.

| 클래스 | 하는 일 |
|---|---|
| `ClassificationRound` | 한 번의 분류 실행. 이력을 보고, `TaskAgent`로 묻고, 결과를 만든다 |
| `ClassificationRequest` | 취약점 하나에 대해 물을 것: 취약점 번호, 지문, 모델에 보낼 자료(JSON 글), 묻는 순서의 묶음 번호. 자료만의 지문(`data_fingerprint`)도 준다. `ClassificationRequest.about`이 취약점 자료로 만든다 (#64, #65) |
| `ClassificationAnswer`, `Triage` | 답의 모양. #64가 이름이나 설명을 바꿔도 된다 |
| `ClassificationAttempt`, `AttemptKind` | 시도 하나: 답, 형식 밖의 답, 거부, 오류 |
| `AttemptHistory` | 분류 이력의 인터페이스. DB에 두는 것은 `ClassificationStore`다 (#65). 관리자가 정한 답을 읽는 `decision`은 기본으로 없음(`None`)을 돌려준다 |
| `ClassificationDecision` | 관리자가 정한 답 하나. 사유는 담지 않는다 (#65) |
| `Unclassified` | 실패한 시도와 이어진 실패 횟수 |
| `ClassificationRoundResult`, `RoundStop` | 실행의 결과와 묻지 않고 넘긴 이유 |

- 대화의 `FailureKind`(거부, 오류)에 형식 밖의 답을 더하지 않는다. 형식 밖의 답은 대화에는 없는 것이라 분류 쪽 `AttemptKind`에만 둔다 **(제안)**. `FailureKind`는 대화에서 다른 모델을 고르라고 알릴 때 쓰는 값이라 두 가지면 된다는 #66 댓글의 의견과 같다.
- 옮긴 뒤로 분류는 `TaskAgent`의 `ModelFailureMiddleware`를 거친다. 거부는 대화와 같은 `refusal_reason`으로 가르고([거부를 알아내는 법](#거부를-알아내는-법)), 오류는 원래 오류의 클래스 이름만 담는다. 오류 문장에는 주소나 키가 섞일 수 있기 때문이다.

## #78 작업 에이전트와 겹치는 것

#78은 대화 밖 작업을 돌리는 틀(`TaskAgent`)이다 (#114로 머지됨). 모델 설정, 강도, 가림, 실패 처리를 그 틀이 맡고, 분류는 `TaskSpec`(작업 `classify`, 지침, 답 형식, 도구 없음)만 채우는 안이다. 같은 건을 몇 번 다시 물을지는 분류 쪽이 정한다.

- 지금 `ClassificationRound`는 모델을 직접 만들고 부른다. #78이 머지되었으므로 모델을 부르는 부분은 `TaskAgent`로 옮기고, `ClassificationRound`에는 묻는 순서, 횟수 세기, 사람 확인 필요, 멈춤, 결과만 남긴다 **(제안)**. pang789789 님도 #78이 정해지면 옮기는 것과 이 나누기에 찬성했다 (12/16).
- 그대로 옮기면 아래 "그대로 옮기면 바뀌는 것"의 G1~G8처럼 동작이 바뀌었다. 12/18 결정 9번의 순서대로 `TaskAgent`를 보완한 뒤(12/19, 12/20) 옮겼다.
- 시도의 종류 이름은 세 곳에 있다. pang789789 님은 DB에 남아 나중에 바꾸기 가장 어려운 #87 `ModelCallOutcome`에 맞추자고 했다 (12/16). `AttemptKind`는 그 이름에 `invalid`를 더한 것이라 그대로 두고, #78 `TaskResult`는 pang789789 님이 아래처럼 맞추기로 했다. kyeju 님 의견은 아직 없다.

| 이 문서 `AttemptKind` | #78 `TaskResult` (맞추기로 한 이름) | #87 `ModelCallOutcome` |
|---|---|---|
| `answer` | `answer` (처음 제안은 `answered`) | `answer` |
| `invalid` | `invalid` | 없음. pang789789 님은 `answer`로 남기자고 했다. 제공사 호출은 성공했고 형식에 맞는지는 작업이 판단하며, 형식 밖이었다는 것은 분류 이력의 `invalid`로 알 수 있기 때문이다. kyeju 님 의견을 따르기로 해서 아직 정해지지 않았다 (아래 8번) |
| `refusal` | `refusal` (처음 제안은 `refused`) | `refusal` |
| `error` | `error` (처음 제안은 `failed`) | `error` |
| 실행의 `stopped`가 `no_model` | `no_model` | 없음 |
| 실행의 `stopped`가 `errors_in_a_row` (남은 것은 `not_asked`) | `stopped`. #78에서는 비용 상한 같은 prehook이 멈춘 것이라, 뜻을 같게 둘지는 #78에서 맞춘다 | 없음 |

- #78은 LangChain `create_agent`의 답 형식(`response_format`)을 쓰는 안이다. 모델 정보에 구조화 출력이 있는 모델은 제공사의 구조화 출력을 쓰고, 없는 모델은 도구 강제(`any`)로 답 형식을 붙인다. 이 문서는 이 컨테이너의 `langchain` 1.7.0 코드로, pang789789 님은 lock의 1.6.0 코드로 같은 것을 확인했다. `langchain-anthropic` 1.9.1의 모델 정보에서 `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-fable-5-2`는 앞의 경우이고, `claude-haiku-5-5`는 뒤의 경우라 위의 400에 걸릴 수 있다.
- pang789789 님은 #78에 이 경우를 더하기로 했다 (12/16). 구조화 출력이 없는 모델은 이 문서처럼 `tool_choice="auto"`로 받고, 도구 없이 온 답은 `invalid`로 돌려준다. 강도는 `TaskAgent`가 미들웨어(`model_settings`)로 붙이고 `create_agent`가 도구와 한 번에 묶으므로 빠지지 않는다고 한다. 둘 다 실제 API로는 확인하지 않았다.

### 그대로 옮기면 바뀌는 것 (12/17)

main `567231b`의 코드를 읽고 확인했다. 줄 번호는 이 커밋의 것이다. 실제 API로는 확인하지 않았다.

| # | 지금 (`ClassificationRound`) | `TaskAgent`로 옮기면 |
|---|---|---|
| G1 | 오류 객체를 보고 요청이 원인인 오류를 가른다. Google의 계정 오류는 원인(`__cause__`)을 읽어 뺀다 (`classification_round.py:339-362`) | `TaskResult`에는 오류의 클래스 이름 글자만 남는다 (`task_agent.py:244-253`, `task_result.py:20`). 그래서 Google 키 오류와 요청 오류를 가를 수 없다. 이름만 보고 세면, 키가 틀린 채로 실행이 이어질 때 물은 취약점이 차례로 모두 "사람 확인 필요"가 된다. 한 실행은 오류가 3번 이어지면 멈추고, 오류가 이어진 취약점은 묶음 안에서 뒤로 가므로(`classification_round.py:153-156`) 실행마다 다른 취약점을 묻기 때문이다. 가짜 모델로 취약점 6개를 돌려 보니 5번째 실행에서 3개, 6번째 실행에서 6개 모두가 그렇게 되었다. 키 문제는 세지 않는다는 12/16 결정과 맞지 않는다 |
| G2 | 인자가 객체가 아닌 JSON이라서 나는 `ValidationError`는 형식 밖의 답이다 (`:305-336`) | `ModelFailureMiddleware`가 모델 호출의 모든 예외를 오류로 감싼다 (`model_failure_middleware.py:30-36`). 그래서 `ERROR`("ValidationError")가 되고, 같은 지문 횟수에 세지 않는다 |
| G3 | 키가 없거나 제공사를 모르면 `no_model`이다. 묻지 않고 이력에도 쓰지 않는다 (`:145-151`, `:237-241`) | 모델을 만들 수 없으면 실행마다 `ERROR`다. 설정 값이 틀려도(`setup_error`) 같다 (`task_agent.py:104-114`, `:124-125`). 그대로 이으면 한 실행에서 오류 시도가 이력에 쌓이고, 3번째에 `errors_in_a_row`로 멈춘다. **결정과 제안이 부딪힌다.** "키가 없으면 모델 없음"은 이 문서의 제안이다(위 "모델이 없을 때"). "만들 수 없는 모델은 실행마다 오류"는 팀장님이 #114 리뷰 3번에서 고치라고 한 것이고, 그대로 병합되었다. 11번과 이어진 문제다 |
| G4 | 시도마다 `model_calls`에 토큰을 남긴다. 거부도 응답이 있어 토큰이 남는다 (`:262-283`) | `TaskResult`에는 토큰이 없다 (`task_result.py:9-20`). 토큰은 `TaskEnd`로 훅에만 간다 (`task_agent.py:152-160`). 거부는 미들웨어가 응답을 버리고 예외를 내서(`model_failure_middleware.py:22-26`) 토큰을 알 수 없다. `TaskAgent`는 `model_calls`에 쓰지 않는다. 대화의 `CallTimingMiddleware`(#119)도 거부는 토큰 0으로 남긴다. 팀장님은 #114 리뷰에서 실패한 호출의 토큰을 #69에서 다시 보자고 했다 |
| G5 | `max_retries`를 받고, Google에는 1을 더해 넘긴다 (`:231-236`) | `timeout`만 받는다 (`task_agent.py:110`). 다시 보내는 횟수는 제공사 기본값이다. 이 횟수의 설정은 아직 없다 |
| G6 | 답 하나와 깨진 호출이 함께 오거나, 다른 도구를 부르면(답과 함께든 혼자든) 형식 밖의 답이다 (`:300`, `:365-369`). 형식 밖의 답에는 글과 모든 도구 호출을 남긴다 (`:372-381`). 모델은 한 번만 부른다 | `_read`는 답 도구의 호출만 세고 `invalid_tool_calls`는 보지 않는다 (`task_agent.py:228-241`). 그래서 답과 깨진 호출, 답과 없는 도구가 함께 오면 답이 된다. 없는 도구만 부르면 `create_agent`가 오류 결과를 주고 모델을 한 번 더 부른다. 그 두 번째 응답이 답이 되므로 "한 실행에서 한 번만 묻는다"(원칙 3)가 깨진다. 형식 밖의 답으로는 마지막 응답의 글만 남고, 인자가 틀렸을 때만 인자가 남는다 (`task_agent.py:234-240`). 그래서 답 도구를 두 번 부르면 빈 글이 남는다. 답과 깨진 호출이 함께 오는 경우는 코드로 읽었고, 나머지는 가짜 모델로 확인했다(이 컨테이너의 `langchain` 1.7.0, lock은 1.6.0) |
| G7 | 지침이 `ClassificationAnswer` 도구를 부르라고 한다 (`classification_instructions.py:25-26`) | 구조화 출력이 있는 모델은 제공사의 구조화 출력으로 답한다. 없는 모델은 `give_answer` 도구와 `ANSWER_RULE`로 답한다 (`task_agent.py:43-47`, `:193-197`). 시스템 프롬프트 앞에는 `TASK_ROLE`이 붙고 (`prompt_builder.py:44`), 입력은 `<input>`으로 감싸 이스케이프한다 (`task_agent.py:256-258`). 지침의 도구 문단을 빼야 하므로 **모든 지문이 바뀐다** |
| G8 | 취약점 자료를 그대로 보낸다 | 입력에 든 등록된 주소를 `a registered server`로 바꾼다 (`task_agent.py:129`). 요약에 등록된 주소와 같은 글이 있으면 모델이 보는 글이 지문을 만든 글과 달라진다. 드문 일이다 |

12/19 `TaskAgent` 보완 PR에서 (a)와 G1~G6을 고쳤다. 위 표의 오른쪽 칸은 고치기 전 코드의 것이다.

- (a): `TaskAgent.has_model`로 실행 전에 모델이 있는지 알 수 있다. 모델을 만들 수 없거나 설정을 쓸 수 없으면 `False`다. 그래도 실행하면 지금처럼 `ERROR`이고, 원인은 `setup`이다.
- G1: `ERROR`에는 원인(`TaskErrorCause`)이 붙는다. `request`는 요청이 원인인 오류, `model`은 계정, 키, 시간 초과, 연결 같은 그 밖의 호출 오류, `setup`은 모델을 만들지 못한 것이다. 훅이 실패하면 원인이 없다. 가르는 법은 `ClassificationRound`와 같은 함수(`model_errors.py`)를 쓴다.
- G2: 인자가 객체가 아닌 JSON이면 `INVALID`이고, 인자를 JSON으로 남긴다.
- G4: `TaskResult`에 그 실행의 입력, 출력 토큰이 있다. 실행 기록(`TaskEnd`)의 값과 같다. 응답이 오지 않은 실패(거부 포함)는 0이다. 거부의 토큰은 (c)에서 kyeju 님이 다룬다.
- G5: `max_retries`를 받는다. Google에는 1을 더해 넘긴다.
- G6: 깨진 호출, 주지 않은 도구, 답과 다른 호출이 함께 있는 응답에서 모델을 다시 부르지 않고 끝낸다(`AnswerCheckMiddleware`). 형식 밖의 답에는 글과 모든 도구 호출을 남긴다(`model_reply.py`). 준 도구만 부른 응답은 지금처럼 이어 간다.

이 밖의 위험:

- **지문이 남의 코드에 묶인다.** 지문에 `TASK_ROLE`이나 `PromptBuilder`가 만든 글을 넣으면, 그 코드를 고칠 때마다 모든 취약점의 지문이 바뀐다. 그러면 모든 취약점을 한 번씩 다시 묻고, "사람 확인 필요" 횟수도 0부터 센다. `TASK_ROLE`과 `PromptBuilder`의 작업 부분은 #114에서 pang789789 님이 만들었다. 점검 작성 같은 다른 작업 때문에도 바뀔 수 있다. 빼면 지문이 모델이 보는 글 전체가 아니게 된다.
- **훅과 예산이 붙는다.** `TaskAgent`는 실행마다 그 작업의 prehook, posthook과 받은 `TaskBudget`을 붙인다 (`task_agent.py:162-167`). 지금 분류는 `TaskRunner` 밖에서 돌아서 이것들이 없다(위 "모델을 부르는 법").
  - 옮기면 취약점마다 `RunLogHook`이 로그를 한 줄씩 남긴다.
  - 예산을 넘기면 `STOPPED`가 온다. `RoundStop`에는 이것을 담을 값이 없다.
  - 누가 `classify`에 prehook을 등록하면 분류도 그 훅을 거친다.
- **모델은 옮기는 것과 따로 정한다.** `TaskAgent`는 모델을 인자(`spec`)로 받는다 (`task_agent.py:85-87`). 설정에서 모델을 읽는 것은 `Application.task_agent()`다. 이 함수는 `VULN_AGENT_TASK_MODEL` 하나로 `TaskAgent`를 만든다 (`application.py:157-175`). 그래서 분류만 다른 모델을 쓰려면(#44 B안) 이 함수와 설정을 바꿔야 한다. 위 "모델이 없을 때"의 제안도 같은 설정을 쓴다. 대화 밖 작업은 모두 이 설정의 모델 하나를 쓰고, 작업마다 다른 모델은 쓰지 않는다 (#44, 2026-12-21 정함).
- **체크된 기준의 테스트가 바뀐다.** 아래 "체크된 기준의 테스트"에 적었다.
- **실행해 보지 않은 것:** `langchain`의 코드로 보면, 답 도구와 그 작업에 준 다른 도구를 함께 불러도 `create_agent`가 모델을 한 번 더 부른다. 분류 작업에는 도구가 없어서 이 경우는 생기지 않는다. 12/19 보완 뒤에는 이 경우도 모델을 다시 부르지 않는다. lock의 `langchain` 1.6.0에서 가짜 모델로 확인했다(`test_a_reply_that_cannot_lead_to_an_answer_is_invalid_at_once`).

### 체크된 기준의 테스트

팀장님은 #64, #65, #66의 끝난 기준을 아래 테스트로 체크했다 (12/17 각 이슈의 댓글). 옮기면 이 테스트도 고쳐야 한다. 이름은 지키고, 옮기는 PR의 리뷰에서 바뀐 확인을 본다. 확인이 약해진 테스트만 이슈의 체크를 풀었다가 다시 체크한다 **(12/18 결정)**.

12/20 옮기면서 표의 테스트 이름은 모두 지켰다. 도우미(`answer()`는 `give_answer` 호출, `run()`과 `classify()`는 `TaskAgent`를 만들어 넘김, `request()`는 자료 글)를 고쳤고, 본문은 아래만 바뀌었다. 확인이 약해진 테스트는 없다고 본다.

- `test_an_answer_is_classified_at_the_classification_effort`: 보낸 메시지의 마지막이 `<input>`으로 감싼 자료와 같은지 본다. 강도는 `low` 그대로다.
- `test_ranges_and_versions_are_not_sent`, `test_an_instruction_in_the_summary_stays_data`: `request.data`를 본다. 뒤의 것은 지침에 요약이 없는 것과, 요약 속 `</input>`이 입력 태그를 닫지 못하는 것도 본다.
- `test_only_the_answer_tool_is_offered`: 내놓는 도구가 `give_answer` 하나인지 본다.
- `test_a_reply_outside_the_three_answers_is_kept`: 남는 글의 도구 이름이 `give_answer`로 바뀌었다. 경우마다 결과(형식 밖의 답)와 다음 취약점이 한 번에 묻히는 것은 그대로다.
- 체크와 상관없는 것 중 요청 모양과 생성 인자를 보던 테스트는 `test_task_agent.py`로 옮겼다(`test_the_hosted_providers_take_the_timeout`, `test_google_is_not_asked_again_without_retries`). 도구를 강제하지 않는 것은 `test_without_structured_output_the_answer_tool_is_offered_and_not_forced`가 본다. `test_the_history_is_kept_before_the_call`은 순서가 바뀌어 `test_the_call_is_kept_before_the_history`가 되었고, `test_a_refusal_the_check_misses_is_still_a_refusal`은 `test_a_refusal_the_check_misses_is_not_an_answer`가 되었다.

- 이 테스트들의 가짜 모델은 `ClassificationAnswer` 도구를 부르는 답을 준다. `TaskAgent`에는 그런 도구가 없어서, 모델을 한 번 더 부르고 다음 가짜 답을 쓴다 (G6, G7). 가짜 모델로 확인했다.
- 그래서 가짜 답(`answer()`)과, 실행과 질문을 만드는 도우미(`classify()`, `run()`, `request()`)는 모두 바뀐다.
- 표의 "도우미만"은 도우미를 고치면 본문의 확인은 그대로 둘 수 있다는 뜻이다. 코드를 읽고 판단했고, 옮긴 코드로 돌려 보지는 않았다.

| 기준 | 테스트 | 옮기면 |
|---|---|---|
| #64 세 답 | `test_each_vulnerability_is_asked_and_answered` (`test_classifier.py:118`) | 도우미만 |
| #64 세 답 | `test_an_answer_is_classified_at_the_classification_effort` (`test_classification_failures.py:104`) | 본문. 113줄은 보낸 메시지가 `request.messages`와 같은지 본다. `TaskAgent`는 `TASK_ROLE`로 시작하는 시스템 프롬프트와 `<input>`으로 감싼 자료를 보낸다. 가짜 모델로 보니 강도(114줄)는 `low`로 같았다 |
| #64 이유 없는 답 | `test_an_answer_needs_no_reason` (`test_classification_failures.py:117`) | 도우미만 |
| #64 서버 정보 없음 | `test_nothing_about_the_servers_reaches_the_model` (`test_classifier.py:84`) | 도우미만 |
| #64 서버 정보 없음 | `test_ranges_and_versions_are_not_sent` (`test_classification_request.py:45`) | `ClassificationRequest`가 `messages` 대신 자료만 갖게 바꾸면 본문 한 줄 |
| #64 설명 속 지시문 | `test_an_instruction_in_the_summary_stays_data` (`test_classification_request.py:51`) | 본문. 지금은 `ClassificationRequest.messages`를 본다. `TaskAgent`는 이 메시지를 보내지 않는다. 그래서 그대로 두면 통과해도 모델에 가는 글을 보지 않는다. 모델에 간 시스템 프롬프트와 `<input>`을 보게 고친다 |
| #64 설명 속 지시문 | `test_only_the_answer_tool_is_offered` (`test_classifier.py:112`) | 본문. 내놓는 도구는 `give_answer`이고, 구조화 출력을 쓰는 모델에는 도구가 없다 |
| #65 한 번만 부름 | `test_an_answered_vulnerability_is_not_asked_again` (`test_classifier.py:127`) | 도우미만 |
| #65 설명이 바뀌면 다시 분류 | `test_a_changed_summary_is_asked_again` (`test_classifier.py:138`) | 도우미만 |
| #65 실패한 시도가 남고 다시 물음 | `test_a_vulnerability_that_failed_before_is_asked_again` (`test_classifier.py:156`) | 도우미만 |
| #65 실패한 시도가 남고 다시 물음 | `test_every_kind_comes_back_as_it_was_added` (`test_classification_store.py:45`) | 바뀌지 않는다. 모델을 부르지 않는다 |
| #65 다시 시작해도 남음 | `test_an_answer_is_kept_in_the_database_and_not_asked_again` (`test_classifier.py:251`) | 도우미만 |
| #66 하나가 실패해도 나머지는 분류, 다른 모델로 넘기지 않음 | `test_a_refusal_is_kept_and_the_round_goes_on` (`test_classification_failures.py:123`) | 도우미만. 가짜 답을 고치지 않으면 두 번째 취약점에서 모델을 두 번 불러 "one call each"(`len(add_model.sent) == 2`)가 깨진다 |
| #66 형식 밖의 답이 기록에 남음 | `test_a_reply_outside_the_three_answers_is_kept` (`test_classification_failures.py:286`) | 본문. G6, G7 때문에 여러 경우의 결과나 남는 글이 바뀐다 (예: `other tool`, `two answers`, `another tool first`, `an answer and a broken one`) |
| #66 정해진 횟수 실패 뒤 사람 확인 필요 | `test_three_failures_with_one_fingerprint_need_a_person` (`test_classification_failures.py:436`) | 도우미만 |

- 체크와 상관없는 테스트 중 요청 모양, 강도, 생성 인자를 보는 것도 바뀐다 (예: `test_classification_failures.py:675-684`, `:856-864`).

### 옮길 때의 지문 (12/18 결정)

- 옮기면 모든 취약점의 지문이 한 번 바뀐다 (G7).
- 지문은 아래 셋의 SHA-256으로 둔다 **(12/18 결정)**.
  - 분류 지침(`CLASSIFICATION_INSTRUCTIONS`). `TASK_ROLE`과 `PromptBuilder`가 더하는 글은 넣지 않는다
  - `<input>`으로 감싼 취약점 자료
  - `ClassificationAnswer.model_json_schema()`
- 모델마다 다른 것은 넣지 않는다. `ANSWER_RULE`, 답 도구의 이름, 구조화 출력을 쓰는지가 그렇다. 그래야 모델을 바꿔도 다시 묻지 않는다. 5번의 pang789789 님 의견과 같다.
- 이력의 행은 지우지 않으므로 남는다. 하지만 `attempts()`가 지문으로 거르므로(`classification_store.py:27-36`) 전에 받은 답을 다시 쓰지 않는다. 묻는 취약점(새 것과 KEV)을 모두 한 번씩 다시 묻고, "사람 확인 필요" 횟수도 0부터 센다.
- 옮기는 것은 분류를 부르는 명령(#67)보다 먼저 했다 **(12/18 결정)**. 명령은 옮긴 뒤에 만들었으므로, 옮기기 전 지문으로 쌓인 이력은 없다.
- 지문에 넣는 답 모양이 `convert_to_openai_tool`에서 `model_json_schema()`로 바뀌어, `Triage`의 docstring처럼 스키마에 드는 설명도 지문에 든다. 구조화 출력을 쓰는 모델에는 그 스키마가 가기 때문이다(`test_the_answer_counts_as_its_json_schema`).
- `TASK_ROLE`을 넣지 않으므로 위 "지문이 남의 코드에 묶인다"의 비용은 없다. 분류 지침을 고치면 다시 묻는 것은 지금과 같다.

## #66의 끝난 기준과 이 설계

| #66 끝난 기준 | 이 설계와 코드 |
|---|---|
| 취약점 하나에서 모델이 실패해도 나머지 취약점은 분류된다 | 테스트로 확인 |
| 거부나 오류 뒤에 다른 모델로 요청이 나가지 않는다 | 거부는 다른 모델을 등록해 둔 테스트로 확인. 오류는 모델 하나만 둔 테스트에서 호출 수로만 확인. 코드에 다른 모델로 넘기는 길은 없다 |
| 모델 키가 없어도 정기 점검이 끝까지 실행되고 대조 결과가 알림으로 나간다 | `agent.scan`이 모델 코드를 불러오지 않는 테스트만 더함. 키 없이 앱을 만드는 것은 기존 `tests/test_application.py`가, 알림은 `tests/scan/test_scheduled_scan.py`(가짜 스캐너)가 본다. 명령 전체를 키 없이 돌리는 것은 `tests/test_cli.py`의 `test_a_scheduled_scan_tells_its_results_without_any_model_key`가 본다 (2026-12-20) |
| 관리자가 분류하지 못한 취약점과 실패 종류를 볼 수 있다 | 결과에 담고, #67의 `classification_message`가 실패 종류와 횟수만 글로 만든다(`test_failures_show_their_kind_and_count_only`). 메시지를 올리는 곳은 아직 없다 (WEB-02) |
| 형식에 맞지 않는 답이 오면 그 답이 기록에 남는다 | `ClassificationStore`가 `classification_attempts` 표에 남긴다 (#65). DB 테스트로 확인 |
| 같은 취약점이 정해진 횟수만큼 실패하면 더 묻지 않고 "사람 확인 필요"로 나온다 | 테스트로 확인 |

## 설계 댓글에서 바뀐 것

#66의 설계 댓글(12/15)을 코드로 만들면서 바뀐 것이다.

| 설계 댓글 | 이 문서 | 이유 |
|---|---|---|
| `refusal_reason`이 빈칸이라 실제 모델로 분류할 수 없다 | main(#89)에서 채워졌다. 그대로 쓴다 | |
| "형식 밖의 답"을 `FailureKind`에 넣을지 #36과 맞춘다 | 분류 쪽 `AttemptKind`에만 둔다 | 대화에는 없는 실패라서 |
| 새 파일 `unclassified.py`, `classified_event.py` | 위 "코드 구조"의 파일들. `ClassifiedEvent` 대신 `ClassificationRoundResult` | 한 실행이 여러 취약점을 다뤄서 |
| (언제 가르는지 없었음) | 사람 확인 필요는 실행을 시작할 때 미리 가른다 | 오류로 멈추거나 모델이 없어도 결과에서 빠지지 않게 |
| (없었음) | 오류가 이어진 취약점은 같은 묶음 안에서 뒤에 묻는다 | 다른 취약점이 밀리지 않게 |
| (없었음) | 도구를 강제하지 않는다 | 최신 Claude 모델과 생각을 켠 Claude 모델이 도구 강제를 거부해서 |
| (없었음) | 도구를 두 번 부르면 형식 밖의 답이다 | 어느 쪽이 답인지 알 수 없어서 |

## 다른 이슈와 나눈 것

- **#64:** 분류 지침과 취약점 자료로 메시지를 만든다. 세 답의 뜻을 정하고, 지침에서 `ClassificationAnswer` 도구를 부르라고 한다. 관리자가 답을 직접 정하는 것도 여기다. 저장과 반영은 `ClassificationStore.decide`로 만들었고, 화면과 API는 없다.
- **#65:** 지문을 계산하고 `AttemptHistory`를 구현한다. 테이블은 #38에서 정한다.
- **#67:** 이벤트와 분류 실행을 잇고, 미분류와 묻지 않은 취약점을 다음 실행에 다시 넣고, 결과를 관리자에게 알린다.
- **#78:** 대화 밖 작업에 쓸 모델의 설정과 부르는 틀. 분류를 옮기면 시간 제한도 그 설정이 된다. 위 "#78 작업 에이전트와 겹치는 것".
- **#87 (#69, 머지됨):** 모델 호출 기록. 분류 호출도 기록해 시도마다 제공사, 모델, 강도를 남긴다.

## 정한 것 (2026-12-16)

#90 리뷰에서 팀장님이 정했다. 번호는 처음 올린 "정해지지 않은 것"의 번호다.

- 1번: 두 한도는 같은 지문으로 3번, 한 실행에서 오류 3번이다. 설정으로 바꿀 수 있다.
- 2번: 요청 자체가 원인인 오류(입력이 너무 김, 잘못된 요청)는 그 취약점의 실패로 센다.
- 3번: 계속 실패한 취약점은 기본 답 대신 "사람 확인 필요"로 둔다.
- 4번 일부: 관리자가 다시 묻게 하면 이력은 그 뒤의 시도만 돌려준다.

## 정한 것 (2026-12-18)

#123, #124의 질문에 팀장님이 정했다. 번호는 아래 "정해지지 않은 것"에 있던 번호다.

- 4번: 답을 정하고 다시 묻게 하는 API는 #32 담당이, 화면은 #29에서 만든다. 그때 `ask_again`에도 관리자 확인을 넣는다.
- 9번: 분류 호출을 `TaskAgent`로 옮긴다. 순서는 아래 셋이다.
  1. `TaskAgent`를 보완한다.
     - (a) 키가 없거나 모델을 만들 수 없으면 분류는 `no_model`이다. 설정 문제는 취약점 탓이 아니므로 이력에 쌓지 않고, "사람 확인 필요"로도 세지 않는다. `TaskAgent`가 실행 전에 모델이 없다고 따로 알린다.
     - (b) G1~G6을 `TaskAgent`에서 고친다. 별도 PR로 하고, pang789789 님이 리뷰한다.
     - (c) kyeju 님(#69)이 `TaskAgent`에도 호출 기록(`model_calls`)을 붙인다. 실패 확인 바깥에서 재므로 거부의 토큰도 남는다.
  2. 분류를 옮긴다(#32 담당).
  3. 분류를 부르는 명령을 만든다(#67).
  - 지문은 [옮길 때의 지문](#옮길-때의-지문-1218-결정)대로다. 분류를 prehook으로 붙이지 않는다([훅 설계](hooks.md#나중에-넣을-것)).
- 13번: "사람 확인 필요"에도 모델이 돌려준 글과 거부 사유를 싣지 않는다([관리자에게 알리는 것](#관리자에게-알리는-것)).

## 정한 것 (2026-12-20)

- 분류에 쓸 모델은 `VULN_AGENT_TASK_MODEL`이다. 기본값은 없고, 없으면 분류 명령이 그렇게 알린다. 다른 모델로 넘기지 않는다 (MDL-04).
- 분류를 부르는 명령은 `vuln-agent classify`다(이름은 제안). 한 번에 묻는 수는 `VULN_AGENT_CLASSIFY_LIMIT`, 기본 20이다(이름은 제안).
- 9번의 세 단계를 마쳤다: (c) 작업 에이전트의 모델 호출 기록, 분류 옮기기, 명령.

## 정해지지 않은 것

팀원 의견을 받은 항목은 그 의견을 함께 적었다. 번호는 처음 올린 번호를 그대로 쓴다.

- 5번: 관리자가 분류 모델을 바꾸면 이미 분류했거나 사람 확인 필요인 취약점을 다시 물을지. 지금 지문에는 모델이 들지 않는다 (#65, #78)
  - pang789789 님 의견 (12/16): 자동으로 다시 묻지 않고, 지문에도 모델을 넣지 않는다. 다시 물을 취약점은 관리자가 고른다. 시도마다 모델은 `model_calls`에 남긴다. kyeju 님 의견은 아직 없다.
- 6번: 형식 밖의 답은 앞 2,000자만, 오류는 종류만 남기는 것
- 7번: 모델 호출의 시간 제한을 둘지
  - pang789789 님 의견 (12/16): 둔다. `create_model`에 `timeout`, `max_retries`로 넘기고, 값은 실제 모델로 재어 정한다(예: 120초). 남은 것은 값이다.
- 8번: 시도의 종류 이름을 이 문서, #78 `TaskResult`, #87 `ModelCallOutcome` 중 무엇에 맞출지. 형식 밖의 답을 모델 호출 기록에 무엇으로 남길지도 함께 정한다
  - pang789789 님 의견 (12/16): #87에 맞추고 `AttemptKind`는 그대로 둔다. #78은 pang789789 님이 맞춘다. 형식 밖의 답은 `model_calls`에 `answer`로 남기는 쪽이 자연스럽다고 보지만, 이것은 kyeju 님이 정한다.
- 10번: `reason`의 길이 제한 (#64)
- 11번: "모델 없음"에서 "정하지 않음"과 "키가 없음"을 나눠 알릴지 (#67)
  - 지금 결과 메시지는 둘을 나누지 않고 `RoundStop.NO_MODEL`의 한 문장으로 알린다.
- 12번: `ClassificationAnswer`를 엄격한 스키마(`strict`)로 보낼지. 켜면 제공사가 도구 인자를 스키마에 맞게만 만들어 형식 밖의 답이 줄어든다. `langchain-google-genai`의 `bind_tools`는 `strict`를 받지 않고, 모델마다 받는지도 다르다
  - pang789789 님 의견 (12/16): 지금은 켜지 않는다. `TaskAgent`로 옮겨 구조화 출력을 쓰는 모델은 따로 켤 필요가 없다. 실제 모델로 형식 밖의 답이 얼마나 나오는지 보고 정한다.
