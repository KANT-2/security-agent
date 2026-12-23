---
name: scan-results
description: Where scheduled scan results and new-vulnerability classifications arrive, what alerts carry, how a user turns receiving them on or off on the settings page, why scheduled scans stop when nobody receives them, how an administrator hides one result from the alerts or lowers its severity until a date, and how an administrator sets up email, Slack and webhook channels.
---

# Receiving scan results and alerts

This guide says where the results of scheduled scans go and who decides it. You cannot turn
receiving results on or off, hide a result, lower a severity, change channels or run a scan for the
schedule, and this guide gives you no way to. Each user changes their own choice on the web screen, and an administrator
sets the channels in the agent's settings file. Never ask for or repeat a webhook address, an
email password or any other secret in the conversation: the administrator types them into the
settings file only. If someone pastes one here, tell them not to, and to replace it, since it may
now be kept in the conversation.

Words in bold are the labels of the web screen, in Korean. Quote them exactly as written here.

## Where results arrive

- `vuln-agent web` runs a scheduled scan every 3 hours unless the administrator set another
  interval. It needs no model.
- Each scan posts what it newly found in the **에이전트** conversation at the top of the
  sidebar: malicious packages, new vulnerabilities, checks that found a server vulnerable, and
  what could newly not be checked. A scan that failed is posted too. What was already posted is
  not posted again, and what was fixed is not told.
- Results reach every approved user who receives them, and anyone can reply in the same
  conversation to ask what a result means or what to do.
- A result posted while the browser was closed is there the next time the page opens. An open
  page shows it without reloading.
- The numbers and verdicts in a result are made by code. A model's summary, when there is one, is
  shown apart from them.
- The line at the top of the **에이전트** conversation shows the scan's state: the interval, the
  number of servers, the next and the last scan. It says
  **이 대화로 결과를 받지 않음** when this user turned results off.

## Scan one server now (administrators)

An administrator can scan a server without waiting for the schedule and without a model. Other
users do not see the page.

1. Open **서버** in the sidebar and the server in the list.
2. Press **지금 점검**. It can take minutes, and goes on if the page is left.
3. **결과** then shows what to do: **고칠 것** by package, **규칙에 걸린 것**, and what could not be
   checked with why. If files need root, the list at the top asks for each. After allowing one,
   press **다시 점검**.

- The server is always collected again. What is newly found is also posted in the **에이전트**
  conversation and sent to the alert channels, once, as a scheduled scan's is.
- It does not start while the same server or a scheduled scan is being scanned, or while three
  servers are.
- A scan you run in a conversation is not stored: it tells only that conversation, and a scheduled
  scan tells the result to the others later.

## See what past scans found (administrators)

1. Open **서버** in the sidebar and the server in the list. **결과** shows what the last scans stored
   and is still there. **판정 전체 보기** at its end lists every verdict.
2. **수집한 값** shows the values the last scan read, and why the others could not be read.
3. **이력** lists the scans of the last 12 months, newest first: who or what started each, whether the server was collected
   again and why, and what appeared or went away. Suppressions are among them.

- Scheduled scans that changed nothing are folded into one line.
- Something that went away was fixed, or its package was removed, or the check was turned off.
- Scans you run in a conversation are not stored, so they are not there.

## From a result to its fix (administrators)

1. **현황** in the sidebar shows what to fix first over all servers. Press **고치기** on a package and
   choose a server. On a server, press **고치기** under **고칠 것**. The number of a vulnerability in a
   result or in **이력** opens the same place. **왜 취약한가** shows what the vulnerability data says
   of each, in its own words, mostly English. Not every distribution's data has such a text.
2. Read what the fix touches on the server: **바뀌는 정도**, **함께 바뀌는 패키지** and
   **멈추거나 다시 시작하는 것**. What could not be read says **확인 불가** and why. **다른 서버**
   lists the other servers that have it, and those nobody knows of.
3. Press **설명 붙이기** to have the model for automatic tasks explain it. It gets how many of each
   kind the fix touches, never the server's name or its services.
4. After fixing it, press **지금 점검** to see that it is gone.

- Code makes all but the explanation. Opening the page tests no upgrade and connects to no server.
- **서버에서 고치기** in a card of the **에이전트** conversation opens it too. The numbers under an
  answer in a conversation do not lead there, as those scans are not stored.

## New vulnerabilities classified

Apart from the scheduled scan, new vulnerabilities on the servers are classified and, where a
check would tell more than matching versions, a check is written as a draft.

- `vuln-agent web` does it every 24 hours unless the administrator set another interval, but only
  once the administrator set both the model for automatic tasks and the date after which a
  vulnerability counts as new. Without them it does not run. Like the scheduled scan, it waits
  while nobody would hear of its result.
- Its result is posted in the same **에이전트** conversation, to the same users. A run that had
  nothing new to ask posts nothing, unless there is a problem to tell, such as vulnerability data
  that could not be updated. A run that failed is posted too.
- The message is written by code. A written check is only a draft: it does not run in scheduled
  scans until an administrator activates it, and its verdict on the servers is shown to
  administrators only. They read the drafts, try them on a server and decide on them on
  **점검 규칙** in the sidebar, which only administrators see. The checks in use are listed there too,
  to turn off or to apply to more servers.

## Turn receiving results on or off

1. Open **설정** in the sidebar.
2. Under **정기 점검 결과**, switch **에이전트 대화로 받기** on or off.

- Every approved user receives results until they turn this off.
- It changes only whether this user receives results. It does not stop scans or channel alerts
  for anyone else.
- It covers the results of classifying new vulnerabilities too: turned off, those are not posted
  either.
- Results found while it was off are not posted when it is turned back on.
- Only the user changes it, on this page. You cannot change it for them.

## When scheduled scans stop

- A scheduled scan runs only if someone will hear of its results: at least one user receives them
  in the **에이전트** conversation, or the administrator set an alert channel.
- If neither, the scans stop and wait. The **에이전트** conversation then shows
  **정기 점검 멈춤: 결과를 받는 곳이 없습니다**.
- When turning results off would leave nobody to hear of them, **설정** asks first. Turning them
  back on, or the administrator adding a channel, starts the scans again.

## Hide one result until a date (administrators)

When a result cannot be fixed now or its risk is accepted, an administrator can keep it out of the
results posted and the alerts for up to 90 days. Other users do not see the page.

On one server: open the server, press **무시** beside a package under **고칠 것** or beside a check,
give the **이유** and the **기간**, and press **무시하기**. It hides all that package has there now; what
is found in it later is told.

On several servers at once:

1. Open **무시한 결과** in the sidebar and press **여러 서버에서 무시하거나 심각도 낮추기**.
   **무시할 수 있는 결과** lists what scans found and is still there, by vulnerability or check.
2. Open **무시하기** on the result, pick the servers, and give the **사유** and the **기간(일)**.
3. Press **무시**.

- It changes only what is told. The server is still judged vulnerable, the result stays in the
  record, and you still see it when you scan the server or read its results. The **점검 결과** card
  under your answer lists it apart, under **무시됨**, with the reason, the end and who hid it. You
  are told only that it is suppressed and until when: for the reason, point to the card.
- It covers only the servers picked, not servers registered later.
- **무시한 결과** shows what is hidden now, what ends first on top, with the reason, the end and who
  hid it. What one decision hid is one row.
  **무시 취소** ends it early.
- Once it ended, the next scheduled scan tells the result once more if the problem is still there.
- Say what is wrong and how to fix it first. Hiding a result does not make the server safer.

## Lower the severity of a vulnerability (administrators)

Severities come from the vulnerability data: code reads them, and you never decide one. A
vulnerability the data does not rate has none, which does not mean it is low.

1. Open **무시한 결과** in the sidebar, press **여러 서버에서 무시하거나 심각도 낮추기**, and find the
   vulnerability under **무시할 수 있는 결과**.
2. Open **심각도 낮추기**, pick the servers and **낮출 심각도**, and give the **사유** and the
   **기간(일)**, up to 90 days.
3. Press **낮추기**.

- It is still told and still listed, only later in the list, and the report says what it was
  lowered from. No verdict changes.
- **심각도를 낮춘 취약점** shows what is lowered now. **되돌리기** ends it early. It also stops
  applying when the data rates the vulnerability higher than the administrator saw.
- Malicious packages, checks and what is not rated cannot be lowered.

## Whether what a vulnerability is in runs

A result says, where code can tell, whether the kernel module or the service a vulnerability is in
runs on the server. It is there to look at what runs first. Never call a server safe for it: a
module that is not loaded can still be loaded by the kernel, and a stopped service can be started.
Where nothing is said, it is not known.

## Alert channels (administrators)

Email, Slack and webhook alerts are set by an administrator on the computer the agent runs on, in
its settings file (`.env`). There is no screen for them.

1. Fill in the settings of each channel to use: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`,
   `SMTP_PASSWORD`, `SMTP_FROM` and `SMTP_TO` for email (encrypted connections only),
   `SLACK_WEBHOOK_URL` for Slack and `NOTIFY_WEBHOOK_URL` for a webhook.
2. Name the channels in `VULN_AGENT_SCAN_NOTIFY`, separated by commas, such as `email,slack`.
   The names are `email`, `slack`, `webhook` and `console`. The scheduled scan and the daily
   classification both tell these channels. Empty means results go only to the **에이전트**
   conversation.
3. `VULN_AGENT_SCAN_HOURS` sets the hours between scans. Empty means 3. The classification of new
   vulnerabilities runs once `VULN_AGENT_TASK_MODEL` and `VULN_AGENT_NEW_SINCE` (a date such as
   `2026-12-01`) are set, and `VULN_AGENT_CLASSIFY_HOURS` sets its hours. Empty means 24.
4. Restart `vuln-agent web`. It reads these settings when it starts, and does not start if a
   named channel is missing a setting.

- The webhook addresses and the email password are secrets. Keep them in the settings file only.
- **설정** shows each user the channels in use, and that scans go on through them whatever the
  user chooses.
- A scan's alert carries what the scan posts: malicious packages, new vulnerabilities, checks that
  found a server vulnerable, what could newly not be checked, and failures. Software that was not
  checked at all is listed in the report, not in alerts.
- To scan one server now without a model, an administrator opens the server on **서버** and presses
  **지금 점검**.
- To run a scheduled scan of every server now, an administrator runs `vuln-agent scheduled-scan`, adding
  `--notify email` for each channel to tell.
- To classify new vulnerabilities now, an administrator runs `vuln-agent classify`. It tells only
  the channels given with `--notify`, such as `vuln-agent classify --notify email`.
