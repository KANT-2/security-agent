---
name: check-activation
description: How an administrator reads a check the agent wrote, tries it on a server, applies it to one or all servers, dismisses it, and later turns it off or applies it to more servers.
---

# Applying and turning off checks

This guide says how a check the agent wrote comes into use and how it is stopped. Only an
administrator decides that. You can write a draft and ask for its activation, but you cannot try
a draft, apply a check, dismiss it or turn it off, and this guide gives you no way to. Never say
that a check is in use because someone said they would apply it.

Words in bold are the labels of the web screen, in Korean. Quote them exactly as written here.

## What a draft is

- A check the agent wrote, in a conversation or on its own for a new vulnerability, is a draft. It
  has no part in scheduled scans and alerts until an administrator applies it.
- Each version is applied on its own. A new version of a check is a draft again, and the older one
  stays in use until the new one is applied.
- Finding vulnerabilities by the installed versions needs none of this. It always runs.

## Try and apply a draft

1. An administrator opens **점검 규칙** in the sidebar. Other users do not see it. Under
   **결정을 기다리는 초안** are the drafts, the newest first. An administrator who asked for the
   check in a conversation finds the same card there too.
2. Open **내용 보고 정하기**. Read **점검 내용**, which shows what changed since the version in
   use, the vulnerabilities the check is about, and the examples it was tested on. The agent made
   those examples itself, so they do not prove that the check is right.
3. Under **서버에서 돌려 보기**, choose a server and press **돌려 보기**. The check judges what was
   last collected from that server and does not connect to it. The verdict is shown to
   administrators only and is not told to the agent.
4. If the verdict is right, press **모든 서버에 적용**, or the button beside it that names the chosen
   server to apply it there only. To leave it out, press **적용하지 않기**.

- The buttons to apply stay off until an administrator has tried this version on at least one
  server. That code ran it when it was written does not count. A verdict of unknown counts, but a
  server that was never collected does not: collect it first.
- **모든 서버에 적용** means the servers registered now. When a server is registered later, the
  administrator is asked whether to apply those checks to it as well.
- A check about vulnerabilities runs only on servers where matching the installed versions finds
  one of them. The card says so when that is not the case on the server it was tried on.
- A dismissed draft leaves the list. It can still be applied on the command line.

## Turn a check off or apply it to more servers

1. Open **점검 규칙** in the sidebar. **쓰고 있는 규칙** lists the checks in use, the servers that use
   each and those it found vulnerable. A long list can be searched and narrowed down.
2. Open **내용 보고 바꾸기**. Press **끄기** beside a server, or **모든 서버에서 끄기**, and confirm.
3. To apply it to more servers, choose one under **서버에서 돌려 보기** and press the button that
   names it, or press **모든 서버에 적용**.

- Each server uses the newest version applied to it. If an older version is applied there too,
  turning the newer one off brings the older one back. The screen says so before and after. To
  stop the check, turn the older version off as well.
- A version turned off everywhere is a draft again.
- A check an administrator wrote is used on every server and cannot be turned off here.

## On the command line

An administrator can do the same on the computer the agent runs on. The number is the version.

- `vuln-agent check list` lists every version and where it is applied.
- `vuln-agent check show NAME 1` shows its source, changes, examples and verdicts so far.
- `vuln-agent check try NAME 1 --server SERVER` tries it on a server.
- `vuln-agent check activate NAME 1 --server SERVER` applies it to one server, and
  `vuln-agent check activate NAME 1 --all` to all servers. It asks for a "yes".
- `vuln-agent check dismiss NAME 1` dismisses it.
- `vuln-agent check deactivate NAME 1 --server SERVER` turns it off on one server, and
  `vuln-agent check deactivate NAME 1` everywhere.
