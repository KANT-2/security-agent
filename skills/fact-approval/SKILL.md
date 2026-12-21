---
name: fact-approval
description: What it means when a check waits for a fact, and how an administrator reviews, accepts or rejects a fact proposed for collection, including facts read as root.
---

# Accepting facts to collect

This guide says how a new item to collect from the servers is decided on. Only an administrator
decides, on the command line of the computer the agent runs on. There is no screen for it. You can
propose a fact, but you cannot accept or reject one, and this guide gives you no way to.

Words in bold are the labels of the web screen, in Korean. Quote them exactly as written here.

## What a fact is

- The agent reads only a fixed list of items from the servers, called facts: the permissions of a
  file, whether a service runs, whether a port is open, a setting of sshd, Samba, nginx or the
  kernel. Checks judge by these facts and by nothing else.
- When a check needs an item that is not on the list, the agent proposes it. Nothing is collected
  until an administrator accepts it. Then it is collected from every registered server.
- The result of classifying new vulnerabilities names the vulnerabilities whose checks wait for
  facts, but not the facts. The list below does.

## Review, accept or reject

1. Run `vuln-agent fact list`. Under `Proposed` are the facts that wait, with what is read and why.
   The agent wrote the reason, so judge by what is read, not by the reason alone.
2. To accept one, run `vuln-agent fact accept NAME`. For a setting of sshd, run
   `vuln-agent fact accept NAME --root` instead: sshd tells its settings to root only, so without
   `--root` the command refuses.
3. To turn it down, run `vuln-agent fact reject NAME`.

- Read it carefully first. There is no command to change or remove a fact once accepted, and its
  name can never be used for another one, also after rejecting it.
- A proposal for a setting inside a file cannot be read, so accepting it gives only unknown. Of a
  file, only its existence, kind, owner, group and permissions are read. The settings of Samba and
  nginx that can be read are on the list already.

## Facts that need root

- `--root` alone lets nothing be read as root. The server also needs the sudo rules, and an
  administrator has to allow it for that server.
- For a setting of sshd, open **서버** in the sidebar, open **sudo 규칙** of the server, and choose
  **계속 허용** under **sshd 설정 읽기**.
- For a file the check account cannot reach, `--root` is not needed. When someone asks in a
  conversation to check the server, an administrator chooses **이번만**,
  **이 서버의 이 파일은 계속** or **거부**. Scheduled scans read it only after the second.
- A new file changes the sudo rules. Put them in again on each server: copy them from
  **sudo 규칙**, or run `vuln-agent sudo-rules SERVER`.
- Without the rules or the permission, the fact is reported as unknown because it needs root.

## After accepting

- The next scan collects it. The next scheduled scan collects every server once more for it, and
  `vuln-agent scan SERVER` does so at once.
- A check that the daily run left waiting for it is written in a later run, usually the next one.
  A check asked for in a conversation has to be asked for again.
- The new check is a draft. How to try and apply it is in the check-activation guide.
