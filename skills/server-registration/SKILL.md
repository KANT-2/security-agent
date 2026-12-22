---
name: server-registration
description: Who registers a Linux server, how to prepare it, the steps on the web screen and the command line, and the connection test.
---

# Registering a server

The web form registers one server at a time. There is no CSV import or bulk registration menu.

This guide says where and in what order an administrator registers a server. You cannot register
servers, read keys or test connections yourself, and this guide gives you no way to. Never ask
for an address, a private key or a password in the conversation: the administrator types them on
the web screen or the command line.

Words in bold are the labels of the web screen, in Korean. Quote them exactly as written here.

## Who registers servers

- Only administrators register servers and their SSH keys. Only they see **서버** in the
  sidebar.
- Users sign in with a password and a code from an authenticator app, both required.
- The first administrator is made on the command line with `vuln-agent user create-admin LOGIN`,
  which prints a one-time setup code. With it, they set their password and authenticator app on
  the web screen's **설정 코드가 있어요** page.
- Later users sign up on the web screen with **가입하기**, and an administrator approves them on
  **사용자**.

## Prepare the server

1. On the server, make a regular account for checks only, without sudo. For example:
   `useradd --create-home scan`.
2. Nothing is installed on the server. The agent only reads fixed items over SSH with this
   account.

## Register on the web screen

1. Open **서버** in the sidebar.
2. Press **서버 등록** and fill in **이름**, **주소**, **포트** and **점검 계정**. The conversation
   and the model see only the name, never the address.
3. Press **호스트 키 받기**.
4. Run the command shown under **서버에서 확인** on the server, and compare the fingerprint it
   prints with the one on the screen. If they are the same, press **같습니다. 등록**. If not,
   press **다릅니다. 취소** and do not register: someone may be between the agent and the
   server.
5. The agent makes a key for this server. **공개키** above the form shows
   the line to add and the command to run under **서버에서 sudo로 실행**. Run that command on
   the server. It puts the line into the check account's `~/.ssh/authorized_keys`. The private
   key stays on the computer the agent runs on and never reaches the browser.
6. Open the server, then **서버 설정**, and press **접속 시험**. The key is shown there again. It logs in with the key and shows the operating system and kernel.

## Register on the command line

- `vuln-agent server add NAME ADDRESS --user ACCOUNT --key KEY_PATH` registers a server with a
  key that already exists on the agent's computer, such as one already deployed. The key must
  have no passphrase and be readable by its owner only (`chmod 600`). The command shows the host
  key fingerprint to confirm, saves the server and tests the connection.
- `vuln-agent server test NAME` tests the connection again.
- `vuln-agent server list` lists the registered servers.

## If the connection test fails

- Check that the public key line is in the check account's `~/.ssh/authorized_keys` and that
  the port is right.
- The agent waits 10 seconds to connect and 10 seconds to read the operating system. After that
  the result is unknown, with the reason.

## After registering

- Ask in the conversation to collect and check the server, or run `vuln-agent scan NAME`.
- If some files can be read only as root, the administrator decides during the check whether to
  allow it.
