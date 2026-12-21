---
name: sign-in
description: How users sign up and sign in with a password and an authenticator app, what recovery codes are for, what to do after losing a password or phone, and what administrators do on the users page.
---

# Signing up and signing in

This guide says how people get into this product's web screen and what to do when they cannot.
You cannot approve users, change roles, make setup codes or sign anyone in, and this guide gives
you no way to. Never ask for or repeat a password, an authenticator code, a recovery code or a
setup code in the conversation: people type them on the web screen only. If someone pastes one
here, tell them not to, and if it was a recovery code or a setup code, to treat it as used up.

Words in bold are the labels of the web screen, in Korean. Quote them exactly as written here.

## What signing in needs

- Only users an administrator approved can sign in.
- Signing in needs both a password and the 6-digit code of an authenticator app (a time-based
  app such as Google Authenticator). Neither can be turned off.
- After 5 wrong tries for one login name within 15 minutes, signing in stops for that name until
  15 minutes have passed. The screen does not say which part was wrong.
- A browser the person signed up, signed in or set up in during the last 90 days is counted apart.
  Wrong tries made elsewhere do not stop signing in there, so someone stopped by another person's
  tries can use that browser. A setup code works while signing in is stopped, too.

## Sign up

1. On the sign-in screen, press **가입하기**.
2. Fill in **로그인 이름**, **비밀번호** and **비밀번호 확인**, then press **다음**. A login name
   uses lowercase letters, digits, dots, underscores and hyphens, up to 64 characters. A password
   is 12 to 128 characters.
3. Under **인증 앱 등록**, install an authenticator app on the phone, scan the QR code with it (or
   type in the key shown under it), enter the 6-digit code the app shows and press **확인**. The
   QR code is valid for 15 minutes; after that, press **QR 코드 다시 만들기**.
4. Under **복구 코드**, keep the 10 codes: press **복구 코드 복사** or **txt 파일로 받기**, tick
   **복구 코드를 안전한 곳에 두었습니다** and press **계속**. They are shown only this once.
5. The sign-up now waits for an administrator. Until they approve it, signing in says the
   sign-up is not approved yet. At most 20 people can wait: after that the screen takes no new
   sign-ups until an administrator approves some or stops them.

## Sign in

- On the sign-in screen, fill in **로그인 이름**, **비밀번호** and **인증 코드**, then press
  **로그인**.
- **로그아웃** in the sidebar signs out.

## Recovery codes

- A recovery code goes into **인증 코드** in place of the app's code, when the phone is lost or
  the app cannot be used.
- Each of the 10 codes works once. Pasting the whole saved list into **인증 코드** uses one code
  that has not been used yet.
- Keep them somewhere safe and apart from the phone, such as a password manager.
- Setting up again with a setup code (below) gives 10 new codes, and the old ones stop working.

## After losing a password, the app or the recovery codes

1. Ask an administrator for a setup code. The administrator gives it to you directly, never
   through this conversation.
2. On the sign-in screen, press **설정 코드가 있어요**.
3. Fill in **로그인 이름**, **설정 코드**, **새 비밀번호** and **비밀번호 확인**, then press
   **다음**, and register the authenticator app and keep the new recovery codes as when signing
   up.
4. A setup code works once, within 24 hours of being made, and only the newest one works. Using
   it signs out everywhere else. The approval stays as it was.

## What administrators do

- **사용자** in the sidebar is shown to administrators only. On it they:
  - approve a sign-up that is **승인 대기**, with **승인**
  - stop a user with **사용 중지**, which also ends their current sign-ins, and let them back
    with **다시 사용**, after which they sign in again
  - change the role with **관리자로** or **일반 사용자로**
  - make a setup code with **설정 코드 만들기**. It is shown once; press **설정 코드 복사** and
    give it to the user directly.
- The first administrator is made on the command line with `vuln-agent user create-admin LOGIN`,
  which prints a setup code to use on **설정 코드가 있어요**.
- An administrator who is locked out and is the only one makes a new setup code on the command
  line with `vuln-agent user setup-code LOGIN`. The older code stops working.
- The secrets of the authenticator apps are sealed with a key in the agent's data folder. Back up
  the data folder with the database: without it, every user has to set up again with a setup
  code.
