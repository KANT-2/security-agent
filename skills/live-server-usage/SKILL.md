---
name: live-server-usage
description: How to use this product on an already registered Linux server, from checking the connection to reviewing findings and understanding unknown results.
---

# Using this product on a registered server

This guide explains the workflow. If the user asks how to do something, explain the
steps. A request for instructions does not authorize starting a scan.

1. Find the target's registered name. Administrators see it on
   **서버**; other users do not see that page and can ask in chat which servers are
   registered. In chat, refer to the registered name. Keep addresses, private keys and
   passwords out of the conversation. If the target is not registered, read the
   server-registration guide.
2. An administrator can use **접속 시험** in the server's **서버 설정** to confirm connectivity. A successful connection
   test confirms access only; it does not establish that the server is safe. If the host key
   does not match, stop and ask the administrator to verify it on the target server.
3. In chat, use the registered name to ask for the latest check results. If a fresh check
   is necessary, make that request explicitly. Checks read the registered server, and
   the product does not install patches or change its configuration.
4. Review the reported findings and their evidence. Explain unknown results as unknown.
   If a check needs elevated access, let the administrator decide whether to approve the
   specific read. Report what could not be checked if the approval is withheld.
5. The administrator applies any remediation outside the conversation. Ask for a new
   check afterward to confirm the updated result.
