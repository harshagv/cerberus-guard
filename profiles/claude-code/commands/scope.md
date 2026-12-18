---
description: Verify an engagement's signed scope (authorization, window, assets) before any testing.
argument-hint: <engagement-dir>
allowed-tools: Bash(cerberus scope *)
---

Verify the engagement is authorized before anything runs:

!`cerberus scope verify $1`

Report the authorizing owner, the signing key, the engagement window, and the in-scope assets.
If verification fails (unsigned, untrusted key, or expired window), stop — no testing may begin.
