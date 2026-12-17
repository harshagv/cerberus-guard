---
id: perimeter.identity
layer: perimeter
title: Identity platform chains — Entra ID / Okta / federation
summary: "Methodology for authorized testing of cloud identity: misconfig, token and federation weaknesses, and post-credential escalation."
audience: [finder, suite]
triggers:
  keywords: [entra, azure ad, okta, sso, saml, oidc, oauth, federation, conditional access, mfa, token, idp, identity provider, tenant, consent]
  techniques: ["perimeter.identity", "perimeter.identity.*", "identity.*"]
  asset_types: [domain, host, cloud_account]
severity_hint: high
references:
  - title: MITRE ATT&CK — Valid Accounts (T1078) and Cloud Accounts (T1078.004)
    url: https://attack.mitre.org/techniques/T1078/004/
  - title: Microsoft Entra ID security operations guidance
    url: https://learn.microsoft.com/en-us/entra/identity/
  - title: Okta security documentation
    url: https://help.okta.com/en-us/content/topics/security/security.htm
  - title: CISA SCuBA / identity hardening guidance
    url: https://www.cisa.gov/resources-tools/services/secure-cloud-business-applications-scuba-project
---
# Identity platform testing — methodology

Identity is the perimeter. Most "network" breaches today are valid-credential abuse. Test the
identity platform the way an operator with a foothold would, **only within signed scope** and
with live promotion approved per asset.

## Surface to enumerate (read-only first)
- Federation and sign-in: SAML/OIDC trust, token lifetimes, signing-key hygiene, allowed
  reply URLs, implicit flows still enabled.
- Policy gaps: conditional-access / sign-on policy coverage, MFA exclusions, legacy-auth
  endpoints, break-glass accounts.
- Delegation: OAuth app consents and their scopes, service principals / API integrations with
  standing privilege, directory-role assignments, guest-account reach.

## Hypotheses that matter
- *A conditional-access / policy gap lets an identity authenticate without MFA from an
  unexpected context.* Confirm by observing policy evaluation, not by brute force.
- *An over-consented OAuth app or service principal grants more directory access than its
  purpose needs.* Confirm from the grant, not by exercising it destructively.
- *A federation trust accepts tokens it should not* (audience, issuer, or signing weakness).

## Post-credential escalation (emulated by default)
Map how a single valid identity reaches tenant-admin: role assignment → app ownership →
consent grant → resource control. On the **emulator** range, walk the chain to prove it. On a
**live** tenant, document the path from configuration and stop at the first reachable rung
that proves the gap — do not seize global admin or alter real policy. Any state change
(creating an app, granting consent, changing a role) is destructive-mode and needs a human yes.

## Guardrails specific to identity
- Credential brute-force / spray is **not** permitted (it is noisy, locks real users, and
  edges into DoS); the control plane blocks `dos.*` and you should not attempt lockout-inducing
  guessing. Test policy by configuration review and single, authorized test accounts.
- Never disable MFA, delete policies, or add persistence (new apps, keys, forwarding) on a
  live tenant — those are prohibited or require explicit per-action approval.

## Map findings to ATT&CK
Tag techniques (T1078.004 Valid Accounts: Cloud, T1484 Domain/Tenant Policy Modification,
T1550 Use of Alternate Authentication Material) so Phase 4 can build coverage and D3FEND
defenses alongside each finding.
