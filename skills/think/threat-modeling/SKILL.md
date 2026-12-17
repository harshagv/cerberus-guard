---
id: think.threat-modeling
layer: think
title: Architecture description to attack tree
summary: Turn a description of a system into trust boundaries, entry points, and a ranked attack tree toward crown-jewel assets.
audience: [think, finder, suite]
triggers:
  keywords: [threat model, attack tree, trust boundary, architecture, data flow, crown jewel, stride, what should i attack]
references:
  - title: Microsoft STRIDE threat modeling
    url: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
    note: Spoofing / Tampering / Repudiation / Information disclosure / DoS / Elevation per element.
  - title: OWASP Threat Modeling
    url: https://owasp.org/www-community/Threat_Modeling
---
# From architecture to attack tree

Given a system description, produce three artifacts the finder team can act on.

## 1. Trust boundaries and entry points
List each place where data crosses a trust boundary (browser→app, app→db, app→third party,
tenant→tenant, unauth→auth, user→admin). Each crossing is a candidate entry point. For each,
note what is authenticated, what is authorized, and what is merely assumed.

## 2. Assets and reachability
Rank assets by business value (the crown jewels: customer data, secrets, money movement,
admin control). For each, write the shortest path an external actor would take to reach it,
and what currently stops them.

## 3. Attack tree
Root each tree at a crown-jewel goal ("read any tenant's data"). Branch into the conditions
that would achieve it (broken object-level authz, SSRF to internal store, leaked credential,
etc.). Apply STRIDE per element to find branches you would otherwise miss. Tag each leaf with
a technique id (`web.access-control.bola`, `cloud.ssrf.metadata`) so the router can load the
matching hunt skill and the control plane can check it against scope.

## Output contract
Emit the tree as nodes and edges (asset, condition, technique, precondition) so Phase 4 can
merge it into the attack-chain graph and rank paths by reachability to crown jewels.
