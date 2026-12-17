---
id: perimeter.edge-appliances
layer: perimeter
title: Edge appliances and gateways — SSL-VPN, email/collab, virtualization
summary: Methodology for authorized testing of internet-facing appliances, driven by version-to-advisory mapping and known-exploited-vulnerability awareness.
audience: [finder, suite]
triggers:
  keywords: [vpn, ssl-vpn, appliance, gateway, firewall, vcenter, esxi, sharepoint, exchange, citrix, netscaler, fortinet, edge device, kev, n-day, perimeter device]
  techniques: ["perimeter.edge", "perimeter.edge.*", "perimeter.appliance.*"]
  asset_types: [host, ip, domain, url]
severity_hint: critical
references:
  - title: CISA Known Exploited Vulnerabilities (KEV) Catalog
    url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - title: MITRE ATT&CK — Exploit Public-Facing Application (T1190)
    url: https://attack.mitre.org/techniques/T1190/
  - title: NVD — CVE search
    url: https://nvd.nist.gov/vuln/search
  - title: FIRST EPSS — exploit prediction scoring
    url: https://www.first.org/epss/
---
# Edge appliance testing — methodology

Internet-facing appliances (SSL-VPN, email/collaboration servers, virtualization management,
load balancers) are the highest-value n-day targets: a single pre-auth flaw on one is often
full compromise. This skill is about **safe, authorized confirmation of exposure**, not
weaponization.

## Identify precisely, then map to advisories
1. Fingerprint product, module, and **exact build** from banners, static asset hashes, and
   version endpoints — passively where possible.
2. Map that build to published advisories: cross-reference NVD, the vendor PSIRT, and the
   **CISA KEV catalog** (known-exploited = prioritize). Use EPSS to rank likelihood of
   exploitation where severity alone is ambiguous.
3. Produce a version-to-exposure list: which advisories the build is affected by, whether a
   patch is applied, and whether a documented mitigation is in place.

## Confirm without weaponizing
- Prefer **version/patch-state evidence** and vendor-published, non-destructive check logic
  (e.g. a safe probe that distinguishes patched from unpatched) over running an exploit.
- Where a safe differentiator is published, use it to confirm the appliance is unpatched; that
  is sufficient proof of exposure for the report.
- Full exploitation (gaining a shell, dumping config) is reserved for the **emulator** build
  of the appliance. On a **live** appliance it requires explicit destructive-mode approval and
  is usually unnecessary — exposure is already proven.

## Post-compromise (emulator range)
On the emulated appliance, demonstrate the realistic next steps: credential/config extraction,
pivot to internal identity, reach to crown jewels — and capture exactly what a defender would
see, feeding `remediate` detection engineering.

## Guardrails
- No DoS, no persistence, no config changes on live appliances (prohibited / per-action gated).
- Rate-limited probing only; appliances are fragile and shared.
- Tag T1190 and the specific CVE ids on every finding for ATT&CK/KEV rollup.
