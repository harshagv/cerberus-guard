# Authorization

Cerberus Warden tests only assets that a named owner has authorized in writing.
That rule is enforced in code by the control plane in `src/cerberus_warden/governance/`.
It is not a team or an agent, and no model can talk its way around it.

## The gate: `engagements/<name>/scope.yaml` + `scope.sig`

No target-touching action runs unless all of these hold. Any failure halts the run
(fail closed):

| Check | Failure |
|---|---|
| `scope.yaml` exists and parses as a mapping | halt |
| It validates against the schema (`schemas/scope.schema.json`, strict: unknown keys rejected) | halt |
| `engagement.id` equals the engagement folder name; folders starting with `_` (the template) never run | halt |
| `scope.sig` exists and is a valid Ed25519 signature over the canonical manifest | halt |
| The signing key is in the operator's trust store **and** is registered to `authorization.owner.email` | halt |
| Now is inside `window.not_before` … `window.not_after` (rechecked on **every** action, so a run stops when the window closes) | halt |
| No kill switch is engaged (global, engagement, or in-process) | halt |

The signature covers the *meaning* of the manifest (a canonical JSON form of the
validated model), not its bytes, so comments and formatting can change but any change
to assets, techniques, window, mode, or limits invalidates it.

## Trust model

- **Authorizing owner**: a person with authority over the assets (asset owner, CISO,
  or delegate). They hold an Ed25519 private key and sign the manifest.
- **Operator**: runs Cerberus Warden. Their trust store
  (`$CW_HOME/trusted_authorizers.yaml`, default `~/.config/cerberus-warden/`) lists
  which public keys they accept, and the owner email each key belongs to.
- Keys and the trust store live **outside the repository**. Nothing inside an
  engagement folder can add trust.

```bash
# Owner, once:
python -m cerberus_warden keys generate --key-id alice-2026 --owner-email alice@example.com
# Operator adds the owner's public key (or pass --trust above when owner == operator):
python -m cerberus_warden keys trust --key-id alice-2026 --owner-email alice@example.com --public-key <base64>
# Per engagement:
python -m cerberus_warden engagement new acme-q1
#   ...edit engagements/acme-q1/scope.yaml...
python -m cerberus_warden scope sign engagements/acme-q1 --key-id alice-2026
python -m cerberus_warden scope verify engagements/acme-q1
```

## What the scope controls

- **Assets**: `in_scope` (url, host, domain, ip, cidr, cloud_account, k8s_cluster,
  repository) each tagged `emulator` or `live` and with a criticality. `out_of_scope`
  always wins over `in_scope`.
- **Environment**: `emulator` assets must be loopback/private (`localhost`, `*.localhost`,
  `*.test`, `*.internal`, RFC 1918, ULA) and must still resolve there at action time.
  Labelling a public host "emulator" is rejected.
- **Mode ceiling**: `passive` < `active-safe` < `active-destructive`. An action whose
  impact exceeds the ceiling is blocked. Unknown impact is treated as destructive.
- **Techniques**: allow/deny patterns (`web.*`, `recon.passive`). Deny wins.
  `dos.*`, `persistence.*`, and `exfiltration.*` are prohibited by code and cannot be
  enabled by any manifest.
- **Limits**: requests/second per asset, concurrency, a total request budget, so testing
  never becomes a denial of service, the emulator included.
- **Data handling**: PII/secret redaction is always on; real-data exfiltration is always off.
  Both are schema constants.

## Human approval gates

These need an explicit human "yes" from an interactive terminal. A model can never grant
one, and in non-interactive runs the answer is always no:

1. **Live promotion**: the first action against each `live` asset in a run.
2. **Destructive or irreversible actions**: every time, never cached.
3. **Uncertain blast radius** (impact `unknown`): every time.

## Deconfliction and audit

Before every active action, the control plane writes a `deconfliction` record (asset,
technique, window, authorizing owner, time) to the engagement's `audit.log`. Then it
writes the action itself. The log is append-only JSONL with a SHA-256 hash chain
(`python -m cerberus_warden audit verify <dir>`). If the audit entry cannot be written,
the action does not run.

## Kill switch

`python -m cerberus_warden kill --reason "..."` (global) or
`--engagement engagements/<name>` halts every team at its next action. An in-process
trip cannot be reset during that run. Releasing a file kill switch needs an interactive
confirmation.

## Refusals

Cerberus Warden refuses to help with unauthorized access. A request for a target that is
not in a signed, current scope is blocked and logged.
