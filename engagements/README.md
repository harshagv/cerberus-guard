# Engagements

One folder per authorized engagement. Everything here except this README and
`_template/` is git-ignored: engagement folders hold client evidence and audit logs.

```
engagements/<name>/
  scope.yaml     # rules of engagement (required)
  scope.sig      # Ed25519 signature by the authorizing owner (required)
  audit.log      # append-only, hash-chained; written by the control plane
  KILL           # present = engagement halted
  findings/  evidence/  fixes/  reports/
```

Create one with `python -m cerberus_warden engagement new <name>`. See `../AUTHORIZATION.md`.
