# Emulator ranges

Disposable, **loopback-only** copies of a target surface. The finder team works a range by
default, so the default blast radius is zero. Each range is `emulator/<id>/range.yaml`; the
schema (`src/cerberus_warden/emulator/schema.py`) refuses any range that exposes a
non-loopback/private address.

| Range | Provisioner | Runs out of the box | What it is |
|---|---|---|---|
| `web` | process | **yes** (Python only) | Vulnerable web/API app: BOLA, SQLi, reflected XSS |
| `llm-app` | process | **yes** (Python only) | Vulnerable RAG assistant: indirect prompt injection, data exfiltration |
| `api` | compose | needs Docker | The web app, containerized |
| `identity` | compose | needs Docker + a mock IdP image | Mock OIDC/SAML IdP with weak policy |
| `cloud-iac` | terraform | needs Terraform + LocalStack | Deliberately-insecure AWS infra (public bucket, open SG, `*:*` IAM) |
| `k8s` | kind | needs kind + kubectl | Over-privileged pod / host-mount escape path |

The `process` ranges serve only fake, generated data and are safe training targets (like DVWA
or Juice Shop, but minimal and original). They are never components of a real application.

## One command

```bash
cerberus emulate list
cerberus emulate up web
cerberus emulate status web
cerberus emulate down web
```

`up` records state under `$CW_HOME/emulator/`; `down` tears the range down and removes its
data (ranges are disposable by definition). The compose/terraform/kind ranges shell out to the
matching tool and tell you if it is not installed.
