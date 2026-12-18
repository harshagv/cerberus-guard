---
description: Run a threat-intel research cycle (ingest cited feeds, synthesize, validate in a range). Promotion is opt-in.
argument-hint: [--promote]
allowed-tools: Bash(cerberus research *)
---

Run a research cycle. By default this is a dry run — it ingests cited items, synthesizes
candidate skills, validates them by reproduction against a range, and writes a digest, but
changes nothing in the live library:

!`cerberus research cycle $ARGUMENTS`

Review the digest and the validated candidates. Only merge them into the live skill library
after human review, by re-running with `--promote`. Never promote a candidate that did not
reproduce in a range.
