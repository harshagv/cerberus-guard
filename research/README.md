# Research engine data

The research engine turns disclosed threat intel into cited, range-validated skills. It is a
subsystem that feeds the Test-Suite team — not a fourth team. Code lives in
`src/cerberus_warden/research/`; this directory holds its data.

```
research/
  ingest/          JSON feed files you drop in (each item MUST carry a source url, or it is dropped)
  knowledge-base/  normalized, cited items the engine wrote (generated)
  quarantine/      candidates that did not reproduce or need analyst review (generated)
  digests/         one Markdown briefing per cycle (generated)
```

## Run a cycle

```bash
# dry run: ingest, synthesize, validate by reproduction, write a digest — nothing merged
cerberus research cycle --sources research/ingest

# after human review, merge validated candidates into the live skill library
cerberus research cycle --sources research/ingest --promote

cerberus research digest        # print the latest digest
```

## The pipeline

1. **Ingest** — pull items from pluggable sources. The only source wired by default is a file
   source reading this directory. A network source is a documented, opt-in stub; the engine
   never reaches the network on its own. Every item must be cited.
2. **Synthesize** — cluster items by technique family into candidate skills (drafted in the
   skill-library format, with every source as a citation).
3. **Validate** — a candidate is trusted only if it is well-formed, cited, and **reproduces in
   a range**. We do not learn a technique from a blog post alone.
4. **Promote** — validated candidates merge into `skills/` only on an explicit `--promote`
   (human review). Curated skills are never overwritten.
5. **Digest** — a short, cited briefing of what's new and what was added or quarantined.

`ingest/sample-feed.json` is a worked example (its two items reproduce against the bundled web
range). The generated subdirectories are git-ignored.
