# MailOps changelog

Release dates use UTC. Each version covers `mailops`, `mailops-core` and `mailops-provider`.

## 20261227.0.0 — 2026-12-27

- Report DKIM delegation, key and TXT changes per selector in doctor history, including a CNAME change that leaves the public key unchanged. Use --details or --json to inspect transitions locally. Webhook payloads remain aggregate.
- Inspect and import outbound domain and email senders with experimental Amazon SES v2 and Postmark adapters. Compare account-scoped assertions in plan, drift and audit. A read-only conflict blocks mixed-provider apply.
- Add sender verification, signing and custom bounce-domain checks to Doctor, including provider and DNS evidence, history and opt-in HTTPS notifications. Try make transactional-demo offline.

## 20261223.0.1 — 2026-12-24

- Add optional doctor --history for DNS changes and health transitions. Use --notify for HTTPS alerts on new issues and recoveries, with pending delivery retried on the next scheduled run.
- Extend doctor with read-only routing and catch-all audits, opt-in DNS and TLS checks, and explicitly configured IMAP and SMTP authentication. Add optional root health policies, stable check IDs, JSON findings, filters, timeouts and strict mode. Health failures use exit 5.
- With a config present, doctor --provider now filters configured accounts. Use an empty directory or explicit endpoint or credential override for a standalone pre-import probe.
- Maintainers can publish a tested Linux x86-64 archive and SHA-256 checksum through the manual GitHub release workflow.

## 20261222.0.6 — 2026-12-23

- **Split large configurations by domain.** Preview with `mailops config split`, then add `--yes` to write the files. MailOps backs up the original configuration and verifies that the combined files describe the same resources.
- **Manage aliases in bulk.** Select aliases by domain, address pattern, explicit list or all declared aliases. Bulk `manage` and `unmanage` preview the selection before writing ownership changes. Changing ownership invalidates saved plans.
- **Edit aliases offline.** Use `mailops aliases` with `add`, `enable`, `disable`, `describe`, `route` or `remove`. Each command supports `--dry-run` and edits the file that declares the domain. Removing a declaration leaves ownership and the remote alias intact.

## 20261222.0.3 — 2026-12-22

First crates.io release.

### Configuration and reconciliation

- Import selected resources, validate TOML, review saved plans, apply approved changes and detect drift. Inspect DNS records without changing them.
- Use `manage` and `unmanage` to control ownership of individual aliases and domains. The earlier `adopt` command remains available as a hidden alias for `manage`. Ownership changes invalidate saved plans and preserve journal history.
- **For users of earlier source builds**, set `create_if_missing = true` on each alias you intend to create. Missing managed aliases always produce a conflict.

### Providers

- Inspect and reconcile SimpleLogin and addy.io aliases. SimpleLogin uses CSV export for import and drift when available, verifies managed IDs separately and retries rate-limited reads once.
- Inspect retained SimpleLogin activity. Aliases with no recorded events appear separately because older activity may have expired.
- Inspect Cloudflare Email Routing, Stalwart, Fastmail, Google Workspace, Gmail, Microsoft 365 and Proton SCIM. These adapters report differences without proposing writes.

### Operations

- Run an offline demo, diagnose account access, audit inventory with optional activity checks and back up or restore private state.
- Use operator-managed OAuth credentials, local credential helpers and completions for five shells.
