# 20261222.0.6 — unreleased

Edit alias declarations offline with add, enable, disable, describe, route and remove. Preview changes with --dry-run in single-file and split configurations. Ownership stays separate.

# 20261222.0.5 — unreleased

Preview and commit bulk alias management and release by domain, address pattern, explicit list or all aliases. Validate all selected bindings before a single local state write.

# 20261222.0.4 — unreleased

Add explicit domain includes and an offline config split command with backup and read-back verification.

# 20261222.0.3 — unreleased

Add account diagnostics, offline demo, private state backup and restore, and five shell completion generators. Alias creation now requires create_if_missing = true, including for older hand-written declarations. Missing managed aliases always remain conflicts.

# 20261222.0.2 — unreleased

Consolidate the workspace into mailops, mailops-core and mailops-provider. Move SimpleLogin alongside the other adapters. Add offline archive and installation checks and a manual crates.io release workflow.

# 20261222.0.1 — unreleased

Add read-only account audits with opt-in activity checks. Support operator-managed OAuth and credential helpers. Import and compare read-only Fastmail, Google Workspace, Gmail, Microsoft 365 and Proton SCIM identities.

# 20261222.0.0 — unreleased

Register providers centrally and detect drift in read-only settings without proposing writes. Add addy.io alias reconciliation and read-only Cloudflare Email Routing and Stalwart JMAP inventory.

# 20261221.0.7 — unreleased

Rename adopt to manage and keep adopt as a hidden CLI alias. Add offline unmanage for individual aliases and domains. Invalidate saved plans on ownership changes and preserve existing state and journal history.

# 20261221.0.6 — unreleased

Use exact alias lookup for adoption and bulk review with managed ID verification on large accounts. Preserve full ID checks for existing saved plans.

# 20261221.0.5 — unreleased

Clarify activity retention and count aliases with and without retained events.

# 20261221.0.4 — unreleased

Add read-only alias inactivity inspection with separate results for aliases without recorded activity.

# 20261221.0.3 — unreleased

Use the SimpleLogin CSV export for import and drift, verify managed IDs independently and resume rate-limited reads once.

# 20261221.0.2 — unreleased

Accept both wrapped and bare SimpleLogin domain lists. Identify failing GET endpoints without printing provider data.

# 20261221.0.1 — unreleased

Test explicit approval, note-only updates and pagination conflicts.

# 20261221.0.0 — unreleased

Initial SimpleLogin inventory, selective import, explicit ownership, reviewed reconciliation, drift detection and read-only DNS checks.
