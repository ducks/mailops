# Operator guide

## Configuration v1

Start with examples/inspect.toml. A single UTF-8 TOML file or a root file with explicit domain includes defines desired state. Use version = 1. Unknown fields, unresolved or repeated destinations, duplicate addresses and cross-account references fail validation. Use lowercase ASCII domain names, punycode for international domains, and lowercase unquoted email local parts. Quote TOML keys containing dots. Mailbox comparisons are case-insensitive. Account and mailbox labels use ASCII letters, digits, underscores and hyphens.

- Each providers.NAME needs a supported type. Token providers use api_key_env naming a variable. Postmark defaults to POSTMARK_ACCOUNT_TOKEN. SES requires region, accepts profile and rejects token and endpoint settings. See docs/addyio.md, docs/cloudflare.md and docs/stalwart.md for endpoint formats and limitations. For SimpleLogin, type = "simplelogin" and optional base_url defaults to https://app.simplelogin.io and excludes /api. HTTPS is required except for 127.0.0.1 test servers. Name multiple accounts independently and give each its own credential. Running multiple declarations for the same remote account can invalidate plans.
- Each mailboxes.NAME has provider and address. These are references to existing mailboxes. Verify them in the dashboard first. New routing to unverified destinations is blocked.
- Each domains."example.org" has provider, optional catch_all and optional default_mailbox. Omission preserves the corresponding remote value. The default represents the full single destination for the domain. Changing it can replace multiple destinations. Review all before and after routes. Public alias domains can group existing aliases without domain settings.
- Each nested aliases.NAME requires enabled and a nonempty mailboxes array. description maps to the note. Omission leaves an existing note untouched. An empty string clears it. Import normalizes null notes to empty strings. Routes are treated as sets.
- fmt rewrites normalized TOML and removes comments. fmt --check compares without writing. Back up hand-written files first. validate is offline. Remote quota, verification, provider policy and available suffixes are checked during planning or apply and can change.

Use a separate root per environment. Import creates box_ID references, preserves supported alias properties and reports omitted settings. Unselected addresses may still be visible in provider responses and private plan snapshots. Only single domain defaults are modeled. PGP, pinning, display names, activity, reverse aliases, random prefixes and provider-specific policies are outside reconciliation. Import does not transfer those settings.

## Split configuration by domain

The default is a single file. Run `mailops config split` to preview a split without reading credentials or contacting providers. Run `mailops config split --yes` to write it. With `--config work.toml` the directory is work.d. Use a private, trusted directory. The tool normalizes TOML and removes comments. Stop concurrent edits first.

The original stays in .mailops/mailops.toml.before-split.toml for the default filename. Split refuses an existing output directory or backup. It writes private files, compares the reloaded configuration with the original, then replaces the root atomically. If staging fails, the root is unchanged. Inspect and move aside leftover files before retrying.

The root keeps the version, accounts, mailboxes and identity assertions. Put include before the first table. For example, a root may begin with these lines.

```toml
version = 1
include = ["mailops.d/example.org.toml", "mailops.d/example.net.toml"]
```

Each listed file contains one or more complete domains under the same domains tables as a single-file config. Inline domains can coexist with includes. A domain can appear only once. Nested includes, glob expansion, absolute paths, hidden paths, parent traversal and symlinked includes are unsupported. Relative paths resolve beside the canonical root, independent of the working directory. A missing file fails validation. Unlisted files have no effect.

All commands load the same resolved configuration. Formatting operates on the root and each include separately. A layout-only split preserves managed bindings, journal and reviewed plan contents. To undo the split, restore the original root from the backup after accounting for any subsequent edits. Unlisted files are then inert. In your private config repository track the root and its referenced files together, never .mailops/. Older binaries reject the include key. Use a split-aware version for CI too.

## Edit aliases offline

Use a full lowercase alias address and the mailbox labels from your configuration. These commands need no credentials. They validate the combined configuration and update only the root or included file containing the domain. Each command accepts `--dry-run` to preview without writing and `--json` to report the address, before and after values, and whether a file was written. Treat that output as private.

```sh
mailops aliases add events@mail.example.org --mailbox personal --description "Events" --dry-run
mailops aliases describe hello@mail.example.org "Support desk"
mailops aliases route hello@mail.example.org --mailbox personal --mailbox work
mailops aliases disable hello@mail.example.org
mailops aliases enable hello@mail.example.org
mailops aliases remove hello@mail.example.org --dry-run
```

- Add requires an existing domain declaration and a provider supporting creation. It sets enabled and create_if_missing to true. Review the proposed creation against verified destinations with `mailops plan`. A local edit cannot establish whether an address is already in use.
- Route replaces **all** destinations. Repeat --mailbox for each label you want to keep. Every label must belong to the same provider account. Reordering alone leaves the file unchanged.
- Describe accepts an empty string to clear a note. Enable and disable change the desired forwarding status. For an existing alias, manage it before planning a remote update.
- Remove leaves the remote alias active if it was active. To stop tracking a managed alias, run `mailops unmanage hello@mail.example.org` before removing the declaration. If you removed a managed declaration by mistake, restore it from your private history.

Review the diff and generate a fresh plan after editing. Only an approved apply can change forwarding. The editor checks for concurrent changes and atomically replaces the edited file with permissions 0600. Avoid editing the same configuration in another process during the write.

## Directory and settings assertions

See docs/identities.md for Fastmail, Workspace, Gmail, Microsoft 365 and Proton SCIM. Use `mailops identities list` to inspect settings separately from routing aliases. Run `mailops audit` for counts, `mailops audit --details` to include addresses or `mailops audit --json` for structured reports. Audit covers the provider-visible inventory and some missing declarations. Drift checks all declared settings. OAuth and external credential setup is in docs/auth.md.

## Transactional sender assertions

Use [[senders.ACCOUNT]] for outbound domain and email identities. See docs/transactional.md for every supported assertion, comparison semantics, credential setup and the distinction between omitted and explicitly absent fields. Domain names may overlap across accounts and with incoming routes. They do not grant management rights. A read-only conflict blocks all actions in a reviewed plan.

- `mailops senders list [--provider ACCOUNT] [--domain DOMAIN] [--json]` reads only sender-capable accounts. Inventory includes email addresses. Protect the output.
- `mailops senders show SUBJECT [--provider ACCOUNT]` shows provider evidence, active selectors and custom return path details.
- `mailops import --provider ses --account west --region us-west-2 [--profile NAME]` creates a new root. Use `--merge` to refresh or add sender accounts in an existing root. Repeat --domain and --address for a union of filters. The root is reformatted. Review the diff.
- `mailops audit` includes sender counts and findings. Human output hides subjects unless --details is given. Plan and drift compare only declared expectations. An incomplete read aborts the whole operation.

## Multiple providers

Import creates a single account in a new file. For multiple accounts, import to separate paths using --config and combine the tables locally. Keep a single version header and unique provider and mailbox labels. Adjust all references after renaming labels. Each domain belongs to a single account. Duplicate mailbox addresses across accounts are rejected. Validate the combined file before reviewing a plan.

Read-only settings are assertions. A difference creates a conflict even after manage. Correct it at the provider or update the declaration before applying any changes. Unsupported settings fail validation. Activity inspection requires SimpleLogin for every selected account. Provider access, saved plans and journals can expose inventory from every configured account.

## SimpleLogin bulk reads and provider IDs

SimpleLogin import uses one mailbox request, one domain request and one alias CSV export. The CSV stays in memory. Selection filters run locally. The export omits aliases scheduled for deletion and has no provider alias IDs. If a self-hosted server returns 404 or 405 for export, MailOps uses the paginated API. Malformed exports stop the import.

Drift uses the same export for unmanaged aliases. For managed aliases, MailOps verifies IDs with individual requests or switches to paginated inventory when the managed count reaches the estimated page count. Missing IDs or inconsistent identities trigger a fresh listing. Domain IDs come from the domain request. For aliases, manage searches the owning account and requires an exact address match. If search is unavailable or inconclusive, MailOps checks the listing. For domains, manage reads only the domain inventory.

For SimpleLogin accounts with more than 20 declared aliases and fewer managed aliases than estimated pages, new plans and status use the CSV export plus direct lookups for managed IDs. Other plans use paginated inventory. Apply repeats the reviewed checks before and after each mutation. Export-based plans compare unmanaged addresses, notes, destinations and enabled status. They cannot detect an unmanaged ID change alone. Older saved plans that include every ID retain full ID verification. Drift output cannot be applied as a saved plan.

Existing imported files need no conversion. Run `mailops drift` in the configuration directory for a quick comparison. Save a fresh plan for any changes.

## Inspect alias inactivity

```sh
mailops aliases list --least-recent
mailops aliases list --least-recent --limit 5 --json
```

The command checks aliases declared in the selected configuration across all its accounts. It includes enabled and disabled aliases regardless of ownership. It reads the paginated alias list because CSV exports omit timestamps. A missing declaration in the remote inventory, duplicate page entry or missing timestamp field stops the lookup.

SimpleLogin's upstream cleanup job deletes email logs older than 14 days (https://github.com/simple-login/app/blob/master/cron.py#L106-L115). The actual window depends on the deployment and cleanup schedule. This lookup cannot establish which alias has gone unused longest across its lifetime.

Counts cover all declared aliases before applying the display limit. Results show one alias per nonempty group by default. The least_recent group sorts by the oldest recorded event, which can include blocked mail. The no_recorded_activity group sorts by creation time when SimpleLogin reports no event. An empty activity record cannot establish that an address was never used. Account and address break ties. The limit applies independently to each group. Human output uses GMT. JSON timestamps are Unix seconds.

The command ignores contact details and never writes activity into the configuration, plans, journal or managed state. Treat the displayed addresses and dates as private. The ordinary aliases list command is unchanged.

## Ownership and review

Import leaves resources unmanaged. A single positional address or domain changes ownership immediately. Bulk selectors preview first by default.

```sh
mailops manage hello@mail.example.org
mailops manage mail.example.org
mailops unmanage mail.example.org
mailops unmanage hello@mail.example.org
```

- Manage checks the configured provider and binds the existing ID locally. It refuses to replace a different ID or account. The previous command name `adopt` still works as a hidden alias. Existing state files need no migration.
- Unmanage removes only the named binding. It works without credentials and preserves journal history, TOML and all remote resources. Domain and alias ownership are independent. You can release an existing binding after removing the declaration if the remaining configuration is valid.
- Repeating either command for a declared resource already in the requested state reports `changed: false` in JSON. A real ownership change invalidates saved plans even if you later bind the same ID again. Resolve any uncertain operation on the resource before changing ownership.

### Bulk ownership

Preview locally, review the list of changes, then repeat the same selection with --yes. Do not edit the configuration or ownership state between these commands. The approval applies to the selection at execution time. To freeze the addresses, pass each exact address with --alias instead of using a pattern. These commands only change local bindings. They never edit TOML or change provider resources.

```sh
mailops manage --domain mail.example.org --pattern 'shop-*'
mailops manage --domain mail.example.org --pattern 'shop-*' --yes
mailops unmanage --alias first@mail.example.org --alias second@mail.example.org
mailops manage --all --json
```

- --domain selects aliases under the exact domain. The positional domain form targets the domain itself.
- --pattern matches the whole address, case-sensitively. Only * is special and matches zero or more characters. Quote it to prevent shell expansion. Combine with --domain to narrow the result.
- --alias takes an exact address and can be repeated. --all selects all aliases. Both exclude domain bindings. A release also considers local bindings whose declarations were removed.
- The preview and every unmanage operation work offline. JSON includes selected and unchanged counts plus a sorted changes array. A zero-match pattern makes no changes.
- Approval of bulk manage reads one full inventory per selected account, possibly multiple pages. SimpleLogin's CSV export lacks the IDs needed for ownership. A missing alias, changed binding, uncertain journal entry or provider failure stops the entire batch before saving any ownership changes. Unlisted dynamic aliases are never adopted.
- A successful batch with changes replaces local state once and invalidates prior saved plans. Check drift and save a new plan before apply. Read-only provider limitations still apply.

An unmanaged declaration still participates in comparisons. If an existing alias differs from TOML, the mismatch blocks apply until you manage it or reconcile the declaration. If it disappears, MailOps reports a conflict by default. This applies to old imports too. To stop tracking an alias entirely, unmanage it and remove its TOML declaration.

To request a new address, set create_if_missing = true on the individual alias and review the creation plan. Omission defaults to false. Import never opts in. Earlier hand-written configurations that relied on implicit creation need this setting for each intended new alias. Remove the flag after creation to avoid a future proposal if you later release ownership. Missing managed aliases always block apply, even with this flag.

```toml
[domains."mail.example.org".aliases.research]
enabled = true
mailboxes = ["personal"]
create_if_missing = true
```

SimpleLogin proposes creation only on a verified custom domain. MailOps checks the exact signed suffix, uses explicit mailbox IDs and records ownership after verification. Creating disabled aliases is refused because the upstream create operation could briefly enable delivery.

A missing managed alias or changed remote ID is a conflict. Removal from TOML never means deletion. Restore any accidentally removed declaration before applying. Leave dynamic aliases undeclared to preserve them. An address conflict cannot silently transfer ownership. New domains and mailboxes require out-of-band setup and verification. Catch-all activation requires managing the domain, declaring a verified default and approving the saved plan. It may route mail for every unknown address. Review this separately.

The plan includes desired configuration, managed bindings, journal revision, normalized provider snapshots and ordered operations. Compare before and after values including destinations. Only apply the exact file you reviewed from trusted storage. Plans are unsigned. Apply recomputes the plan, refuses conflicts and rechecks the entire account around each write. A change elsewhere in the account can invalidate it. SimpleLogin has no conditional write guarantee here. Another actor could still change routing between observation and mutation. Serialize operators and pause automation during changes. Disable happens before rerouting, enable after rerouting. There is no rollback across requests or accounts.

## Privacy and GitOps

From MailOps source or an extracted archive, run `sh examples/private-gitops/init.sh "$HOME/mailops-private-repo"`. Choose a new directory. The starter initializes main without a remote, credentials or commits. Its GitHub-hosted workflow installs an exact crates.io version before checkout and validates configuration on pull requests and pushes to main. Installation needs network access. Validation runs offline. Keep CI logs private because validation errors can identify resources. Review CLI upgrades explicitly in .github/workflows/validate.yml.

The starter allows the root configuration and direct TOML files under mailops.d/ through its ignore rules. Review staged files, including any new domains. Git ignores do not protect files already tracked. Never store backups or unrelated exports under mailops.d/.

Keep the MailOps source checkout separate from the private configuration repository. Ignore .mailops/, *.plan, *.plan.json, .env* and other local exports. Use a private path and a .plan suffix for saved plans. Review addresses and descriptions before deliberately tracking mailops.toml. The source checkout ignores that filename by default. Git history is not a secrets manager. Removing a file leaves history, clones, logs and backups. Revoke leaked keys.

Treat config as trusted input. A changed base_url or api_key_env could send an environment value to a different service. Never run credentialed commands on untrusted pull requests. Use protected branches and a review gate. Run offline validation on proposed changes. For a self-hosted alternative, use examples/validate.yml with an installed, trusted binary on a dedicated isolated runner. Generate plans privately against approved configuration with environment-specific credentials. Restrict access to plans and approval logs. Reuse a protected state volume and serialize jobs. Never post raw inventory to a public PR. No telemetry, message reads, contact requests, DNS writes or email sends. The upstream alias response can include activity which is discarded during decoding.

## Recovery

The private .mailops directory beside the config holds a JSON file per filename with managed IDs and journal entries. Keep it at 0700 and files at 0600. A directory lock protects local operations. Writes use a synced temporary file and rename. Back up state privately before moving or renaming a config. Manage access to the parent directory. Losing state loses ownership evidence.

1. Stop other writers. Read mailops status --json and inspect .mailops/mailops.toml.json if the API is down. Completed means read-back matched. Skipped means never attempted. Failed marks an attempt stopped before the write. An uncertain entry means a request may have had remote effects.
2. Check the provider dashboard and fresh inventory, including destination IDs. Wait for in-flight requests to settle. Never repeat a toggle manually on the basis of an error. MailOps reads the alias on both sides of one toggle POST. An ambiguous response is accepted only after observing the intended result.
3. Resolve discrepancies, then run `mailops recover hello@mail.example.org --acknowledge` for the uncertain resource. This records your review locally and sends no mutation. If a create succeeded without recorded ownership, independently verify it before running `mailops manage`. Restore a trusted backup if a managed ID has been lost. Never guess an ID.
4. Run plan again with a new filename. Review remaining operations before approving. On HTTP 429, MailOps retries the same GET once after Retry-After (seconds or HTTP date, default 60 seconds). It stops if the delay exceeds 60 seconds or the retry is rate limited. Writes never retry automatically. If the command stops, respect the reported delay and check the journal before another apply.

## Exit codes

0 means success, including a plan that reports changes or conflicts. 1 means local I/O, approval or recovery error. 2 means CLI usage, invalid configuration, stale or blocked plan. 3 means provider or DNS error. 4 means detected drift for drift, dns check or dns diff. Doctor uses 3 for inconclusive checks or pending webhook delivery, 4 for DNS changes under --history when otherwise successful, and 5 for health failures or warnings under --strict. Status and plan expose drift as a JSON boolean. Clap usage diagnostics go to stderr.

## DNS

Copy examples/dns.json and replace every fictitious value with verified records from your domain dashboard. Use lowercase names without a trailing dot, absolute MX and CNAME targets with a trailing dot, and unquoted TXT content. Include provider verification TXT, SPF, DKIM selectors, DMARC and the complete intended MX set. The example has no operational provider values.

```sh
mailops dns records mail.example.org --file dns.json
mailops dns check mail.example.org --file dns.json
mailops dns diff mail.example.org --file dns.json
```

Records renders proposed zone lines offline. Check queries only supplied names and types via the configured resolver. Diff also returns observed values. Unexpected MX records and missing expected records flag drift. Other TXT values are tolerated. This is a literal comparison for simple records, with a 255-byte TXT limit. It does not evaluate policies, propagate changes or authorize replacing MX records. DNS queries reveal names to your resolver.

## Trying a real account

A second account is optional. SimpleLogin, addy.io and Cloudflare inventory use GET requests. Stalwart sends read-only JMAP queries and object lookups via POST. Manage reads the provider and updates local ownership. Unmanage runs offline. Treat the key as write-capable even during read-only use. Review the endpoint before loading credentials. Keep inventory and plans private.

Review every change in the plan before running `mailops apply reviewed.plan --yes`. Approval covers the whole plan. Verify the result with `mailops drift` and the provider dashboard.

## Account diagnostics

Use `mailops doctor --offline` to check declarations without credentials. With a configuration present, `--provider` filters by type or account. Before import, run `mailops doctor --provider simplelogin` from an empty directory. An explicit --base-url or --api-key-env selects standalone pre-import mode. Inventory discovery can consume API quota. See docs/health.md for diagnostic filters, opt-in DNS and mail services, optional root health tables, and report privacy.

## State backup and restore

Stop concurrent writers and run `mailops state backup /private/path/site.mailops-backup`. The destination must be new. The file contains private plaintext ownership IDs, account settings and the journal. Store it encrypted outside the repository. It contains no resolved credentials. Keep a separate copy of the matching TOML. Add *.mailops-backup to the private repository's ignore rules.

To restore, place the matching TOML in a fresh private directory. Verify the backup source and freshness independently. Restrict the backup to mode 0600. Run `mailops state restore /private/path/site.mailops-backup --yes` there. Both commands are offline. Restore requires matching provider settings, refuses to overwrite existing state and advances the ownership revision. Discard old plans. Inspect status and drift before resuming. An old backup cannot know about later operations. Independently check the remote account before resolving uncertainty. The backup never rolls back remote changes.

## Recording provider maturity

See the README provider table for the difference between implemented capabilities and live evidence. A successful doctor probe verifies inventory access for one credential. A clean import and plan test round-trip coverage. A write requires separate evidence. Only test writes on resources you are authorized to change. Limit the initial trial to a reversible description edit, independently check the provider, restore the prior value, then confirm zero drift. Record capability, provider version if known and outcome without exposing account data.
