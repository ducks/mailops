# Managing transactional email infrastructure with MailOps

Start with examples/transactional.toml. The fictional organization uses Workspace for example.org, Microsoft 365 for corporate.example.org, separate SES regions for alerts and authentication, and Postmark for receipts. Validate it from the checkout. After make setup these commands run offline with synthetic data.

```sh
cargo run --locked --offline -- --config examples/transactional.toml validate
cargo run --locked --offline -- --config examples/transactional.toml doctor --offline --check sender
make transactional-demo
```

The demo drives the compiled CLI through loopback fixtures. It imports two accounts, shows a clean plan, disables signing in an SES fixture, changes Postmark return path verification, detects both differences with exit 4 and restores clean observations. Nothing is sent to a provider.

## Which inventory answers my question?

| Question | Command | Scope |
| --- | --- | --- |
| Where is inbound mail forwarded? | mailops aliases list | Explicit routing and destinations |
| Which hosted users or send-as settings exist? | mailops identities list | Directory and hosted account assertions |
| Which explicit outbound identities exist? | mailops senders list | Regional SES identities and Postmark domains and signatures |
| Which declared settings differ? | mailops drift | Declared assertions, routing and managed state |
| What does DNS say now? | mailops doctor --check dns | Resolver evidence using configured selectors |
| What has changed since the last inspection? | mailops doctor --check sender --history | Health transitions and changed provider observations |

A domain can occur in all three inventories and under several accounts. Provider verification and DNS records each give partial evidence. Neither verifies authentication on an actual message, alignment after forwarding, mailbox placement or delivery. MailOps does not send probes or enforce a closed list of permitted senders.

## A first private inventory

Use a build with sender support. Work in a new private directory outside the source checkout. Follow docs/ses.md and docs/postmark.md to provision read access and supply credentials through the operator environment. The commands below use environment credentials, two regions and one Postmark account. Substitute your own domain names in inspection commands.

```sh
umask 077
mailops senders list --provider ses --region us-west-2
mailops senders list --provider postmark --json
mailops import --provider ses --account alerts --region us-west-2
mailops import --provider ses --account auth --region us-east-1 --merge
mailops import --provider postmark --account receipts --merge
mailops validate
mailops senders list --provider alerts --domain alerts.example.org
mailops plan
mailops drift --json
```

Use --config PATH to select another root. Import refuses existing files unless --merge is explicitly passed. Merge supports sender accounts only. It adds or replaces the returned assertions by subject, retaining unmatched declarations, included files, hosted identities, other accounts and health settings. It rewrites root formatting and removes comments. Back up hand-written roots first. A matching account label reuses that account's settings. Changing provider, region, profile or credential reference requires a separate configuration edit. A failed read aborts the import. Inspect differences before refreshing assertions to avoid accepting unwanted changes.

Repeated --domain and --address filters form a union. Domain selects that exact domain and its explicit sender addresses, excluding subdomains. Address selects an exact signature. Local parts preserve case. Domain parts normalize to lowercase ASCII without a final dot. Use punycode for international names. Filters apply after full discovery. For senders list and show, --provider selects an account label first, otherwise a provider type. With no config use --provider and supply --region for SES. Explicit connection overrides select standalone inspection.

## Review the assertions

```toml
version = 1

[providers.alerts]
type = "ses"
region = "us-west-2"

[[senders.alerts]]
kind = "domain"
domain = "alerts.example.org"
verification = "verified"
dkim_signing = true
dkim_status = "verified"
dkim_origin = "managed"
dkim_key_bits = 2048
return_path = "bounce.alerts.example.org"
return_path_status = "verified"
mx_failure = "reject"

[[senders.alerts]]
kind = "email"
address = "ops@alerts.example.org"
```

Each entry requires kind and exactly one matching domain or address. A bare entry asserts existence. Additional remote identities and unasserted fields do not cause drift. Different opaque IDs do not affect comparison. Saved plans bind the whole resolved configuration and observed snapshots, including account labels, credential references, region and profile. A changed snapshot can invalidate a saved plan even when the assertions still hold.

| Optional assertion | Meaning |
| --- | --- |
| verification | SES domain or email status. Postmark signature verified or unverified. Unsupported for Postmark domains. |
| verified_for_sending, sending_enabled | Separate SES booleans from detail and list responses |
| dkim_signing, dkim_origin, dkim_key_bits | SES domain signing boolean, managed/external/replica and 1024 or 2048 where reported |
| dkim_status | SES status or Postmark previously_verified / unverified |
| dkim_weak | Postmark domain weakness flag |
| dkim_selectors | Optional exact sorted set of public active selectors. Omit for routine rotation. |
| custom_return_path | Boolean requiring presence or absence. Omit to ignore. |
| return_path | Exact custom bounce domain. Implies presence. |
| return_path_status | SES custom MAIL FROM status or Postmark verified / unverified |
| mx_failure | SES use_default or reject |

SES status values are verified, pending, failed, temporary_failure and not_started. MAIL FROM excludes not_started. Signing fields apply only to domains. Bounce assertions apply to both SES identity kinds and to Postmark domains. Import records observable fields above except selector pins, omitting unknown and unsupported values. Default bounce configuration becomes custom_return_path = false. Remove expectations you do not want to enforce, especially transitional statuses. Import omits resource IDs, pending selectors, timestamps, DNS targets and keys.

A missing declared identity or difference creates a read-only conflict. Unobservable requirements show unknown and also block apply. Transport, authentication and incomplete inventory errors instead stop comparison with exit 3. An open conflict blocks every action in a mixed plan. No sender can be adopted or changed by apply.

## Review and investigate

Review the actual files before adding them to an access-restricted repository. Sender addresses, service names and signing choices reveal infrastructure. Exclude .mailops/, *.plan, *.plan.json, .env* and health-report.json. Keep credentials outside Git, including its history.

```sh
git init
printf '%s\n' '.mailops/' '*.plan' '*.plan.json' '.env*' 'health-report.json' >> .gitignore
git add .gitignore mailops.toml
git diff --cached
git commit -m 'Record reviewed outbound sender assertions'
mailops drift
mailops senders show alerts.example.org --provider alerts --json
mailops doctor --domain alerts.example.org --check sender,dns.spf,dns.dkim,dns.dmarc,sender.return_path_dns
```

Exit 4 from drift warrants review. For example, if DKIM signing was disabled, inspect the regional SES console and active DNS selectors. Correct the remote setting outside MailOps or propose a reviewed Git change. Check drift again. Keep provider remediation independent from any unrelated alias plan.

## Monitoring

Use a persistent private working directory with operator credentials and an HTTPS JSON receiver in MAILOPS_WEBHOOK_URL. For example, schedule this cron command after verifying access and the expected inventory size.

```cron
17 * * * * cd /srv/mailops && umask 077 && /usr/local/bin/mailops doctor --check sender,dns.dkim,sender.return_path_dns --history --notify --timeout 180 --json > health-report.json
```

For a systemd user timer use docs/health.md and replace ExecStart with the same doctor invocation. Provision the service credentials separately. Keep the same filters for each run. The first run establishes a baseline and alerts on current problems. Later runs report changes such as disabled signing, a changed custom domain and recovery after restoration. Unchanged observations stay quiet. Check scheduler failures separately. No daemon is required.

## Optional read-only smoke test

On an authorized test account, compare counts and active/pending selectors to the provider console. Confirm the account label, region and a known individual address. Import into a fresh private file, run validate and plan, check a second drift and compare doctor with independent DNS observations. Check upstream access logs for list and detail reads only. Record date, region, provider and coverage without sharing secrets or inventory. No delivery or verification action is needed.
