# Infrastructure health

Use `plan` to review proposed provider changes and conflicts. Use `drift` to compare declarations with current inventory. Use `doctor` to find operational risks even when those two states agree. A deliberately enabled catch-all, a forwarding loop or an expired certificate can coexist with a clean plan.

Doctor never opens the state store, adopts resources, applies changes, edits DNS, selects an IMAP mailbox or submits email. It can read full provider inventories, query your resolver, run configured credential helpers and connect to explicitly configured mail services. Remote services can log these requests and count authentication attempts.

## First run

From the source tree, run `make doctor` for an offline example. The allowed cross-domain route still warns because message alignment is unverified. Try the following with your own trusted configuration.

```sh
mailops doctor --list-checks
mailops doctor --offline --check routing
mailops doctor --provider simplelogin
mailops doctor --domain mail.example.org --check dns
mailops doctor --check dns.spf,dns.dmarc --timeout 15
mailops doctor --check auth.api --output json
mailops doctor --strict --json > health-report.json
```

- No options checks API access for each account and inspects observed routes on declared domains. DNS is opt-in to avoid disclosing a private inventory to a resolver. Unconfigured services are skipped.
- `--offline` never reads credentials, runs helpers or connects to the network. It analyzes declared routes. A clean result says nothing about unobserved provider changes.
- `--provider` selects an account label or all accounts of a provider type. `--domain` narrows that selection and includes its owning account. Filters limit reporting. Discovery can still read the owning account's entire inventory. For chains spanning accounts, run without filters.
- Before import, use `--provider TYPE` with no config file. Supplying `--base-url` or `--api-key-env` explicitly selects this standalone account mode even when a config exists.
- `--check` selects one ID or an entire category. Repeat it or use comma-separated values for a union. `--category` is an alias. DNS-only and TLS-only runs skip the provider client. TLS-only runs never resolve service passwords. `--check auth` includes configured mail logins.
- `--details` includes sensitive alias and destination addresses. Even a default report contains domain names, account labels and credential variable names. Use a private directory, restrictive permissions and a filename excluded from Git. Never publish raw reports or upload them from an untrusted pull request.

## Optional configuration

Put the following in the root mailops.toml. The settings survive formatting, split and alias edits. They do not enter desired-state plans, saved ownership or provider requests to change resources. See examples/health.toml for a complete synthetic config.

```toml
[health]
timeout_seconds = 15

[health.defaults]
isolate = true
allow_catch_all = false
dns = true
require_spf = true
require_dmarc = true
require_dkim = false

[health.domains."mail.example.org"]
expected_mx = ["10 mx.example.org.", "20 backup.example.org."]
selectors = ["news", "transactional"]

[health.domains."mail.example.org".policy]
allow_to = ["example.com"]
require_dkim = true
```

All policy fields are optional. Values under a domain's policy override defaults individually. A domain list replaces its inherited list. Isolation defaults off. When enabled, cross-domain destinations must match an exact domain in allow_to. The example allows mail.example.org to forward to example.com in that direction only. Omitting allow_catch_all leaves active catch-alls as warnings. Setting it to false makes them failures.

Without an explicit dns setting, a required DNS policy, a selector or expected MX list enables the DNS group for that domain. Explicit `dns = false` disables automatic DNS checks. Selecting DNS on the command line runs the requested checks regardless. Missing SPF or DMARC is a warning unless required. A required DKIM check without selectors is unknown.

For an identity-only provider, declare a health-only domain with an existing account label. This enables DNS and configured service checks without creating a managed domain. Routing checks skip these entries.

```toml
[health.domains."example.net"]
account = "work"
selectors = ["selector1"]

[health.domains."example.net".policy]
dns = true
```

## Check catalog

| ID | Evidence and limitations |
| --- | --- |
| auth.api | One discovery per selected account, possibly multiple HTTP requests. A successful read does not prove write access. Access denial can mean permission or credential problems. Outages, rate limits and timeouts are unknown. |
| auth.expiry | Optional operator-supplied API expiration metadata. Expired credentials fail and less than seven days remaining warns. No adapter currently exposes a reliable expiration timestamp. |
| routing.verified | Provider-reported domain verification or activation where supported. |
| routing.aliases | Active routes, unavailable destinations, disabled targets, missing expected aliases, chains and loops. Dynamic aliases in scoped inventory can form intermediate hops. A chain warns. A detected loop or missing destination fails. |
| routing.isolation | Counts cross-domain routes, undeclared destination domains, unexpected destinations and forbidden direct hops. An exception permits a hop but does not prove alignment. |
| routing.catch_all | Checks wildcard activation, declared intent, destination count, outside destinations and isolation. With --details shows the wildcard and targets. An explicitly disabled but active catch-all fails. Ambiguous routing needs review. |
| dns.mx | Requires explicit MX for inbound mail, compares the complete preference/host set when supplied and checks A or AAAA resolution. Null MX declines mail intentionally. Missing MX may use implicit fallback. Neither proves delivery. |
| dns.spf | Checks SPF syntax, DNS dependencies and static lookup paths. |
| dns.dkim | Queries configured selectors and any active names from an already requested account inventory. Follows returned CNAME answers. Checks key structure, revocation and RSA size. |
| dns.dmarc | Checks DMARC tags, alignment settings, inheritance and mailto report destinations. |
| tls.imap, tls.smtp | Implicit TLS handshake, hostname, public trust chain, certificate dates and service greeting. Less than 30 days remaining warns. |
| auth.imap, auth.smtp | One explicitly enabled AUTH PLAIN attempt after TLS verification if advertised. No plaintext fallback. |

All nine adapters support the API read probe. SimpleLogin, addy.io, Cloudflare Email Routing and Stalwart expose explicit routes and catch-all inventory. Stalwart does not assert domain or mailbox verification. Google Workspace and Microsoft 365 expose directory assignments, which do not establish actual delivery. Fastmail, Gmail and Proton SCIM expose identity or settings inventory. Use `identities list` or `audit` for those settings. Doctor does not reinterpret Gmail filter conditions as unconditional forwarding. Selectors are never guessed. Mail service checks are independent of provider type.

### Interpretation

Doctor checks possible forwarding risks. SRS may rewrite an envelope sender, a preserved aligned DKIM signature may survive forwarding, and message modification may invalidate a signature. Only message evidence can establish actual SPF, DKIM, DMARC or ARC results. An active catch-all can make routing harder to understand. It does not establish lost bounces, delivery latency or spam placement.

DNS queries use dig and the configured resolver. A transient DNS failure yields unknown. SPF follows include and redirect on a possible nonmatching path, stopping at a terminal match. IP literals cost no DNS terms. The budget is shared across recursion. An unavoidable eleventh lookup fails, a conditional overrun warns. More than two empty results warn. Sender-dependent macros and ptr are unknown. This static walk cannot evaluate every sender or calculate a recipient's exact lookup count. See https://www.rfc-editor.org/rfc/rfc7208

DKIM checks RSA SubjectPublicKeyInfo structure and Ed25519 encoding and length. RSA keys below 1024 bits fail and keys below 2048 bits warn. It cannot confirm a published key signs outgoing messages. See https://www.rfc-editor.org/rfc/rfc8301

DMARC inspects a bounded parent walk and applies sp or p for existing subdomains. Monitoring-only and test policies warn. The report indicates aggregate and failure reporting configuration without exposing addresses. It does not check external report authorization, report receipt or nonexistent-domain behavior. See https://www.rfc-editor.org/rfc/rfc9989

## Optional IMAP and SMTP

Only configure services you operate or are authorized to check. A host entry opts in to connectivity and certificate checks. The defaults are implicit TLS on IMAP port 993 and SMTP submission port 465. STARTTLS and OAuth mail login are outside this implementation.

```toml
[health.domains."mail.example.org".imap]
host = "imap.example.org"
port = 993
authenticate = true
username_env = "WORK_IMAP_USER"
password_env = "WORK_IMAP_APP_PASSWORD"

[health.domains."mail.example.org".smtp]
host = "smtp.example.org"
port = 465

[health.api_expires_at]
# Optional Unix timestamp in seconds, keyed by provider account label.
work = 1893456000
```

To enable login, set authenticate and both environment references. Without login, omit all three. Use dedicated credentials. Both references support the credential helper mechanism in docs/auth.md. For a service helper, use provider `imap` or `smtp` and an exact base_url such as `imaps://imap.example.org:993` or `smtps://smtp.example.org:465`. Keep helper configuration outside Git. Never run credentialed checks on unreviewed settings. A changed hostname or variable reference can redirect a secret.

One run attempts each configured login at most once. Repeated runs still count toward provider lockouts. Avoid configuring the same login under different variable names and pause scheduled checks after a rejection. The checker never issues FETCH, SELECT, MAIL FROM, RCPT TO or DATA. Trust uses the Rustls public roots. Private certificate authorities require separate verification.

## Health history and alerts

Run the same command on a timer from a persistent, private configuration directory. Use separate schedules for DNS on a transactional domain and a login on a hosted workspace. Adjust names and declare active DKIM selectors. Configure IMAP as above and check for a pass before relying on alerts.

```sh
mailops doctor --domain tx.example.org --check dns.spf,dns.dkim,dns.dmarc --history
mailops doctor --domain work.example.org --check auth.imap,tls.imap --history
```

Plain doctor leaves no history. With `--history`, the first successful check establishes a baseline. The next run compares each account, domain and check to its last observation. The baseline advances automatically. Compare this with `mailops drift`, which checks remote inventory against declarations. A change between two healthy DNS policies merits review even when neither policy fails validation.

MailOps compares SHA-256 fingerprints of the resolved MX set, SPF records including visited includes and redirects, DMARC records along the policy walk and DKIM evidence described below. Answer order, TTLs, unrelated TXT at the SPF owner and address rotation are ignored. Formatting edits can trigger alerts. A scheduled poll cannot detect changes reversed between runs.

### Investigating DKIM changes

For a DNS-only check, save this example as mailops.toml in a private directory. Replace the reserved example domain and selector with ones you operate for live checks. The example uses a declared SES domain to establish scope. Neither command reads provider credentials. Both use dig on PATH.

```toml
version = 1
[providers.alerts]
type = "ses"
region = "us-west-2"
[[senders.alerts]]
kind = "domain"
domain = "alerts.example.org"
[health.domains."alerts.example.org"]
selectors = ["s1"]
```

```sh
mailops doctor --domain alerts.example.org --check dns.dkim --history --details
mailops doctor --domain alerts.example.org --check dns.dkim --history --json
```

These commands share a baseline. Each invocation samples DNS again and advances the baseline automatically. If the first command reports drift and the answer stays the same, the second command has no new drift to report. Inspect the saved run below for earlier transitions. Enabling `--notify` starts a separate baseline. Plain doctor without `--history` leaves no history.

One TXT answer section supplies both the ordered CNAME path and the published data. A change at any visible hop counts even when the final key and health are identical. A direct answer has an empty path. A resolver that hides aliases can mask delegation changes. Doctor cannot recover hidden hops. Owner case, final root dots, TTL, answer order and TXT chunk boundaries do not identify a rotation. Public key comparison uses the effective key type and decoded public bytes. Record comparison also covers tags and formatting under the existing TXT normalization.

A redacted local transition can look like this.

```text
  CHANGE alerts alerts.example.org dns.dkim  pass -> pass (DNS records changed)
          s1  delegation changed · public key unchanged
```

In JSON, `results[].selectors` gives current validation by selector. `--details` can also show the current final target. Local `history.events[].selectors` identifies the affected selectors and their comparisons. The optional `selector_validation` map on an event records other inconclusive or unhealthy selectors. History accepts up to 96 effective names per account and domain. Larger sets cause a local error and leave the baseline intact. The webhook keeps the aggregate `dns_changed` flag and status only for this change. Selector details, targets, records, keys and fingerprints stay out of the payload.

| Observation | Meaning |
| --- | --- |
| `delegation_changed` | A visible hop changed, including a switch between direct and delegated publication. |
| `key_changed` | Two comparable public keys differ. Both this and delegation drift can appear in one transition. |
| `record_changed` | TXT changed without a known key replacement. Review tags and validation, including revoked (empty p=), invalid or multiple records. |
| `selector_missing`, `selector_restored` | Publication disappeared or returned after a confirmed absence. Restoration starts fresh path and key comparisons. |
| `selector_set_changed` | The effective selector list changed. New names get a baseline and removed names drop out. Reordering has no effect. |

NXDOMAIN and a complete empty NOERROR answer indicate absence. A dangling NOERROR alias, conflicting targets, malformed reply, cycle, depth limit, server failure or timeout can leave the result unknown. Each selector keeps its last comparable observation across inconclusive runs. Other selectors can still report confirmed drift. Comparisons across gaps say nothing about continuous publication, intent, compromise or delivery. A passing change normally exits 4. Health and delivery errors retain precedence.

On upgrade, the first complete comparison uses the old resolved-data fingerprint. A difference is labeled `resolved_data_changed` without attributing it to a selector. An inconclusive run leaves that comparison pending. New path and key evidence starts silently. The old digest cannot reveal a previous target. Private history stores fingerprints in place of records, public bytes and DNS targets.

To enforce a specific delegation, list expected CNAME records in a file and run `mailops dns diff alerts.example.org --file dns.json` as described in [the operator guide](operations.md#dns). That literal comparison remains independent of the moving history baseline.

The latest observations and up to 30 runs of transition history live under .mailops/health/ in private directories (0700) and atomic files (0600). Runs are scoped by config filename, domain and provider filters, selected checks, automatic versus explicit selection and notification mode. Changing scope starts a separate baseline. Concurrent runs in one scope fail fast. Checks that disappear from the configuration drop out of the baseline. Keep this directory private and out of Git. Inspect recent events locally with the following command.

```sh
jq '.runs[] | select(.events | length > 0)' .mailops/health/*/history.json
```

### HTTPS webhook

Set MAILOPS_WEBHOOK_URL through the scheduler's secret store. Use an HTTPS endpoint that accepts arbitrary JSON POST requests, without URL userinfo or fragments. Add `--notify` to the scheduled command. There is no automatic notification without this flag. Both history and alerts require a config and an online run. Use a separate alert channel for the mailbox being checked.

```sh
mailops doctor --domain work.example.org --check auth.imap,tls.imap --history --notify --json
```

The first warning, failure or unknown triggers a notification. Later changes in status, including recovery and loss of coverage, and changes to DNS fingerprints also trigger notifications. Identical observations stay quiet. A skip means there was no measurement. Alerts report status transitions, so two different failures with the same status can look identical. Review the current doctor evidence locally to investigate.

The JSON report adds history.events for this run and notification when delivery was attempted. The webhook receives pending runs in order, with Unix timestamps in seconds. It discloses account labels, domain names, check IDs and outcomes. It excludes evidence, routes, DNS values, fingerprints and secrets even with `--details`.

```json
{"version":1,"runs":[{"timestamp":1798000000,"events":[{"account":"work","domain":"work.example.org","id":"auth.imap","previous":"pass","status":"fail","dns_changed":false}]}]}
```

MailOps saves pending events before POST and acknowledges only a 2xx response. Redirects are refused. Failed batches retry on the next matching scheduled run, including any intervening recovery. After an ambiguous timeout or crash a receiver may see duplicates. Changing the endpoint sends any pending events to the new destination. Pending runs take priority over routine history. If all 30 slots are pending and the receiver remains unavailable, recording stops with exit 1 until delivery succeeds. Monitor job failures independently so a broken webhook or stopped timer is visible.

## Automation

JSON includes results with stable id, category, name, description, account, optional domain, lowercase status, evidence, remediation and duration_ms. Summary counts use pass, warn, fail, skip and unknown. Skips mean the check was disabled, unsupported or inapplicable. Unknown means evidence was insufficient. Check the counts before assuming coverage. The original accounts, configuration, ok and writes fields remain available.

| Exit | Meaning |
| --- | --- |
| 0 | No failures or unknowns. Warnings are allowed unless strict. Skips are neutral. |
| 1 | Local file or I/O error. |
| 2 | Invalid CLI, configuration or filter. |
| 3 | API probe error, inconclusive check or pending webhook delivery. API and delivery errors take precedence. |
| 4 | DNS records changed with --history and no higher priority health or delivery error. |
| 5 | Health failure or a warning with --strict. Takes precedence over an unknown outside the API probe. |

Checks run sequentially to limit concurrent network activity. `--timeout` overrides timeout_seconds, default 30 seconds, range 1–300. The limit applies independently to each inventory discovery, DNS diagnostic, service handshake and authentication stage. Use a scheduler deadline for the entire run.

For example, schedule a credential-free DNS audit in a private cron job. Use absolute paths, install dig on PATH and arrange for your scheduler to alert on nonzero exits. Set the report directory to mode 0700.

```cron
17 6 * * * cd /srv/mailops && umask 077 && /usr/local/bin/mailops doctor --check dns --strict --json > /srv/mailops/.mailops/health-report.json
```

Use a separate trusted job for credentialed probes. A timer should never run apply automatically. For recurring alerts, add --history --notify as described above and keep the working directory persistent. Synthetic delivery and inbox inspection remain outside doctor.

### systemd user timer

For a DNS-only run, save the following as ~/.config/systemd/user/mailops-health.service. Adjust the working directory and executable path. This example assumes an installed build with the new doctor flags and dig on the user service PATH. It needs no provider key. The service creates a private runtime directory for the report. The report lasts until the next run or the user manager stops.

```ini
[Unit]
Description=Check declared mail DNS policies

[Service]
Type=oneshot
WorkingDirectory=%h/mailops-private
UMask=0077
RuntimeDirectory=mailops-health
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
StandardOutput=truncate:%t/mailops-health/report.json
ExecStart=%h/.cargo/bin/mailops doctor --check dns --strict --json
TimeoutStartSec=10min
```

Save the timer as ~/.config/systemd/user/mailops-health.timer.

```ini
[Unit]
Description=Run the MailOps DNS check daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
```

After reviewing the domains that will be queried, use `systemctl --user daemon-reload` and `systemctl --user enable --now mailops-health.timer`. Use `systemctl --user status mailops-health.service` to inspect the last exit status. The timer runs only while the user manager is active.

### Scheduled CI

On a trusted scheduled workflow for the private configuration repository, install a reviewed build with these doctor flags before checkout. Use read-only repository permissions. A DNS-only step can use the following shell commands. The runner needs dig. Keep the report outside the checkout and avoid printing its contents in CI logs.

```sh
umask 077
mailops doctor --check dns --strict --json > "$RUNNER_TEMP/health-report.json"
```

Keep offline `validate` on pull requests. The private starter pins the earlier published CLI for validation. Upgrade the pin to a release containing these diagnostics before adding a scheduled health job.

## Transactional domains and sender checks

Use `mailops doctor --list-checks --check sender` for the group. Sender inventories are read once per matching account. Declare domains or addresses in [[senders.ACCOUNT]] to include them in DNS-only and offline scopes. Online sender checks also discover remote subjects. Account labels and regions separate multiple observations of the same domain. Use --provider for one account and --domain for its domain and explicit addresses. Doctor hides address local parts by default. --details reveals them.

| Check | Evidence |
| --- | --- |
| sender.verification | SES verification and sending indicators or explicit Postmark confirmation. A Postmark domain lacks a general verification state. |
| sender.dkim | Provider signing status, reported weakness, key size, active and pending selectors. Historical verification warns even if current DNS passes. |
| sender.return_path | Custom MAIL FROM or Return-Path, verification and fallback. Defaults skip unless contradicted by an assertion. |
| sender.return_path_dns | Exact SES feedback MX or Postmark CNAME for a custom return path. Enable with this exact ID or an explicit health policy dns = true. |

Combine provider inventory and DNS explicitly for a live comparison.

```sh
mailops doctor --check sender.dkim,dns.dkim --domain alerts.example.org
mailops doctor --check sender.return_path,sender.return_path_dns
mailops doctor --check sender.verification --history --notify
```

DNS-only runs use the domain's health selectors plus the matching account's declared domain sender `dkim_selectors`. Health selectors apply across accounts using that domain. When doctor already loads a snapshot (for example with sender checks), it also merges the matching domain's active selector names for that account. It never enumerates arbitrary names or adds a request for rotation monitoring.

- SES domain DkimAttributes.Tokens supply the selector labels. The adapter also reads signing enabled, origin, replica parent region where available, current RSA size, signing hosted zone and status (success, pending, not started, failed, temporary failure or unknown). There is no separate pending selector or rotation flag. The hosted zone does not pin a DNS target.
- Postmark DKIMHost supplies the active label. DKIMPendingHost and DKIMUpdateStatus (Pending or Verified) describe possible rotation separately. DKIMVerified records previous verification, unverified or unknown, and WeakDKIM reports weakness. The adapter discards TXT values. Sender diagnostics show pending selectors. DNS does not query them unless independently configured or active.

Provider status and observed DNS can disagree. For a future comparison, keep configured names, provider candidates (including pending names) and observed paths distinct, and require an explicit choice before monitoring additional candidates.

An outbound-only domain skips ordinary MX unless expected_mx was declared. A custom return path is checked at its own DNS owner. Optional mail service checks still need a specific account. Never infer message authentication or delivery from these observations.

Missing declared senders, failed verification, disabled signing and confirmed assertion violations fail. Pending or unconfirmed state warns. Inconclusive data or transient API failures produce unknown. A provider access error exits 3 without marking identities missing. A complete SES read can exceed the default timeout. See docs/ses.md.

History and notifications use the existing opt-in flags and scheduler examples above. Sender events include provider, region and an opaque subject_id digest when applicable. sender_changed indicates a provider observation changed even if severity stayed the same. An inconclusive run retains the previous fingerprint. Neither raw provider data nor addresses are copied to the receiver. Digests of predictable addresses can be guessed. Protect reports, history and webhook destinations. See docs/transactional.md for the full workflow.
