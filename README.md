# MailOps

**Email as Code.** GitOps for your inbox.

Inspect, audit and manage email infrastructure across providers with version-controlled TOML. Compare inbound routing, hosted accounts and transactional sender identities with provider inventory. Review changes before applying them. MailOps runs no SMTP or IMAP server, spam filter or delivery engine.

MailOps is a Linux CLI with experimental macOS builds. The automated suite uses synthetic accounts and HTTP fixtures. You can inspect a real account without changing delivery.

![Offline MailOps demo importing one synthetic alias, reviewing its route, verifying a simulated apply and detecting drift](docs/demo.gif)

**Start with docs/quickstart.md** to install MailOps, change one SimpleLogin note and verify zero drift. Try `mailops demo` without an account.

## Provider maturity

All adapters have offline fixture tests. Live evidence below describes specific checks performed on a real account. It does not establish that every endpoint, subscription or self-hosted version works. Treat fixture-only support as experimental. Review the first import against your dashboard.

| Provider type | Default credential variable | Supported workflow | Setup | Live evidence |
| --- | --- | --- | --- | --- |
| ses | AWS environment or named profile, explicit region | Amazon SES v2 domain and email senders, DKIM and MAIL FROM | docs/ses.md | Experimental, fixture only |
| postmark | `POSTMARK_ACCOUNT_TOKEN` | Account domains, sender signatures, historical DKIM and Return-Path | docs/postmark.md | Experimental, fixture only |
| simplelogin | `SIMPLELOGIN_API_KEY` | Import, inspect, manage existing aliases, create supported aliases, update domain routing | docs/operations.md | Import, description edit, drift and restoration |
| addyio | `ADDYIO_API_KEY` | Import explicit routes, edit managed alias descriptions, recipients and active state | docs/addyio.md | Fixture only |
| cloudflare | `CLOUDFLARE_API_TOKEN` | Inspect, import and check drift for direct Email Routing forwards | docs/cloudflare.md | Fixture only |
| stalwart | `STALWART_API_TOKEN` | Inspect, import and check drift for user aliases via JMAP | docs/stalwart.md | Fixture only |
| fastmail | `FASTMAIL_API_TOKEN` | Read-only Masked Email identities and lifecycle state | docs/identities.md | Fixture only |
| google-workspace | `GOOGLE_WORKSPACE_ACCESS_TOKEN` | Read-only directory users, status and assigned aliases | docs/identities.md | Fixture only |
| gmail | `GMAIL_ACCESS_TOKEN` | Read-only send-as and forwarding settings | docs/identities.md | Fixture only |
| microsoft365 | `MICROSOFT365_ACCESS_TOKEN` | Read-only Graph users and SMTP assignments | docs/identities.md | Fixture only |
| proton | `PROTON_SCIM_TOKEN` | Read-only organization SCIM users | docs/identities.md | Fixture only |

Tried an adapter? Share a **Provider compatibility report** at https://github.com/ducks/mailops/issues/new/choose even if you only tested read access. Use **Provider request** for a missing integration or capability. Keep account details private.

Run `mailops providers --json` for the installed capability matrix. See docs/auth.md for OAuth and local credential helpers. Read-only differences block apply.

See CONTRIBUTING.md for the contribution workflow and docs/agents.md for an offline walkthrough and a map of the code.

## Transactional email

MailOps 20261227.0.0 and later can inspect SES and Postmark alongside a hosted workspace. Each sender assertion belongs to one account. A mismatch blocks apply without authorizing any sender changes. Provider verification and current DNS observations are reported separately.

```sh
mailops senders list --provider ses --region us-west-2
mailops import --provider postmark
mailops senders list --json
mailops drift
mailops doctor --check sender.dkim,dns.dkim
```

From the checkout run `make transactional-demo` for an offline walkthrough. See examples/transactional.toml and docs/transactional.md for multiple accounts, import filters, DNS checks and alerts.

## Install

The CLI package and binary are both named `mailops`. Install it from crates.io with `cargo install mailops --locked`. The other packages are `mailops-core` for configuration, planning and provider contracts and `mailops-provider` for all adapters. The three share a DateVer release. See docs/publishing.md.

From this checkout, use current stable Rust, Git, a native linker and Make. CI targets Linux x86-64 and ARM64, plus Apple Silicon and Intel macOS. GitHub release archives target Linux x86-64. See docs/development.md for native verification.

```sh
make setup
make check
make install
mailops --help
```

Or use Nix with flakes enabled. Run `nix run . -- providers`, `nix develop`, `nix build` or `nix flake check`. Linux x86-64 and ARM64 outputs are defined. No NixOS installation is required. DNS queries use dig.

For an offline tour after dependency setup, run `make demo`. The example uses reserved domains. `cargo test --locked --offline --test workflow` rehearses provider operations on loopback.

## Try it offline

Run `mailops demo` from any directory. It imports a synthetic account into memory, manages one address, changes its routing, verifies the simulated update and detects an external change. No credentials, network or files are used. Add `--json` to inspect the actions. After configuring an account, use `mailops doctor --offline` to check the file or `mailops doctor` to probe read access.

## Check infrastructure health

- `plan` previews changes and conflicts.
- `drift` detects differences between declared configuration and provider inventory.
- `doctor` checks operational health, including risks that match your configuration.

```sh
mailops doctor --list-checks
mailops doctor --offline --check routing
mailops doctor --domain mail.example.org --check dns
mailops doctor --provider simplelogin --check auth.api
mailops doctor --strict --output json
```

Doctor uses read-only discovery and never applies a plan. DNS checks use dig and require explicit selection or health settings. Optional IMAP and SMTP checks use implicit TLS and require separate login configuration. Cross-domain forwarding can warrant review even when it works correctly. A warning cannot establish a message authentication or delivery failure.

Use `mailops doctor --check dns.spf,dns.dkim,dns.dmarc --history` on a timer to flag DNS changes even when records still pass. Starting with 20261227.0.0, add `--details` to distinguish DKIM delegation changes from public key changes per selector. For configured workspaces, `mailops doctor --check auth.imap --history --notify` reports login failures and recoveries to an HTTPS webhook supplied through MAILOPS_WEBHOOK_URL. Keep .mailops/ private and persistent between runs.

Try `make doctor` offline. See docs/health.md for policy overrides, provider coverage, privacy, scheduling and exit codes. The expanded checks require MailOps 20261223.0.1 or later.

## Import a SimpleLogin account

In SimpleLogin settings, generate a dedicated API key. Supply it through your secret manager as SIMPLELOGIN_API_KEY. See https://simplelogin.io/docs/ and docs/plan.md for API details. Run the following in an empty private directory.

```sh
umask 077
mailops import --provider simplelogin
mailops validate
mailops plan
```

Import reads aliases in one CSV export when available. Run `mailops drift` for a quick read-only comparison. For large inventories with a few managed aliases, plans use the export plus direct checks of managed IDs.

Review mailops.toml, including notes, before placing it in private Git. For filtered discovery, repeat `--domain mail.example.org` or `--alias hello@mail.example.org`. Filters form a union. Use `--base-url https://aliases.example.org` for self-hosting or `--api-key-env WORK_KEY` to name a different environment variable. Import refuses existing files. Use `--config other.toml` for a separate export. Use `mailops init` to start with an empty SimpleLogin configuration. For other providers, follow the setup guide in the table above. Cloudflare, Stalwart and Proton SCIM require `--base-url` on import.

## Start a private GitOps repository

From the MailOps source tree or extracted release archive, run the following with a new path outside this checkout.

```sh
sh examples/private-gitops/init.sh "$HOME/mailops-private-repo"
```

The starter creates a local Git repository with a sample configuration, restrictive ignore rules and a GitHub Actions validation workflow. It leaves the remote and first commit to you. Follow README.md in the new repository to import an account or bring an existing configuration. The workflow needs no provider credentials and never applies changes.

## Organize large configurations

Preview `mailops config split` and run `mailops config split --yes` to move each domain and its aliases into a separate TOML file under mailops.d/. The original root is backed up privately. The root filename and state bindings stay the same. Use the same commands as before. See docs/operations.md for include rules and recovery.

## Check recent SimpleLogin alias activity

Run `mailops aliases list --least-recent` to compare retained events. SimpleLogin normally clears events after 14 days, so the longest-unused alias may be unknown. Add `--limit 5` for five per group or `--json` for scripts. This lookup is read-only.

## Change one alias

Follow docs/quickstart.md to manage an existing alias, preview a local description edit, approve the saved plan and verify the result. To stop forwarding, use `mailops aliases disable hello@mail.example.org` and review and apply a new plan.

## Edit aliases offline

Use `mailops aliases add`, `enable`, `disable`, `describe`, `route` or `remove` to edit the TOML file that declares the domain. All six accept `--dry-run` and `--json`. They leave provider data and ownership untouched. **Remove only drops the declaration.** See docs/operations.md for routing, creation and ownership examples.

## Manage aliases in bulk

Preview `mailops manage --domain mail.example.org` or `mailops manage --pattern 'shop-*@mail.example.org'`. Use `--all` for all declared aliases or repeat `--alias` for exact addresses. Add `--yes` to commit the current selection. The same selectors work with `unmanage`. Bulk operations keep domain ownership separate. See docs/operations.md for details.

## Stop managing a resource

```sh
mailops unmanage hello@mail.example.org
```

This releases the local ID offline. The alias, routing, TOML and journal stay intact. Remove its declaration too if you want MailOps to stop comparing it. Use a domain name in place of the address to manage or unmanage the domain independently of its aliases. Generate a fresh plan after ownership changes.

Use `mailops aliases list`, `mailops domains list`, `mailops mailboxes list`, `mailops providers` or `mailops status` for inspection. Add `--json` for scripts. See docs/operations.md for configuration, GitOps, safety, DNS and recovery. See docs/development.md for architecture, tests, release and future directions.

## Audit a provider account

Run `mailops audit` for counts across all visible resources, including aliases outside the desired configuration. Use `--details` for addresses or `--json` for machine-readable findings. Keep detailed reports private. The audit reads provider inventory without touching ownership or the journal. Findings are advisory and exit successfully. Use `drift` for a CI gate.

SimpleLogin uses bulk discovery. Add `--activity-days 7` for a separate paginated lookup. Missing history means last use is unknown. Events normally expire after 14 days. An empty explicit route may inherit defaults. Unknown verification includes providers that cannot report verification.

Private vulnerability reports go to https://github.com/ducks/mailops/security/advisories/new (see SECURITY.md). Keep live account details out of public issues.

## Shell completion

Run `mailops completions nushell | save -f mailops.nu` in Nushell. Then run `source mailops.nu` as a separate command. For persistent completion, keep the generated file beside config.nu and source it there. Regenerate after upgrades.

For Bash, run `source <(mailops completions bash)`. For Zsh, write `mailops completions zsh` output to a file named _mailops on fpath before compinit. For Fish, run `mailops completions fish | source`. For PowerShell, save `mailops completions powershell` to mailops.ps1 and dot-source the reviewed file. Generation is offline and reads no configuration.
