# Getting started with MailOps development

MailOps manages email identities through existing providers. The normal development loop runs locally without an email account or API key.

## First five minutes

From the repository root, use a current stable Rust toolchain, Make and a Linux linker, or enter `nix develop`. Fetch the locked dependencies once with `make setup`. After that, the following commands run offline.

```sh
make demo
cargo run --locked --offline -- providers --json
cargo test --locked --offline --test workflow description_edit_sends_only_note_and_converges
make check
```

The demo validates examples/inspect.toml and renders synthetic DNS records. The focused test starts a loopback server and runs the CLI in a temporary directory. It checks that apply without approval fails, an approved description edit sends one PATCH containing only the note, and drift clears. The workflow tests need permission to bind a local TCP port. For a recorded walkthrough, run `asciinema play docs/demo.cast` if asciinema is installed. Regenerate the README animation and cast from the actual offline command with `python3 scripts/record-demo.py` using Pillow and Noto Sans Mono. The recording script only runs `mailops demo`.

## Trace one change

Start in crates/mailops/tests/workflow.rs and follow the description edit through these files.

| File | Responsibility |
| --- | --- |
| crates/mailops/src/main.rs | Parse commands, resolve accounts, load configuration and present results |
| crates/mailops/src/alias.rs and config.rs | Edit local alias declarations and verify the combined configuration before replacing the owning file |
| crates/mailops-core/src/lib.rs | Parse strict versioned TOML and validate references and capabilities |
| crates/mailops-core/src/provider/mod.rs | Define normalized snapshots, capabilities, actions and provider traits |
| crates/mailops-provider/src/ | Registry, credential helpers, bearer transport and all provider adapters |
| crates/mailops-provider/src/simplelogin/mod.rs | Authenticate, paginate and normalize remote responses |
| crates/mailops-core/src/import.rs | Convert inventory into declarations without claiming ownership |
| crates/mailops-core/src/plan.rs | Compare desired configuration, observed inventory and managed IDs |
| crates/mailops/src/apply.rs and storage.rs | Verify approval, lock state and persist the operation journal |
| crates/mailops-core/src/reconcile.rs | Check the account before and after each mutation |
| crates/mailops-provider/src/simplelogin/write.rs | Translate a reviewed action into a provider request |

crates/mailops/tests/providers/inspection.rs exercises read-only adapters through HTTP, CLI import, identity listing, audit and drift. Keep sending identities and account status separate from inbound routing. Check docs/identities.md for coverage.

## Diagnostics

Run `make doctor` to inspect the synthetic config offline. The check catalog, policies, findings and routing graph live in crates/mailops-core/src/health/. The root Document preserves health across edits while planning consumes only the resolved Config. The doctor runner in crates/mailops/src/doctor.rs schedules inventory, DNS and mail checks. DNS tests inject a Resolver. Service tests use in-memory TLS and scripted exchanges. CLI tests in crates/mailops/tests/diagnostics/health.rs verify filtering, redaction, timeouts and read-only requests. Never use the operator inventory as a test fixture.

### Local SMTP and DKIM integration test

Run `make e2e` from the repository root after dependency setup. It needs Python 3.9+, OpenSSL, Mailpit, dnsmasq and dig on PATH. The test uses ephemeral loopback ports and runs without root. If only Mailpit is missing, this command supplies the version tested with the repository's pinned nixpkgs.

```sh
nix --extra-experimental-features 'nix-command flakes' shell github:NixOS/nixpkgs/9fbb54b33e91ee4ca368e35a78e0613c720600b3#mailpit -c make e2e
```

The regular CLI must reject the temporary server certificate and leave no history. Then a Rust test executable trusts just that certificate and runs doctor in a fresh process for every observation. It rotates a synthetic SMTP password, checks rejection and recovery, stops and restarts Mailpit, and verifies that the inbox stays empty. Two expected SMTP 535 responses appear in the server log.

The same history scope tracks a delegation move followed by a public key replacement. A wrapper directs real dig queries to a private dnsmasq process with no upstream resolver. The test changes only disposable local records, checks that each change appears once, and removes its temporary files and servers on exit. It exercises published DNS evidence and SMTP authentication independently. It does not sign or deliver messages.

This target runs separately from `make check` so the standard suite needs no server binaries. The ignored `doctor::local_mail_probe` test is its driver.

### Opt-in public DNS test

**This writes real DNS records.** Run only with explicit permission for the chosen lab. The live target is separate from `make check` and `make e2e`. To exercise its ownership and cleanup safeguards without any network access, run `python3 -B -m unittest discover -s scripts -p test_live_dkim.py`.

Use a Name.com zone you control with an empty `mailops-lab` subtree, no apex wildcard and at most 97 records. Supply the full lab name, replacing the reserved example. Install Python 3.10+, OpenSSL with Ed25519, dig with DNS-over-HTTPS, Nushell and the Name.com CLI checkout at `~/dev/namecom-cli`. Configure production Name.com credentials outside this checkout. Run from a trusted checkout after `make setup`.

```sh
make e2e-live LAB=mailops-lab.example.org
```

The script reads the zone and creates two temporary TXT records and a selector CNAME under a random child of the lab. It replaces its own records by deletion and creation. The public keys are disposable. No messages, provider sender requests or webhooks are sent. The script tests delegation drift, key replacement, revocation, absence, restoration and quiet repeats in the actual CLI. It queries Google, Cloudflare, Quad9 and AdGuard over HTTPS and directs dig to a resolver showing the expected response before advancing history. This samples public visibility at individual resolvers. Cached data can persist elsewhere. Allow up to 12 minutes per transition.

The script prints a private temporary directory. It records mutation intent and confirmed record IDs in records.json, verifies each write, and checks that the original zone is intact after cleanup. Avoid concurrent edits. On failure or interruption inspect that file and re-read Name.com before intervening. An uncertain create may have succeeded. Never delete by name alone or assume a record with a changed value still belongs to the test. Successful runs remove their temporary directory. A forced kill may require manual cleanup.

## What to preserve

- Import and planning are read-only against providers. Import leaves existing resources unmanaged. Removing a declaration never authorizes deletion. Preserve dynamically created aliases.
- Validate references within an account. Reject unsupported settings. Keep wire formats inside adapters and verify new endpoints against upstream source. See docs/plan.md for existing evidence.
- Plans must be deterministic. Refuse stale plans and identity conflicts. The saved file and explicit approval cover the entire plan. Keep normal reruns free of redundant writes.
- Persist intent before dispatch. A lost response can mean the provider completed the operation. Re-read before deciding what happened, especially for toggles. Preserve uncertainty across restarts. See docs/operations.md for recovery.
- Treat URLs and environment-variable references in configuration as trusted inputs. Never load real keys for an untrusted checkout. Avoid logging response bodies, authentication headers, activity or contact data.

## Verify a patch

Use `cargo test --locked --offline -p mailops-core` for planning changes. Add CLI and HTTP regression cases to crates/mailops/tests/workflow.rs for provider behavior. Exercise both success and failure, check the requests actually sent and verify the next plan. Use fictitious addresses under reserved example domains.

Run `make fmt` after editing Rust, then `make check` for formatting, Clippy, tests and the demo. Run `make package-check` and `nix flake check` for packaging changes. See docs/publishing.md for the release process. Review `git diff --cached --check` and staged paths before committing. Keep README.md and docs/operations.md aligned with CLI behavior. See docs/development.md for release preparation and provider extension guidance.

## Transactional inspection

Start with `make transactional-demo`. The workflow test in crates/mailops/tests/providers/transactional.rs exercises import, comparison and recovery through the actual CLI. Keep the fixture-transport feature confined to the CLI dev-dependency. It accepts only numeric loopback ports and synthetic credentials. Never redirect a real account for testing. The normal CLI accepts no custom SES or Postmark endpoint.

Sender subjects, differences and imported assertions live in mailops-core/src/sender.rs under crates/. SES and Postmark wire formats stay in mailops-provider/src/ses.rs and postmark.rs. The shared transactional transport retries only explicitly allowlisted reads. Review docs/ses.md before changing request pacing. Doctor consumes the normalized evidence and keys history by provider, region, account, domain, subject digest and check. Keep raw addresses and evidence out of webhooks.
