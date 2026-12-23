# Contributing to MailOps

Start with a small, reproducible use case. Explain what you expected, what happened and which provider capability is involved. Use example.org addresses, synthetic API responses and placeholder tokens. For suspected vulnerabilities, follow SECURITY.md.

## Choose an issue form

Open https://github.com/ducks/mailops/issues/new/choose and pick the closest match.

- **Bug report** for unexpected behavior you can reproduce with a synthetic example.
- **Provider request** for a new integration or missing capability. Describe the first operation you need and link public API documentation if available.
- **Provider compatibility report** for results from an existing adapter. Successful read-only checks count. Distinguish hosted, self-hosted and simulated results. There is no need to change live routing to submit a report.
- **Feature request** for general CLI, workflow and documentation improvements.

All four forms are public. Summarize results in your own words. Keep screenshots, raw output, credentials and real account details private.

## Local development

1. Install stable Rust, Make and a Linux linker, or enter `nix develop`. Run `make setup` once to fetch locked dependencies.
2. Create a focused branch. Run `cargo run --locked --offline -- demo` to see the workflow without credentials.
3. Add a regression test, then implement the change. The code map and focused test commands are in docs/agents.md.
4. Run `make fmt` and `make check`. Tests use loopback HTTP and require no live account. For packaging changes, also run `make package-check` and `nix flake check` on the committed tree.
5. Check `git diff --cached --check` and every staged path. Keep each commit focused. Explain user-visible changes, compatibility risks and verification in the pull request. Maintainers merge with `git merge --no-ff`.

## Adding an adapter

- Link official API documentation or upstream source. Document required permissions, pagination, rate limits, stable identifiers and any plan restrictions.
- Start with inspection. Normalize only fields the provider exposes. Distinguish outbound identities, forwarding aliases and user provisioning. Mark unsupported and read-only behavior explicitly.
- Add offline HTTP fixtures covering redaction, failed authentication, incomplete inventory, import round trips and drift. Check that import and plan send no mutations.
- Before adding writes, cover explicit ownership, stale plans, read-back, ambiguous results and safe retries. Never delete resources implicitly. Explain how a user can recover after interruption.
- Update the README maturity table and operator guide. Live testing is optional. Never publish an actual user's addresses, token, plan, inventory or journal.

Keep real configuration outside this checkout. Never run untrusted pull requests with production credentials. Release instructions are in docs/publishing.md.
