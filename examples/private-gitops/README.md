# Private email configuration

This directory is a local Git repository. No remote has been created. Keep the repository, CI logs and pull requests private. Addresses, destinations and descriptions persist in Git history.

## Start with one configuration

Install MailOps with `cargo install mailops --locked`. Choose one of the following before your first commit.

- **Try the synthetic example.** Run `cp mailops.example.toml mailops.toml` and `mailops validate`. Use `mailops demo` to simulate remote operations. Keep real credentials out of this exercise.
- **Import a real account.** Supply SIMPLELOGIN_API_KEY through your secret manager. Run `mailops import --provider simplelogin` in this directory, then `mailops validate` and `mailops plan`. Review import warnings and investigate any changes or conflicts. Import requires an unused output filename.
- **Bring an existing configuration.** Copy the reviewed mailops.toml and any included domain files. Keep the original state safe. A new checkout has no ownership history. Restore a trusted state backup before managing existing resources from a new location.

## Review before sharing

```sh
mailops validate
git add .gitignore .github/workflows/validate.yml README.md mailops.example.toml mailops.toml
git diff --cached
```

For split configurations, also stage the specific files referenced by the root, then review the staged diff again. The ignore rules allow TOML files directly under mailops.d/. Keep exports and backups outside that directory. For custom include paths, update .gitignore deliberately. Never force-add secrets, .mailops/, plans or backups.

Once satisfied, commit locally. Create an empty **private** remote, verify its visibility and access list, then push. Require review and the validate check on main. Keep production credentials out of repository secrets and CI. The workflow installs a pinned CLI from crates.io and validates the root and includes offline. Review changes to the workflow and version pin.

## Reconcile after review

1. Propose edits on a branch. Use `mailops aliases describe hello@mail.example.org "New inquiries" --dry-run` to preview a local edit. Substitute an existing address and omit --dry-run to write it.
2. Review provider URLs, credential variable names, ownership intent and routing before merging. Never run credentialed commands on an untrusted branch.
3. On one trusted checkout of approved main, retain .mailops/ between runs. For an existing alias you intend to change, run `mailops manage hello@mail.example.org` once after verifying the address. Back up state privately.
4. Run `mailops plan --out review.plan` with a fresh filename. Inspect every action and resolve conflicts. Only after approval run `mailops apply review.plan --yes`. Verify with `mailops drift` and `mailops plan`. If a write is uncertain, check `mailops status` before retrying.

A merge never applies changes. Reverting Git history also requires a new reviewed plan to change live settings.
