# MailOps

**Email as Code.** GitOps for your inbox.

Compare email identities and forwarding routes against version-controlled TOML. Inspect an account, audit its settings and review a plan before applying changes. MailOps runs on Linux and uses existing providers for delivery.

```sh
cargo install mailops --locked
mailops providers
```

For SimpleLogin, set SIMPLELOGIN_API_KEY through your secret manager. Start in a new private directory.

```sh
umask 077
mailops import --provider simplelogin
mailops validate
mailops audit
mailops plan
```

Import leaves existing resources unmanaged. Run `mailops manage hello@example.org` for an existing alias before editing it. Preview a local change with `mailops aliases disable hello@example.org --dry-run`. Omit `--dry-run` to update the owning TOML file offline. Review every action in a saved plan before approving it. Keep credentials, local state, plans and inventory private.

SimpleLogin and addy.io support selected changes. Cloudflare Email Routing, Stalwart, Fastmail, Google Workspace, Gmail, Microsoft 365, Proton SCIM, Amazon SES and Postmark provide experimental read-only inspection. Coverage varies by provider. The test suite uses synthetic data.

See https://github.com/ducks/mailops for provider setup, security, recovery and release notes.
