# mailops-core

Configuration, validation, provider contracts, deterministic plans and reconciliation for MailOps. The library has no dependency on provider implementations or an HTTP client.

Use Config::parse and Config::validate with a capability resolver. See the provider module for normalized inventory and the Provider and Writer traits. The plan function compares desired configuration, observed snapshots and explicit ownership.

Install the CLI with `cargo install mailops --locked`. Keep library dependencies pinned to the same DateVer release.

https://github.com/ducks/mailops
