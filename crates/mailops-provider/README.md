# mailops-provider

MailOps adapters, account resolution, credential helpers and HTTP transport. Call providers() for the capability matrix. Use resolve() for offline validation and client() only with trusted account settings. Remote writes require review and verification through the MailOps reconciliation workflow.

SimpleLogin and addy.io support selected mutations. The other adapters are experimental and read-only. Pin mailops-core to the same DateVer release.

Install the CLI with `cargo install mailops --locked`. For setup and limitations see https://github.com/ducks/mailops.
