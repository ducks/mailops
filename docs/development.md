# Contributing

Use a current stable Rust toolchain (edition 2024 and std file locks), Make and a Linux linker or nix develop. Run make setup once to fetch locked dependencies, then make fmt, make check and make build. make clean removes target. make demo uses synthetic validation and DNS generation. No service, Docker, external DNS, account or credentials are needed for tests. The loopback fixtures require a sandbox permitting local TCP. No live mutation tests are shipped.

## Data flow

mailops-cli handles Clap arguments, tracing, safe local persistence, review and presentation. mailops-core parses and validates TOML, imports snapshots, compares ownership, builds deterministic plans and checks operation postconditions. mailops-provider defines capabilities, normalized identifiers, snapshots and write actions. mailops-simplelogin implements these interfaces using Tokio, Reqwest and Rustls. The CLI selects account implementations. See docs/plan.md for upstream evidence.

To add a provider, implement Provider with a stable full snapshot and explicit Native, ReadOnly, ExternalVerification or Unsupported flags. Keep HTTP types in the adapter. Add Writer only for supported operations, preflight account restrictions and independently verify ambiguous results. Extend the CLI resolver, client dispatch and import selection. Exercise unsupported capabilities, normalization, ownership, pagination, errors and idempotency with offline fixtures. Never guess unsupported endpoints.

## Release

The workspace uses YYYYMMDD.0.PATCH versions. Update Cargo.toml, refresh Cargo.lock and record reviewed changes in CHANGELOG.md. make release-check runs checks, builds and probes the binary. make release produces a local Linux archive and SHA-256 checksum under dist and refuses an existing archive. Verify the checksum and extracted binary before distribution. CI uploads artifacts without publishing or tagging. Keep the previous binary and a private state backup for rollback. Review remote operations separately before reverting desired configuration.

## Future work

Potential clients include Rust with HTMX and an MCP server. Future policies include disposable aliases, reverse aliases, expiry and declarative rules. Other candidates include DNS adapters, scheduled drift checks, encrypted state, multiple users and a native Rust forwarding service. A NixOS module could render the same versioned resources and reference runtime credentials outside the Nix store.

Stalwart, Postfix, AnonAddy, Cloudflare Email Routing and custom forwarding adapters need independent capability reviews. A migration should stage the destination, independently verify mailboxes and routing, review differences, require separate DNS cutover approval and retain a rollback path. No universal migration is assumed.

Register adapters in crates/mailops-backends/src/lib.rs with an endpoint validator, default environment variable and import warning. The registry delegates all inspection paths, including optimized discovery. A read-only adapter can use an empty Writer implementation to refuse every operation. ReadOnly settings are assertions. Differences block apply even for managed resources. Unsupported settings fail validation and are omitted on import. Keep provider-specific limitations in the import warning and adapter documentation.
