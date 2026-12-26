# Contributing

Use a current stable Rust toolchain (edition 2024 and std file locks), Make and a native linker or nix develop. Run make setup once to fetch locked dependencies, then make fmt, make check and make build. make clean removes target. make demo uses synthetic validation and DNS generation. No service, Docker, external DNS, account or credentials are needed for tests. The loopback fixtures require a sandbox permitting local TCP. No live mutation tests are shipped.

## Data flow

The mailops binary handles Clap arguments, tracing, private state, review and presentation. mailops-core defines the provider traits, normalized resources, config parser, planner and reconciliation checks. mailops-provider depends on core and implements the registry, credentials and all HTTP adapters. The CLI uses both libraries. See docs/plan.md for upstream evidence.

To add a provider, implement Provider with a stable full snapshot and explicit Native, ReadOnly, ExternalVerification or Unsupported flags. Keep HTTP types in the adapter. Add Writer only for supported operations, preflight account restrictions and independently verify ambiguous results. Extend the CLI resolver, client dispatch and import selection. Exercise unsupported capabilities, normalization, ownership, pagination, errors and idempotency with offline fixtures. Never guess unsupported endpoints.

Register adapters in crates/mailops-provider/src/lib.rs with an endpoint validator, default environment variable and import warning. The registry delegates all inspection paths, including optimized discovery. A read-only adapter can use an empty Writer implementation to refuse every operation. ReadOnly settings are assertions. Differences block apply even for managed resources. Unsupported settings fail validation and are omitted on import. Keep provider-specific limitations in the import warning and adapter documentation.

## Platform verification

On pushes and pull requests, the Linux x86-64 job checks Cargo packaging and builds the release archive. Separate native jobs run on Linux ARM64, Apple Silicon and Intel macOS. Each checks the Rust host triple, runs the offline test suite after dependency setup, builds an optimized CLI and runs it against the bundled example. A failure on one platform leaves the other jobs running.

To reproduce a native check, use stable Rust with rustfmt and Clippy, Git and Make. On macOS install the Xcode Command Line Tools. Run `make setup` then `make release-check`. The tests use temporary directories and loopback HTTP. Cross-target `cargo check` alone cannot test filesystem permissions, file locking or the executable on another operating system.

## Release

The three packages use the same DateVer YYYYMMDD.0.PATCH release. See docs/publishing.md for dependency pins, archive checks and crates.io publishing. make release-check runs checks, builds and probes the binary. make release produces a local Linux archive and SHA-256 checksum under dist and refuses an existing archive. Verify the checksum and extracted binary before distribution. Push and pull request CI only verify and upload build artifacts. The manual GitHub release workflow publishes the tested Linux archive and checksum from main. See docs/publishing.md for dispatch and verification. Keep the previous binary and a private state backup for rollback. Review remote operations separately before reverting desired configuration.

## Future work

Potential clients include Rust with HTMX and an MCP server. Future policies include disposable aliases, reverse aliases, expiry and declarative rules. Other candidates include DNS adapters, scheduled drift checks, encrypted state, multiple users and a native Rust forwarding service. A NixOS module could render the same versioned resources and reference runtime credentials outside the Nix store.

Postfix and custom forwarding adapters need independent capability reviews. A migration should stage the destination, independently verify mailboxes and routing, review differences, require separate DNS cutover approval and retain a rollback path. No universal migration is assumed.

## Transactional dependencies

The provider crate uses the official aws-sigv4, aws-credential-types, aws-runtime shared profile parser and aws-types environment abstractions. The two SES calls use the existing Reqwest and Rustls stack. We evaluated aws-sdk-sesv2 and aws-config. The default feature sets add another HTTPS client, SigV4a and credential integrations including STS and SSO. The narrower stack keeps endpoint choice and pacing explicit and limits credential discovery to local sources. Track the runtime profile parser API when upgrading AWS dependencies.

The locked AWS components require Rust 1.94.1 or newer. The lockfile grew from 212 to 243 packages. On the development Linux x86-64 host with Rust 1.100.1 the optimized executable grew from about 11.6 MB to 13.5 MB. The first optimized rebuild reused earlier dependencies and took about 46 seconds, so it is not a cold build comparison. No new service, native TLS library or AWS CLI is needed. Use existing CI for native Linux and macOS verification.
