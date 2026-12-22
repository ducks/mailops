# Publishing MailOps

Use current stable Cargo with workspace publishing support. All three crates share one DateVer release in YYYYMMDD.0.PATCH form. Increment PATCH for each release on the same day. Update the workspace version and the two exact dependency requirements in Cargo.toml together. Run `cargo check --offline` to refresh Cargo.lock after the change. Record the release in CHANGELOG.md. Cargo resolves the numbers using its usual compatibility rules, so exact pins keep sibling releases together.

## Verify locally

Start with a clean checkout. Fetch dependencies once with `make setup`. Run these checks before any publication.

```sh
make check
make package-check
nix flake check
cargo publish --workspace --locked --dry-run
```

The package check works offline. It verifies the archives in target/package, checks license and example files, and installs the CLI under a temporary root with both dependencies taken from extracted archives. It does not change your installed binary. Cargo's publish dry run contacts the registry without uploading. Review each archive with tar -tzf. Cargo manifests limit contents to Rust source, tests, synthetic fixtures, local READMEs, license and Cargo metadata. Never include personal inventories or credentials.

## First publication

Confirm package ownership or availability and review the exact Git commit and release version. An authorized maintainer can bootstrap the packages from a trusted checkout using Cargo credentials with appropriate publishing permissions and `cargo publish --workspace --locked`. This is a public, permanent operation. Cargo publishes mailops-core first, mailops-provider second and mailops last. If publication stops partway through, check the registry before publishing the remaining packages individually with `cargo publish --locked -p NAME` in dependency order. Never assume that a failed run rolled back earlier uploads.

## Subsequent releases

Configure a protected GitHub environment named crates-io with main as its deployment branch and required reviewers. Configure each package's trusted publisher on crates.io for ducks/mailops, workflow publish.yml and environment crates-io. No long-lived registry token is stored in GitHub. Run Publish crates manually from main and supply the exact DateVer version. The workflow verifies the version, tests, packages and performs a dry run before the environment approval and temporary token exchange. Ordinary pushes and pull requests never publish.

After release, test `cargo install mailops --locked --version VERSION` in a clean installation root. For a broken release, consider yanking the affected versions and publish corrected packages with a new DateVer. Existing lockfiles can continue using yanked versions.

- https://doc.rust-lang.org/cargo/reference/publishing.html
- https://github.com/rust-lang/crates-io-auth-action
