.PHONY: help setup fmt format lint test check build demo doctor transactional-demo e2e e2e-live clean install package-check release-check release
help:
	@echo 'setup fmt lint test check build demo doctor transactional-demo e2e e2e-live clean install package-check release-check release'
setup:
	cargo fetch --locked
fmt format:
	cargo fmt --all
lint:
	cargo fmt --all -- --check
	cargo clippy --locked --offline --workspace --all-targets -- -D warnings
test:
	cargo test --locked --offline --workspace
check: lint test demo doctor
	sh scripts/check-private-gitops.sh
build:
	cargo build --release --locked --offline --workspace
transactional-demo:
	cargo run --locked --offline --quiet -- --config examples/transactional.toml validate
	cargo test --locked --offline --test workflow transactional::transactional_walkthrough -- --exact --nocapture
e2e:
	python3 scripts/local-mail.py
e2e-live:
	python3 -B -m unittest discover -s scripts -p test_live_dkim.py
	cargo build --locked --offline -p mailops --bin mailops
	python3 scripts/live_dkim.py
doctor:
	cargo run --locked --offline --quiet -- --config examples/transactional.toml validate
	cargo run --locked --offline --quiet -- --config examples/health.toml doctor --offline --check routing --details
demo:
	cargo run --locked --offline --quiet -- demo
	cargo run --locked --offline --quiet -- --config examples/inspect.toml validate
	cargo run --locked --offline --quiet -- dns records mail.example.org --file examples/dns.json
clean:
	cargo clean --target-dir target
install:
	cargo install --locked --path crates/mailops
package-check:
	sh scripts/check-packages.sh
release-check: check build
	target/release/mailops --version
	target/release/mailops --config examples/inspect.toml validate
release: release-check
	@test "$$(uname -s)" = Linux || { echo "Archive packaging requires Linux. Use make release-check on macOS." >&2; exit 1; }
	@set -eu; name=mailops-$$(target/release/mailops --version | cut -d' ' -f2)-$$(uname -m)-linux; \
	mkdir -p dist; test ! -e "dist/$$name.tar.gz"; \
	tar -czf "dist/$$name.tar.gz" README.md LICENSE CHANGELOG.md docs/*.md examples/inspect.toml examples/health.toml examples/transactional.toml examples/dns.json examples/validate.yml \
	    examples/private-gitops/README.md examples/private-gitops/gitignore \
	    examples/private-gitops/init.sh examples/private-gitops/validate.yml -C target/release mailops; \
	cd dist; sha256sum "$$name.tar.gz" > "$$name.tar.gz.sha256"; sha256sum -c "$$name.tar.gz.sha256"
