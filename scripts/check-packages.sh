#!/bin/sh
# Verify Cargo's normalized manifests, archive contents and a fresh installation.
set -eu
export CARGO_TARGET_DIR="$PWD/target"
version=$(cargo run --locked --offline --quiet -p mailops -- --version)
version=${version#mailops }
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]{8}\.0\.[0-9]+$'; then
    echo "Expected DateVer YYYYMMDD.0.PATCH" >&2
    exit 1
fi

cargo package --workspace --locked --offline
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for name in mailops-core mailops-provider mailops; do
    package="$name-$version"
    archive="$CARGO_TARGET_DIR/package/$package.crate"
    tar -tzf "$archive" > "$tmp/contents"
    while IFS= read -r entry; do
        case "${entry#"$package/"}" in
            Cargo.toml|Cargo.toml.orig|Cargo.lock|.cargo_vcs_info.json|README.md|LICENSE|src/*.rs|tests/*.rs|tests/inspect.toml|fixtures/inspect.toml) ;;
            *) echo "Unexpected archive entry $entry" >&2; exit 1 ;;
        esac
    done < "$tmp/contents"
    tar -xzf "$archive" -C "$tmp"
    cmp LICENSE "$tmp/$package/LICENSE"
    cmp "crates/$name/README.md" "$tmp/$package/README.md"
done
cmp examples/inspect.toml "$tmp/mailops-core-$version/fixtures/inspect.toml"
cmp examples/inspect.toml "$tmp/mailops-$version/tests/inspect.toml"

# Resolve unpublished siblings from the archives, never from workspace sources.
cd "$tmp"
cargo install --locked --offline --debug --root "$tmp/install" --path "mailops-$version" \
    --config "patch.crates-io.mailops-core.path=\"$tmp/mailops-core-$version\"" \
    --config "patch.crates-io.mailops-provider.path=\"$tmp/mailops-provider-$version\""
test "$(install/bin/mailops --version)" = "mailops $version"
install/bin/mailops --config "mailops-$version/tests/inspect.toml" validate
install/bin/mailops providers --json >/dev/null
