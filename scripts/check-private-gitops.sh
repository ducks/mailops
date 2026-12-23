#!/bin/sh
set -eu
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cli="$PWD/target/debug/mailops"
repo="$tmp/private inventory"
sh examples/private-gitops/init.sh "$repo"
if sh examples/private-gitops/init.sh "$repo" 2>/dev/null; then
    echo "Starter reused an existing directory" >&2
    exit 1
fi
cd "$repo"
test "$(git branch --show-current)" = main
test -z "$(git remote)"
cp mailops.example.toml mailops.toml
env -i "$cli" --config mailops.toml validate
env -i "$cli" config split --yes
env -i "$cli" --config mailops.toml validate
touch .env .env.local review.plan review.plan.json state.mailops-backup export.toml \
    mailops.d/.env.toml mailops.d/backup.plan .mailops/mailops.toml.json
git add .
git ls-files > "$tmp/files"
diff -u - "$tmp/files" <<'FILES'
.github/workflows/validate.yml
.gitignore
README.md
mailops.d/mail.example.org.toml
mailops.example.toml
mailops.toml
FILES
rm mailops.d/mail.example.org.toml
if env -i "$cli" --config mailops.toml validate 2>/dev/null; then
    echo "Validation accepted a missing include" >&2
    exit 1
else
    test "$?" = 2
fi
