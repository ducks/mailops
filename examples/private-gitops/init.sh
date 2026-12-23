#!/bin/sh
# Create a local repository without reading the operator's inventory or secrets.
set -eu
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: sh examples/private-gitops/init.sh NEW_DIRECTORY" >&2
    exit 2
fi
umask 077
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dest=$1
mkdir -- "$dest"
mkdir -p -- "$dest/.github/workflows"
cp -- "$src/gitignore" "$dest/.gitignore"
cp -- "$src/validate.yml" "$dest/.github/workflows/validate.yml"
cp -- "$src/README.md" "$dest/README.md"
cp -- "$src/../inspect.toml" "$dest/mailops.example.toml"
git -C "$dest" init -q -b main
echo "Created a local Git repository. Follow README.md inside it before committing."
