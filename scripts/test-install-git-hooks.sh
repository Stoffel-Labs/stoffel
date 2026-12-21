#!/usr/bin/env bash
# STO-974: replacing tracked hooks must not replace the installed hook.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
git init -q "$tmp"
cd "$tmp"
mkdir .githooks
cp "$root/.githooks/pre-commit" .githooks/pre-commit
git config --local core.hooksPath .githooks
bash "$root/scripts/install-git-hooks.sh"
test -z "$(git config --local --get core.hooksPath || true)"
printf '#!/bin/sh\nexit 1\n' >.githooks/pre-commit
installed="$(git rev-parse --git-path hooks/pre-commit)"
test -x "$installed"
cmp "$root/.githooks/pre-commit" "$installed"
