#!/usr/bin/env bash
set -euo pipefail
runner="$(cd "$(dirname "$0")" && pwd)/check-inventory.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
touch First.cfg Second.cfg
git add First.cfg Second.cfg
printf '%s\n' Second.cfg First.cfg >selected
bash "$runner" selected

reject() {
    if bash "$runner" selected >log 2>&1 || ! grep -Fq "$1" log; then
        cat log >&2
        echo "Expected inventory failure mentioning $1" >&2
        exit 1
    fi
}

echo First.cfg >>selected
reject 'Duplicate registration: First.cfg'
echo First.cfg >selected
reject Second.cfg
echo Second.cfg >>selected
rm Second.cfg
reject 'Missing configuration: Second.cfg'
