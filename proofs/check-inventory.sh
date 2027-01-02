#!/usr/bin/env bash
# Run from the model directory with one expanded configuration path per line.
set -euo pipefail
export LC_ALL=C
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git ls-files -- '*.cfg' | sort >"$tmp/tracked"
sort "$1" >"$tmp/selected"
uniq -d "$tmp/selected" >"$tmp/duplicates"
status=0
if [[ -s "$tmp/duplicates" ]]; then
    sed 's/^/Duplicate registration: /' "$tmp/duplicates" >&2
    status=1
fi
while IFS= read -r path; do
    if [[ ! -f "$path" ]]; then
        echo "Missing configuration: $path" >&2
        status=1
    fi
done <"$tmp/selected"
diff -u "$tmp/tracked" "$tmp/selected" || status=1
exit "$status"
