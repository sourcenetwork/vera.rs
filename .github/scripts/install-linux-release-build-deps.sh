#!/usr/bin/env bash
set -euo pipefail

snapshot=${APT_SNAPSHOT:?missing APT_SNAPSHOT}
protobuf=${PROTOBUF_VERSION:?missing PROTOBUF_VERSION}
archive_dir=${APT_ARCHIVE_DIR:-/var/cache/apt/archives}
snapshot_root="https://snapshot.ubuntu.com/ubuntu/$snapshot/"
packages=(
    ca-certificates curl git python3 build-essential clang libclang-dev cmake pkg-config libssl-dev
    "protobuf-compiler=$protobuf" "libprotoc32t64=$protobuf"
    "libprotobuf32t64=$protobuf" "libprotobuf-lite32t64=$protobuf"
)
apt=(apt-get --snapshot "$snapshot" -o Acquire::Retries=3 -o "Dir::Cache::archives=$archive_dir")

export LC_ALL=C
"${apt[@]}" update
plan=$("${apt[@]}" -o Acquire::ForceHash=SHA256 --print-uris \
    install --no-install-recommends -y "${packages[@]}")

# The signed snapshot chooses versions and hashes. Only package file delivery
# can fall back to the live mirrors.
partial=$(mktemp -d "$archive_dir/release-download.XXXXXX")
trap 'rm -rf "$partial"' EXIT
verify_package() {
    local expected=$1 file=$2 size=$3
    [[ $(wc -c < "$file") -eq $size ]] &&
        printf '%s  %s\n' "$expected" "$file" | sha256sum --check --status
}

while read -r quoted name size hash extra; do
    [[ $quoted == \'* ]] || continue
    quote="'"
    uri=${quoted#"$quote"}
    uri=${uri%"$quote"}
    if [[ $quoted != *"'" || ! $name =~ ^[[:alnum:]_.+%~-]+\.deb$ ||
          ! $size =~ ^[0-9]+$ || ! $hash =~ ^SHA256:[[:xdigit:]]{64}$ || -n $extra ]]; then
        printf 'Invalid package in the signed snapshot plan: %s\n' "$quoted" >&2
        exit 1
    fi
    expected=${hash#SHA256:}
    if [[ -f $archive_dir/$name ]] && verify_package "$expected" "$archive_dir/$name" "$size"; then
        continue
    fi
    path=${uri#"$snapshot_root"}
    if [[ $path == "$uri" || $path != pool/*.deb || $path == *..* ]]; then
        printf 'Unexpected package location in the snapshot plan: %s\n' "$uri" >&2
        exit 1
    fi
    downloaded=
    for url in "https://archive.ubuntu.com/ubuntu/$path" "https://security.ubuntu.com/ubuntu/$path" "$uri"; do
        if curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 10 --max-time 120 --output "$partial/$name" "$url" &&
            verify_package "$expected" "$partial/$name" "$size"; then
            mv "$partial/$name" "$archive_dir/$name"
            downloaded=yes
            break
        fi
    done
    if [[ $downloaded != yes ]]; then
        printf 'Could not fetch the snapshot-authenticated package %s\n' "$name" >&2
        exit 1
    fi
done <<< "$plan"

"${apt[@]}" --no-download install --no-install-recommends -y "${packages[@]}"
