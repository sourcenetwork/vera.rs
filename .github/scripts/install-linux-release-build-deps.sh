#!/usr/bin/env bash
set -euo pipefail
cd "${1:?missing dependency bundle directory}"

export LC_ALL=C
sha256sum --check --strict SHA256SUMS
diff -u <(cut -d ' ' -f 3- SHA256SUMS | sort) <(printf '%s\n' ./*.deb | sort)
printf 'RELEASE_BUILD_DEPS_SHA256=%s\n' "$(sha256sum SHA256SUMS | cut -d ' ' -f 1)" >> "${GITHUB_ENV:?missing GITHUB_ENV}"
# APT still needs to stage local archives. With no package sources configured,
# it can acquire packages only from the verified files supplied below.
apt-get -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
    --no-install-recommends -y install "$PWD"/*.deb
for package in protobuf-compiler libprotoc32t64 libprotobuf32t64 libprotobuf-lite32t64; do
    version=$(dpkg-query -W -f='${Version}' "$package")
    if [[ $version != "${PROTOBUF_VERSION:?missing Protobuf version}" ]]; then
        echo "$package: expected $PROTOBUF_VERSION, installed $version" >&2
        exit 1
    fi
done
