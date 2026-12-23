#!/usr/bin/env bash
set -euo pipefail

bundle=${1:?missing dependency bundle directory}
mkdir -p "$bundle/partial"

# APT authenticates the archive indexes and each selected package.
apt=(apt-get --snapshot "${APT_SNAPSHOT:?missing archive snapshot}" -o Acquire::Retries=3)
"${apt[@]}" -o APT::Update::Error-Mode=any update
"${apt[@]}" -o "Dir::Cache::archives=$bundle" \
    --download-only --no-install-recommends -y install \
    ca-certificates curl git python3 build-essential clang libclang-dev cmake pkg-config \
    "protobuf-compiler=${PROTOBUF_VERSION:?missing Protobuf version}" "libprotoc32t64=$PROTOBUF_VERSION" \
    "libprotobuf32t64=$PROTOBUF_VERSION" "libprotobuf-lite32t64=$PROTOBUF_VERSION"

cd "$bundle"
export LC_ALL=C
LC_ALL=C sha256sum ./*.deb > SHA256SUMS
