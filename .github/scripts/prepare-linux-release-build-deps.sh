#!/usr/bin/env bash
set -euo pipefail

bundle=${1:?missing dependency bundle directory}
mkdir -p "$bundle/partial"

# APT authenticates the archive indexes and each selected package.
apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update
apt-get -o "Dir::Cache::archives=$bundle" -o Acquire::Retries=3 \
    --download-only --no-install-recommends -y install \
    ca-certificates curl git python3 build-essential clang libclang-dev cmake pkg-config protobuf-compiler

cd "$bundle"
export LC_ALL=C
LC_ALL=C sha256sum ./*.deb > SHA256SUMS
