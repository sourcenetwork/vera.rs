#!/usr/bin/env bash
set -euo pipefail

# Hosted runners also configure vendor feeds unrelated to the build.
sources=/etc/apt/sources.list.d/ubuntu.sources
test -s "$sources"
options=(-o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=- -o Acquire::Retries=3)
sudo apt-get "${options[@]}" -o APT::Update::Error-Mode=any update
sudo apt-get "${options[@]}" install -y clang libclang-dev cmake pkg-config libssl-dev protobuf-compiler "$@"
