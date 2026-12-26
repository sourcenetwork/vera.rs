#!/usr/bin/env bash
# Run the tagged example outside the workspace so Cargo cannot use local SDK crates.
set -euo pipefail
root=$(realpath "${1:?candidate checkout}")
binary=$(realpath "${2:?verified executable}")
output="${3:?empty evidence directory}"
version=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$root/Cargo.toml")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir "$output"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp "$root/crates/vera-light-client/examples/sdk_consumer.rs" "$work/src/main.rs"
cat >"$work/Cargo.toml" <<TOML
[package]
name = "vera-release-consumer"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
vera-client = { version = "=$version", features = ["post-quantum", "sealed-bulletin"] }
vera-light-client = { version = "=$version", features = ["post-quantum"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
hex = "0.4"
eyre = "0.6"
TOML
(
  cd "$work"
  cargo generate-lockfile
  cargo metadata --format-version 1 --locked >metadata.json
  jq -e '.resolve.root as $root | all(.packages[]; .id == $root or .source == "registry+https://github.com/rust-lang/crates.io-index")' metadata.json
  cargo build --locked
)
cp "$work"/{Cargo.toml,Cargo.lock,metadata.json} "$output/"
sha256sum "$binary" >"$output/binary.sha256"
bash "$root/.github/scripts/run-sdk-consumer.sh" "$binary" "$work/target/debug/vera-release-consumer" | tee "$output/result.log"
grep -Fxq 'RESULT: PASS' "$output/result.log"
sha256sum --check "$output/binary.sha256"
