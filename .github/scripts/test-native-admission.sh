#!/usr/bin/env bash
set -euo pipefail

cargo +1.100.0 test --frozen -p vera-jsonrpc --lib retryable
cargo +1.100.0 test --frozen -p vera-jsonrpc --lib \
    vera_api::admission_tests::missing_storage_releases_current_evidence_waiting_permit -- --exact
cargo +1.100.0 test --frozen -p vera-jsonrpc --lib \
    transport_tests::http_rejects_aggregate_body_before_dispatch -- --exact
cargo +1.100.0 test --frozen -p vera-consensus --lib \
    components::mempool::tests::full_pending_queue_rejects_without_eviction_and_recovers_after_pruning -- --exact \
    --nocapture
cargo +1.100.0 test --frozen -p vera-node --lib tx_gossip::
