# Vera request race

Open `index.html` for the recorded comparison. The file works offline.

To take nine fresh pairs of measurements, run these commands in this directory with Python 3.9+, Git, Rust 1.100.0 and the DefraDB build prerequisites installed.

```sh
python3 build.py
python3 run.py
```

The build fetches two pinned DefraDB commits into temporary checkouts and adds a test to each native worker module. Each pair of workers prepares a 256-byte synthetic request, reopens the worker, compares the recovered bytes and checks the signer DID. The hybrid fixture supplies a local test key and binding. No request is sent to a server. Each process measures elapsed time from its own start signal. Samples use the Cargo test profile and include local storage latency. Use the verification view to isolate the final signature check.

The recorded runs are illustrative. For performance qualification use optimized builds, controlled hardware and a larger sample.

## Four-validator replay

Open `cluster.html` to compare policy creation before and after ML-DSA-65 activation on the same 0.3.0 deployment. From the repository root, with Cargo's default target directory, refresh the trace using:

```sh
cargo build --locked -p verad
VERAD_BINARY="$PWD/target/debug/verad" VERA_E2E_DEADLINE_SCALE=4 \
  VERA_TRACE="$PWD/tools/request-race/cluster.json" \
  cargo test --locked -p vera-e2e --features post-quantum --test pq_dissemination_load -- --ignored
python3 tools/request-race/render_cluster.py
```

The collector sends three pre-signed policy creations per phase. It times submission acknowledgement, polls four local RPC endpoints for successful receipts, checks agreement on height and hash, and requests the light block and a current administration record proof. The graph visualizes receipt availability at the client. Gossip paths and individual voting times are outside this measurement. The sample is too small for a throughput estimate.
