# Vera request race

Open [index.html](index.html) or [cluster.html](cluster.html) from a local
checkout. GitHub displays source, so use the [animated report](../../docs/post-quantum-measurements.md#recorded-replays)
for a preview. Both HTML files work offline. Pause, scrub or select a
different recording. The worker replay also isolates verification.

From the repository root, serve just the demos on loopback if preferred.

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory tools/request-race
```

Open [the local replay](http://127.0.0.1:8080/).

To take nine fresh pairs of measurements, run these commands in this directory with Python 3.9+, Git, Rust 1.100.0 and the DefraDB build prerequisites installed.

```sh
python3 build.py
python3 run.py
```

The build fetches two pinned DefraDB commits into temporary checkouts and adds a test to each native worker module. Each pair of workers prepares a 256-byte synthetic request, reopens the worker, compares the recovered bytes and checks the signer DID. The hybrid fixture supplies a local test key and binding. No request is sent to a server. Each process measures elapsed time from its own start signal. Samples use the Cargo test profile and include local storage latency. Use the verification view to isolate the final signature check.

The recorded runs are illustrative. For performance qualification use optimized builds, controlled hardware and a larger sample.

## Four-validator replay

Open `cluster.html` to compare policy creation before and after ML-DSA-65 activation on the same 0.3.0 deployment. To refresh this trace, use the [preview checkout](../../docs/post-quantum-measurements.md#programs) and Cargo's default target directory. Run these commands from that checkout root.

```sh
cargo build --locked -p verad
VERAD_BINARY="$PWD/target/debug/verad" VERA_E2E_DEADLINE_SCALE=4 \
  VERA_TRACE="$PWD/tools/request-race/cluster.json" \
  cargo test --locked -p vera-e2e --features post-quantum --test pq_dissemination_load \
    bls_and_mldsa65_finality_under_the_same_load -- --ignored --exact
python3 tools/request-race/render_cluster.py
```

The collector sends three pre-signed policy creations per phase. It times submission acknowledgement, polls four local RPC endpoints for successful receipts, checks agreement on height and hash, and requests the light block and a current administration record proof. The graph visualizes receipt availability at the client. Gossip paths and individual voting times are outside this measurement. The sample is too small for a throughput estimate.

## Regenerate the GIFs

With Google Chrome installed, run these commands from this directory.
The recorder seeks through 71 positions in each checked-in replay.
It does not launch a cluster or generate new measurements.

```sh
python3 -m venv .venv
.venv/bin/pip install playwright==1.60.0 Pillow==11.3.0
.venv/bin/python record.py
```
