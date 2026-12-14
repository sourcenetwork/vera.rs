# Vera request race

Open `index.html` for the recorded comparison. The file works offline.

To take nine fresh pairs of measurements, run these commands in this directory with Python 3.9+, Git, Rust 1.100.0 and the DefraDB build prerequisites installed.

```sh
python3 build.py
python3 run.py
```

The build fetches two pinned DefraDB commits into temporary checkouts and adds a test to each native worker module. Each pair of workers prepares a 256-byte synthetic request, reopens the worker, compares the recovered bytes and checks the signer DID. The hybrid fixture supplies a local test key and binding. No request is sent to a server. Each process measures elapsed time from its own start signal. Samples use the Cargo test profile and include local storage latency. Use the verification view to isolate the final signature check.

The recorded runs are illustrative. For performance qualification use optimized builds, controlled hardware and a larger sample.
