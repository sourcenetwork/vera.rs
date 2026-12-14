"""Build the two pinned DefraDB probes in disposable checkouts."""
import os
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
versions = {
    "classical": "faa03f4cc04a3be990c2dd7448f6026e47b31337",
    "hybrid": "29231235daae877be7558b2cc3d4a2e056185bbf",
}


def build(name, revision):
    with tempfile.TemporaryDirectory() as directory:
        repo = Path(directory)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(
            ["git", "fetch", "--depth=1", "https://github.com/sourcenetwork/defradb.rs.git", revision],
            cwd=repo, check=True,
        )
        subprocess.run(["git", "checkout", "-q", "--detach", revision], cwd=repo, check=True)
        tests = repo / "crates/engine/vera/src/vera_rs/worker/tests.rs"
        probe = (here / "probe.rs").read_text()
        enroll = (here / "enroll.rs").read_text() if name == "hybrid" else ""
        probe = probe.replace("    // ENROLL", enroll)
        probe = probe.replace("    // VERIFY", (here / (name + ".rs")).read_text())
        with tests.open("a") as target:
            target.write(probe)
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(Path(env.get("CARGO_TARGET_DIR", here / "target")).resolve())
        with (here / (name + ".log")).open("w") as log:
            subprocess.run(
                ["cargo", "+1.100.0", "test", "--locked", "-p", "vera", "--lib",
                 "--no-run", "--message-format=json-render-diagnostics"],
                cwd=repo, env=env, stdout=log, check=True,
            )


if __name__ == "__main__":
    for lane, commit in versions.items():
        build(lane, commit)
