"""Run both Defra workers at the same barrier and render an offline replay."""
import json
from statistics import median
from pathlib import Path
import subprocess
from contextlib import ExitStack

here = Path(__file__).resolve().parent


def executable(name):
    with (here / (name + ".log")).open() as log:
        for line in log:
            item = json.loads(line)
            if item.get("executable") and item["target"]["name"] == "vera":
                return item["executable"]
    raise RuntimeError("Build both probes first")


def race():
    with ExitStack() as stack:
        workers = [stack.enter_context(subprocess.Popen(
            [executable(name), "request_race", "--nocapture"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )) for name in ("classical", "hybrid")]
        try:
            for worker in workers:
                for line in worker.stdout:
                    if "READY" in line:
                        break
                else:
                    raise RuntimeError("worker failed at startup")
            for worker in workers:
                worker.stdin.write("go\n")
                worker.stdin.flush()
            results = []
            for worker in workers:
                output, _ = worker.communicate(timeout=30)
                if worker.returncode:
                    raise RuntimeError(output)
                fields = output.split("RESULT ")[1].splitlines()[0].split()
                results.append(list(map(int, fields)))
            return results
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.kill()


if __name__ == "__main__":
    runs = [race() for _ in range(9)]
    for lane in range(2):
        samples = [pair[lane] for pair in runs]
        print("Classical" if lane == 0 else "Hybrid", "median ms")
        for i, stage in enumerate(("journal", "recovery", "verification")):
            durations = [r[i] - (r[i-1] if i else 0) for r in samples]
            print(stage, round(median(durations) / 1e6, 3))
        print("total", round(median(r[2] for r in samples) / 1e6, 3))
    template = (here / "template.html").read_text()
    (here / "index.html").write_text(template.replace("TRACE_DATA", json.dumps(runs)))
