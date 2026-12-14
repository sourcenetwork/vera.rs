"""Turn the four-node measurement into a standalone replay."""
import json
from pathlib import Path

here = Path(__file__).resolve().parent
samples = json.loads((here / "cluster.json").read_text())
if [s["scheme"] for s in samples] != ["BLS threshold"] * 3 + ["ML-DSA-65"] * 3:
    raise ValueError("expected three policy writes on either side of activation")
for sample in samples:
    events = sample["events"]
    if [event[0] for event in events] != list(range(4)):
        raise ValueError("missing validator observation")
    if len({(event[2], event[3]) for event in events}) != 1:
        raise ValueError("receipt blocks disagree")
    if events[0][2] != sample["sizes"]["height"]:
        raise ValueError("proof height differs from receipt")
    if any(event[1] < sample["admission"] for event in events):
        raise ValueError("receipt observed before submission returned")
template = (here / "cluster-template.html").read_text()
(here / "cluster.html").write_text(template.replace("CLUSTER_DATA", json.dumps(samples)))
