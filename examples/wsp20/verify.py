"""Cross-check native R20 outcomes against a separately generated walk.json."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import numpy as np

from replay import run


def verify(root, reference):
    original = reference.read_bytes()
    prior = json.loads(original)
    native = run(root)
    if native != json.loads(Path(__file__).with_name("replay.json").read_text()):
        raise ValueError("native replay drift")
    changes = 0
    for x, y in zip(native["shifts"], prior["shifts"], strict=True):
        if str(np.datetime64(x["day"], "D")) != y["test_day"]:
            raise ValueError("dates")
        for key in ("rolling", "rolling_center", "expanding"):
            if x[key] is None or y[key] is None:
                if x[key] != y[key]:
                    raise ValueError("abstention mismatch")
            elif abs(x[key]-y[key]) > 1e-14:
                raise ValueError("different decision cell")
            changes += 1
    errors = []
    for key, pair in native["arms"].items():
        for name, x in pair.items():
            y = prior["arms"][key][name]
            for k in ("calls", "puts", "passes", "missing_max"):
                if x[k] != y[k]:
                    raise ValueError("trade count or scenario difference")
            for k in ("worst_known_cash", "worst_lower", "remove_1", "remove_2"):
                if k in x or k in y:
                    errors.extend(np.ravel(np.abs(np.array(x[k])-np.array(y[k]))).tolist())
            errors.extend((abs(x["nominal_cash"]-y["nominal"][0]),
                           abs(x["nominal_ndu"]-y["nominal"][1])))
    if not np.isfinite(errors).all() or max(errors)>2e-7:
        raise ValueError("cash or utility drift")
    return dict(independent_walk_sha256=sha256(original).hexdigest(),
                shifts_or_abstentions_matched=changes, arms=len(native["arms"]),
                numeric_comparisons=len(errors), max_absolute_difference=max(errors),
                candidates=native["candidate_evaluations"], verified_inverses=native["inverses"])


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
