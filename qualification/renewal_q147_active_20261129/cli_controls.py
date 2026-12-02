"""Offline binary admission controls, using public analytic fixtures only."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
sha = lambda b: hashlib.sha256(b).hexdigest()
records = []
with tempfile.TemporaryDirectory(prefix="q147-controls-") as temporary:
    root = Path(temporary)
    def invoke(name, values, rhs, n, change=None, expected=0):
        a, b, out = root/(name+".a"), root/(name+".b"), root/(name+".json")
        aa, bb = struct.pack("<"+"d"*len(values), *values), struct.pack("<"+"d"*len(rhs), *rhs)
        a.write_bytes(aa)
        b.write_bytes(bb)
        args = [str(binary), str(a), str(b), str(out), str(len(rhs)), str(n), sha(aa), sha(bb)]
        if change:
            change(args)
        process = subprocess.run(args, capture_output=True, timeout=10, check=False)
        assert (process.returncode == 0) == (expected == 0), (name, process.returncode, process.stderr[:500])
        data = json.loads(out.read_bytes())
        assert data["policy_and_exact_radius_validated"] is False
        assert (data["status"] == "NUMERICAL_QP_ONLY") == (expected == 0)
        records.append({"case":name,"returncode":process.returncode,"status":data["status"],
                        "output_sha256":sha(out.read_bytes()),
                        "scans":data["work"]["counts"].get("global_constraint_scans",0)})
        return args, out, data

    args, out, data = invoke("analytical", [1.,0.,0.,1.], [1.,2.], 2)
    point, multipliers = data["solution"]["point"], data["solution"]["multipliers"]
    assert max(abs(x-y) for x,y in zip(point,[1.,2.])) <= 1e-12, point
    assert all(x >= 0 for x in multipliers)
    assert max(abs(x-y) for x,y in zip(point,multipliers)) <= 1e-12
    assert point[0] >= 1.-1e-10 and point[1] >= 2.-1e-10
    records[-1]["analytical_point"] = point
    original = out.read_bytes()
    repeat = subprocess.run(args, capture_output=True, timeout=10, check=False)
    assert repeat.returncode != 0 and out.read_bytes() == original
    records.append({"case":"create-only-reuse","returncode":repeat.returncode,"unchanged":True})
    _, _, data = invoke("wrong-sha", [1.], [1.], 1, lambda args:args.__setitem__(6,"0"*64), 1)
    assert data["work"]["counts"] == {}
    invoke("shape-mismatch", [1.], [1.], 2, expected=1)
    invoke("nonfinite", [float("nan")], [1.], 1, expected=1)
    _, _, data = invoke("inconsistent", [1.,-1.], [1.,1.], 1, expected=1)
    assert "infeasibility is not certified" in data["reason"]
    invoke("zero-norm", [0.], [1.], 1, expected=1)
    invoke("dimension-cap", [1.], [1.], 148, expected=1)
    _, _, data = invoke("overflow", [1.], [1e200], 1, expected=1)
    assert data["work"]["counts"]["global_constraint_scans"] == 2
    assert len(data["work"]["trace"]) == 1
assert len(records) == 9
print(json.dumps({"schema":"hepta-q147-native-cli-controls-v1",
                  "controls":records,"real_checkpoints":0,"neural_forwards":0},sort_keys=True))
