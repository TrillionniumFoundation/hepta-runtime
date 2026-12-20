"""Count explicit gradient evaluations in the frozen upstream gate fitter."""
from pathlib import Path
import inspect
import json
import sys

import numpy as np

ROOT = Path(__file__).resolve().parent
REPO = ROOT / "wsp-toolkit-ca2afba7a241038b22952af3921e6131fb4e285f"
sys.path.insert(0, str(REPO / "src"))
from wsp_toolkit.swiglu_compiler import fit_zero_leak_gate

rng = np.random.default_rng(20261220)
d = 32
shift = rng.normal(size=d)
shift /= np.linalg.norm(shift)
common = np.full((1, d), 1.5)
xp = common + rng.normal(0, 0.05, (6, d)) + 2.5 * shift
xn = common + rng.normal(0, 0.4, (80, d))
xb = common + rng.normal(0, 0.4, (80, d))
source, first = inspect.getsourcelines(fit_zero_leak_gate)
step_line = first + next(i for i, line in enumerate(source)
                         if line.strip().startswith("step = -np.linalg.solve"))
path = inspect.getsourcefile(fit_zero_leak_gate)
counts = {"analytic_gradient_evaluations": 0, "newton_steps": 0}


def trace(frame, event, arg):
    if frame.f_code.co_filename == path:
        if event == "call" and frame.f_code.co_name == "obj_grad":
            counts["analytic_gradient_evaluations"] += 1
        if event == "line" and frame.f_lineno == step_line:
            counts["newton_steps"] += 1
    return trace


sys.settrace(trace)
try:
    result = fit_zero_leak_gate(xp, xn, xb)
finally:
    sys.settrace(None)
report = {"source": str(Path(path).relative_to(ROOT)), "fixture_seed": 20261220,
          "method": "semismooth Newton with Armijo line search",
          "target_network_backprop_steps": 0, **counts,
          "diagnostics": result["diagnostics"],
          "classification": "iterative convex fitting using explicit gradients, not a pure closed-form zero-gradient edit"}
out = ROOT / "results/gate_optimizer_accounting.json"
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
