"""One isolated optimizer worker. Importing this module performs no optimization."""
import sys
sys.dont_write_bytecode = True
import argparse
from fractions import Fraction as F
import math
import os
from pathlib import Path
import time
from common import (Ledger, Refusal, canonical, counters, file_manifest, fresh_dir,
                    identity, parse, pin_one_cpu, regular_bytes, resource_limits,
                    sha, source_seal, thread_env, write_json, write_raw, digest_string)
from exact import DyadicSum, pack_words

def cap_wins(minimum):
    # Cap is after all real rows: an exact numeric tie at 1 keeps the first real row.
    return minimum > 1.0

def projected(data, c, ledger):
    import numpy as np
    A, b = data["A"], data["b64"]
    R, eta = data["R"], data["R"]/128
    if F(float(eta)) != eta:
        raise Refusal("non-dyadic step")
    radius, step = float(R), float(eta)
    delta = np.zeros(147, dtype=np.float64)
    average = DyadicSum(147)
    active = [0] * 1501
    started_cpu, started_wall = time.process_time(), time.monotonic()
    ledger.emit("projected_intent", maximum_steps=16384)
    c["projected_runs_started"] += 1
    reason = "step_limit"
    for k in range(16384):
        if time.monotonic() - started_wall >= 50.0:
            reason = "soft_wall_limit"; break
        c["gradient_steps_started"] += 1
        c["matvecs_started"] += 1
        scores = b - (A @ delta)
        c["matvecs_completed"] += 1
        if scores.shape != (1500,) or not np.isfinite(scores).all():
            raise Refusal("nonfinite GEMV score")
        row = int(np.argmin(scores))
        if cap_wins(float(scores[row])):
            row = 1500
            update = delta.copy()
        else:
            # Separate multiply/add ufuncs; no online objective smoothing or regularization.
            update = delta + step * (-A[row])
        update = np.clip(update, -radius, radius)
        if update.shape != (147,) or not np.isfinite(update).all():
            raise Refusal("nonfinite projected update")
        average.add(delta)
        active[row] += 1
        delta = update
        c["gradient_steps_completed"] += 1
        if c["gradient_steps_completed"] % 1024 == 0:
            ledger.emit("projected_progress", completed_steps=c["gradient_steps_completed"])
    c["projected_runs_completed"] += 1
    K = c["gradient_steps_completed"]
    if average.count != K or sum(active) != K:
        raise AssertionError("completed-step/dyadic/count mismatch")
    record = {"optimizer":"projected_supergradient","stop_reason":reason,
              "completed_steps":K,"eta_exact":str(eta),"active_counts":active,
              "CPU_seconds":time.process_time()-started_cpu,
              "wall_seconds":time.monotonic()-started_wall,
              "recommendation_available":K > 0,
              "output_rule":"Exact dyadic average of delta_0 through delta_(K-1), then binary64.",
              "machine_convergence_bound_verified":False}
    if K == 0:
        return None, None, record, {}
    raw = [float(x) for x in average.mean()]
    private = {"DYADIC_SUM.json":canonical(average.record())}
    return raw, None, record, private

def valid_lp_vector(value):
    """Return a builtin bool at the JSON boundary, even when NumPy returns bool_."""
    import numpy as np
    return bool(value is not None and np.asarray(value).shape == (148,)
                and np.isfinite(value).all())

def direct(data, c, ledger):
    import numpy as np
    from scipy.optimize import linprog
    A, b = data["A"], data["b64"]
    augmented = np.c_[A, np.ones(1500, dtype=np.float64)]
    objective = np.r_[np.zeros(147), -1.]
    r = float(data["R"])
    start_cpu, start_wall = time.process_time(), time.monotonic()
    ledger.emit("LP_intent", LP_call_upper_bound=1)
    c["LP_calls_started"] += 1
    result = linprog(objective, A_ub=augmented, b_ub=b,
                     bounds=[(-r,r)]*147+[(None,1.)], method="highs",
                     options={"presolve":True,"primal_feasibility_tolerance":1e-9,
                              "dual_feasibility_tolerance":1e-9,"time_limit":50.0})
    c["LP_calls_completed"] += 1
    valid = valid_lp_vector(result.x)
    marginals = result.get("ineqlin")
    marginals = None if marginals is None else marginals.get("marginals")
    if marginals is not None:
        marginals = np.asarray(marginals)
        if marginals.shape != (1500,) or not np.isfinite(marginals).all():
            marginals = None
    record = {"optimizer":"direct_lp","solver_status":int(result.status),
              "solver_success_observed":bool(result.success),"solver_message":str(result.message)[:600],
              "iterations":int(result.nit) if result.nit is not None else None,
              "recommendation_available":valid,
              "finite_marginals_available":marginals is not None,
              "CPU_seconds":time.process_time()-start_cpu,
              "wall_seconds":time.monotonic()-start_wall,
              "solver_status_is_not_a_mathematical_certificate":True}
    if valid:
        c["LP_numeric_residual_matvecs"] = 1
        violation = A @ result.x[:147] + result.x[147] - b
        record.update(returned_t=float(result.x[147]),
                      maximum_numeric_row_violation=float(np.max(violation)))
    ledger.emit("LP_return", solver_status=int(result.status))
    return (None if not valid else result.x[:147].tolist(),
            None if marginals is None else marginals.tolist(), record, {})

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--request", type=Path, required=True)
    ap.add_argument("--request-sha256", required=True)
    ap.add_argument("--packet", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--source-seal-sha256", required=True)
    args = ap.parse_args()
    root = Path(__file__).absolute().parent
    resource_limits(60, 1024*1024*1024)
    cpu = pin_one_cpu()
    os.environ.update(thread_env())
    sealed = source_seal(root, args.source_seal_sha256)
    protocol_raw = regular_bytes(root/"SOURCE_PROTOCOL.json", 128*1024)
    protocol = parse(protocol_raw)
    request_raw = regular_bytes(args.request.absolute(), 128*1024, args.request_sha256)
    request = parse(request_raw)
    if set(request) != {"schema","arm","packet_sha256","source_seal_sha256","protocol_sha256","environment"}:
        raise Refusal("worker exact request keys")
    if (request["schema"] != "fair-margin-worker-request-v1"
        or request["source_seal_sha256"] != sealed or request["protocol_sha256"] != sha(protocol_raw)
        or request["arm"] not in ("direct_lp","projected_supergradient")):
        raise Refusal("worker request binding")
    digest_string(request["packet_sha256"])
    out = fresh_dir(args.out.absolute())
    c = counters(); ledger = Ledger(out/"LEDGER.jsonl", c)
    start_cpu, start_wall = time.process_time(), time.monotonic()
    try:
        ledger.emit("worker_started", arm=request["arm"])
        write_json(out/"STARTED.json", {"request_sha256":sha(request_raw),
                   "source_seal_sha256":sealed,"arm":request["arm"],"CPU":cpu})
        from environment import capture
        environment = capture(request["environment"])
        write_json(out/"ENVIRONMENT.json", environment)
        from packet import load
        packet = regular_bytes(args.packet.absolute(), 8*1024*1024, request["packet_sha256"])
        data = load(packet, protocol, sealed, sha(protocol_raw), c)
        function = direct if request["arm"] == "direct_lp" else projected
        raw_delta, marginals, record, private = function(data, c, ledger)
        identities = {}
        if raw_delta is not None:
            identities["RAW_DELTA.f64"] = write_raw(out/"RAW_DELTA.f64", pack_words(raw_delta))
        if marginals is not None:
            identities["MARGINALS.f64"] = write_raw(out/"MARGINALS.f64", pack_words(marginals))
        for name, contents in private.items():
            identities[name] = write_raw(out/name, contents)
        if sha(regular_bytes(args.packet.absolute(), 8*1024*1024)) != request["packet_sha256"]:
            raise Refusal("worker input packet changed")
        ledger.emit("worker_complete")
        ledger.close()
        record.update(schema="fair-margin-worker-result-v1",arm=request["arm"],
                      request_sha256=sha(request_raw),packet_sha256=request["packet_sha256"],
                      source_seal_sha256=sealed,counters=dict(c),private_files=identities,
                      total_worker_CPU_seconds=time.process_time()-start_cpu,
                      total_worker_wall_seconds=time.monotonic()-start_wall)
        rid = write_json(out/"RESULT.json",record)
        mid = write_json(out/"MANIFEST.json",{"files":file_manifest(out)})
        write_json(out/"COMPLETE.json",{"status":"OPTIMIZER_RETURNED","result":rid,"manifest":mid})
        print(canonical({"status":"OPTIMIZER_RETURNED","arm":request["arm"],
                         "result":rid,"counters":c}).decode(), flush=True)
    except BaseException as error:
        try:
            ledger.emit("worker_failed",exception=type(error).__name__)
        except Exception:
            pass
        ledger.close()
        try:
            write_json(out/"FAILURE.json",{"status":"WORKER_FAILED_NO_RETRY",
                       "exception":type(error).__name__,"message":str(error)[:600],
                       "counters":dict(c),"wall_seconds":time.monotonic()-start_wall})
        except Exception:
            pass
        raise
    finally:
        ledger.close()

if __name__ == "__main__":
    main()
