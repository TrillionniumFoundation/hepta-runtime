"""One released exact residual analysis, retaining every terminal outcome."""
from pathlib import Path
import hashlib
import json
import resource
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analysis_core import analyze
from execution_support import identity, load_protocol, need, owner, put, read_pinned, verify_pins

EXPECTED = {
    "rows_completed":1495, "feature_word_comparisons":11960,
    "fixed_head_readout_rows":2990, "gram_upper_row_products":67275,
    "normal_residual_row_products":134550, "residual_squared_terms":14950,
    "LDL_factorizations_attempted":1, "LDL_factorizations_completed":1,
    "right_hand_sides_attempted":10, "right_hand_sides_completed":10,
    "LDL_reconstruction_equations":81, "normal_equation_reconstruction_equations":90,
    "gap_matrix_symmetry_checks":100,
}


def worker(protocol_path, expected_sha):
    start, cpu = time.monotonic(), time.process_time()
    root, protocol = load_protocol(protocol_path, expected_sha)
    out = root/"run"
    out.mkdir()
    counts = dict.fromkeys(EXPECTED, 0)
    report = {"status":"RUNNING", "event_key":protocol["event_key"], "counts":counts,
              "model_dynamics_forwards":0, "native_or_VM_calls":0, "optimizer_steps":0,
              "RNG_calls":0, "new_parameter_files":0, "new_candidate_quality_evaluations":0,
              "per_row_labels_semantically_parsed":0, "official_test_data_read":False,
              "quality_or_production_admission":False,
              "labels_byte_policy":"Full DEV archive, including label bytes, is read and hashed; label values are skipped."}
    code = 1
    try:
        report["initial_identity_checks"] = verify_pins(root, protocol)
        original = json.loads(read_pinned(root,protocol,"inputs/REPLAY_OWNER_RESULT.json"))
        replay_raw = read_pinned(root,protocol,"inputs/REPLAY_RESULT.json")
        replay = json.loads(replay_raw)
        need(original["status"] == "COMPLETE" and original["scientific_result"] == {
            "bytes":len(replay_raw),"sha256":hashlib.sha256(replay_raw).hexdigest()},
             "complete original replay identity")
        need(replay["status"] == "COMPLETE" and replay["passed"] is True, "complete original replay")
        old_protocol = json.loads(read_pinned(root,protocol,"inputs/REPLAY_PROTOCOL.json"))
        need(len(old_protocol["arms"]) == 14 and [old_protocol["arms"][i] for i in [0,2,3]] ==
             ["raw_raw","anchored_anchored","stitch_ols"], "fixed relevant arm identities")
        fit_owner = json.loads(read_pinned(root,protocol,"inputs/STITCH_OWNER_RESULT.json"))
        fit_raw = read_pinned(root,protocol,"inputs/STITCH_RESULT.json")
        fit = json.loads(fit_raw)
        need(fit_owner["status"] == "COMPLETE" and fit_owner["passed"] is True,
             "complete original fitting owner")
        need(all(fit_owner["worker_result"][k] == v for k,v in {
            "bytes":len(fit_raw),"sha256":hashlib.sha256(fit_raw).hexdigest()}.items()),
             "original fitting result identity")
        need(fit["status"] == "COMPLETE" and fit["primary_predeclared_candidate"] ==
             {"scope":"all_fit","arm":"stitch_ols"}, "original fixed primary")
        model_bytes = {}
        for name,sha in [
            ("ols.hcsnq","4b548151ceb53e34e714081c670aefb8b95cdbad501ee04b615aca50b95564c0"),
            ("teacher.hcsnq","0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26")]:
            raw = read_pinned(root,protocol,"inputs/"+name)
            need(hashlib.sha256(raw).hexdigest() == sha, "fixed model content")
            model_bytes[name] = raw
        data = read_pinned(root,protocol,"inputs/DEV_FEATURES_LOGITS.private.bin")
        report["analysis"] = analyze(data,model_bytes["ols.hcsnq"],model_bytes["teacher.hcsnq"],counts)
        need(counts == EXPECTED, "exact fixed operation counts")
        report.update(status="COMPLETE",passed=True)
        code = 0
    except BaseException as error:
        report.update(status="FAILED",passed=False,error=repr(error),traceback=traceback.format_exc())
    finally:
        try:
            report["final_identity_checks"] = verify_pins(root,protocol)
        except BaseException as error:
            report.update(status="FAILED",passed=False,final_identity_error=repr(error))
            code = 1
        report.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start,
                      peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        report["cost_scope"] = "worker entry through final hashes; excludes final JSON serialization"
        if report["CPU_seconds"] > 60 or report["wall_seconds"] > 90:
            report.update(status="FAILED_RESOURCE_LIMIT",passed=False)
            code = 1
        put(out/"RESULT.json",report)
    return code


if __name__ == "__main__":
    need(len(sys.argv) == 4 and sys.argv[1] in ("--owner","--worker"), "mode/protocol/SHA required")
    raise SystemExit((owner if sys.argv[1] == "--owner" else worker)(Path(sys.argv[2]),sys.argv[3]))
