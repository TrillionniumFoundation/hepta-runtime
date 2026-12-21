"""One state-preserving W1 geometry event. No model graph, label objective or other480."""
from pathlib import Path
import argparse, ast, ctypes, hashlib, io, json, math, os, resource, signal, struct, sys, time, traceback, types

COUNTS = {
    "actual_SVD_started": 0, "actual_SVD_completed": 0,
    "actual_A_SVD_started": 0, "actual_A_SVD_completed": 0,
    "actual_R_SVD_started": 0, "actual_R_SVD_completed": 0,
    "synthetic_A_SVD_started": 0, "synthetic_A_SVD_completed": 0,
    "synthetic_R_SVD_started": 0, "synthetic_R_SVD_completed": 0,
    "synthetic_SVD_started": 0, "synthetic_SVD_completed": 0,
    "synthetic_cases_completed": 0,
    "runtime_full_hash_passes_completed": 0, "runtime_file_body_bytes_hashed": 0,
    "input_full_hash_passes_completed": 0, "input_file_body_bytes_hashed": 0,
    "source_full_hash_passes_completed": 0, "source_file_body_bytes_hashed": 0,
    "parent_death_guard_calls": 0, "runtime_state_snapshots": 0,
    "actual_geometry_families_completed": 0, "stored_old32_X_loaded": 0,
    "model_graph_calls": 0, "encoder_calls": 0, "GELU_calls": 0,
    "ACT0_compensation_calls": 0, "HIA_kernel_calls": 0,
    "label_optimization_calls": 0, "gradient_updates": 0,
    "candidate_checkpoint_writes": 0, "other480_reads": 0,
    "explicit_algorithmic_RNG_calls": 0,
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def encoded(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()

def need(value, message):
    if not value:
        raise ValueError(message)

def stable(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def safe_read(path, expected=None, size=None):
    p = Path(path)
    need(p.is_file() and not p.is_symlink(), "REGULAR_FILE:"+str(p))
    before = p.stat()
    b = p.read_bytes()
    need(stable(before) == stable(p.stat()), "FILE_CHANGED:"+str(p))
    need(expected is None or sha(b) == expected, "SHA:"+str(p))
    need(size is None or len(b) == size, "SIZE:"+str(p))
    return b

def save(path, value):
    with Path(path).open("xb") as f:
        f.write(encoded(value)); f.flush(); os.fsync(f.fileno())

def manifest_read(root, pin, kind, retain):
    manifest = json.loads(safe_read(root/pin["path"], pin["sha256"], pin["bytes"]))
    data = {}
    for item in manifest["files"]:
        rel = Path(item["path"])
        need(not rel.is_absolute() and ".." not in rel.parts, "MANIFEST_PATH")
        p = root/rel
        need(p.resolve().is_relative_to(root.resolve()), "MANIFEST_ESCAPE")
        need(str(rel) not in data, "DUPLICATE_INPUT")
        b = safe_read(p, item["sha256"], item["bytes"])
        COUNTS[kind+"_file_body_bytes_hashed"] += len(b)
        data[str(rel)] = b if retain else None
    COUNTS[kind+"_full_hash_passes_completed"] += 1
    return data

def hash_runtime(profile):
    for item in profile["images"]:
        p = Path(item["path"])
        need(p.is_file() and not p.is_symlink(), "RUNTIME_REGULAR_FILE")
        before = p.stat(); h = hashlib.sha256()
        with p.open("rb") as f:
            for b in iter(lambda:f.read(65536), b""):
                h.update(b)
                COUNTS["runtime_file_body_bytes_hashed"] += len(b)
        need(stable(before) == stable(p.stat()), "RUNTIME_FILE_CHANGED")
        need(before.st_size == item["bytes"] and h.hexdigest() == item["sha256"], "RUNTIME_PIN:"+str(p))
    COUNTS["runtime_full_hash_passes_completed"] += 1

def parent_guard(expected_parent, libc_path):
    need(expected_parent != 1 and os.getppid() == expected_parent, "PARENT_NOT_ALIVE")
    libc = ctypes.CDLL(libc_path, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    COUNTS["parent_death_guard_calls"] += 1
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, "PDEATHSIG")
    need(os.getppid() == expected_parent, "PARENT_DIED_DURING_GUARD")

def original_runtime_checker(original_source, expected_ast_sha):
    tree = ast.parse(original_source)
    fns = [x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == "runtime_state"]
    need(len(fns) == 1, "ORIGINAL_RUNTIME_CHECKER_UNIQUE")
    need(sha(ast.dump(fns[0], include_attributes=False).encode()) == expected_ast_sha, "RUNTIME_CHECKER_AST")
    ns = {"Path":Path,"ctypes":ctypes,"sys":sys,"os":os,"need":need}
    exec(compile(ast.fix_missing_locations(ast.Module(body=fns,type_ignores=[])),
                 "<pinned_original_geometry_runtime_checker>","exec"),ns)
    return ns["runtime_state"]

def f64_words(np, b, shape):
    need(len(b) == 4*math.prod(shape), "F32_EXTENT")
    a = np.frombuffer(b, dtype="<f4").astype(np.float64).reshape(shape)
    need(bool(np.isfinite(a).all()), "NONFINITE_F32_INPUT")
    return a

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--contract", required=True); ap.add_argument("--contract-sha256", required=True)
    ap.add_argument("--output", required=True); ap.add_argument("--parent", required=True, type=int)
    args = ap.parse_args()
    root, out = Path(args.contract).parent, Path(args.output)
    need(out == root/"run", "OUTPUT_ROOT")
    contract = json.loads(safe_read(args.contract, args.contract_sha256))
    r = contract["resources"]
    resource.setrlimit(resource.RLIMIT_FSIZE, (r["per_file_bytes"],r["per_file_bytes"]))
    started, cpu_started = time.monotonic(), time.process_time()
    phase, failure = "VERIFY_INPUTS", None
    result = {"schema":"wsp.price.train-state-preservation-geometry.v1","event_key":contract["event_key"],
              "contract_sha256":args.contract_sha256,"selected_alpha":None,
              "selected_radius":None,"production_admission":False,"quality_admission":False}
    try:
        sources = manifest_read(root, contract["source_manifest"], "source", True)
        inputs = manifest_read(root, contract["input_manifest"], "input", True)
        profile_pin = contract["runtime"]["profile"]
        profile = json.loads(safe_read(root/profile_pin["path"], profile_pin["sha256"], profile_pin["bytes"]))
        hash_runtime(profile)
        parent_guard(args.parent, contract["runtime"]["libc_path"])
        need(os.getpriority(os.PRIO_PROCESS,0)>=15,"NICE_PRIORITY")
        save(out/"STARTED.json",{"event_key":contract["event_key"],"phase":phase,"counts":dict(COUNTS)})
        phase = "NUMPY_IMPORT_AND_BOUND_RUNTIME"
        import numpy as np
        import numpy.linalg._umath_linalg
        check = original_runtime_checker(inputs["inputs/ORIGINAL_CACHE_PRODUCER.py"],
                                          contract["runtime"]["original_checker_AST_sha256"])
        def snapshot(name):
            x = check(np, profile); COUNTS["runtime_state_snapshots"] += 1; save(out/name,x)
        snapshot("RUNTIME_BEFORE.json")
        core = types.ModuleType("_frozen_state_geometry_core")
        exec(compile(sources["source/state_geometry_core.py"],"<frozen_state_geometry_core>","exec"),core.__dict__)
        phase = "FOUR_FIXED_COORDINATE_FACTS"
        save(out/"SYNTHETIC_PHASE_INTENT.json",{"planned_SVD":8,"counts_before":dict(COUNTS),"incomplete_attempts_not_assumed_zero":True})
        cases = core.qualify(np, COUNTS, contract["svd"]["threshold_factor"])
        save(out/"SYNTHETIC_QUALIFICATION.json",{"cases":cases,"counts":dict(COUNTS)})
        snapshot("RUNTIME_BEFORE_ACTUAL.json")
        phase = "LOAD_PINNED_OLD32_CACHE"
        cache = {}
        for key, name, shape in [
            ("C","C_FROM_OLD32.npy",(768,7)), ("mu","MU_BAR_FROM_OLD32.npy",(768,)),
            ("means","MU_BY_OPTION_FROM_OLD32.npy",(768,7)), ("T","W0_C_FROM_OLD32.npy",(768,7))]:
            a = np.load(io.BytesIO(inputs["inputs/"+name]),allow_pickle=False)
            need(a.dtype == np.dtype("<f8") and a.shape == shape and bool(np.isfinite(a).all()),"CACHE_SCHEMA:"+key)
            cache[key] = a
        need(np.array_equal(cache["C"],cache["means"]-cache["mu"][:,None]),"CACHE_CENTERING_IDENTITY")
        index = json.loads(inputs["inputs/ROW_INDEX_OLD32_ONLY.json"])
        rows = []
        for row in index["rows"]:
            receipt = json.loads(inputs[row["receipt"]])
            need(row["kind"] == receipt["kind"] == "PRICE" and row["index"] == receipt["index"],"OLD32_KIND_INDEX")
            need(row["row_id"] == receipt["row_id"], "OLD32_ROW_ID")
            rows.append(f64_words(np,inputs[row["X"]],(7,768)))
            COUNTS["stored_old32_X_loaded"] += 1
        need(len(rows) == 32 and [x["index"] for x in index["rows"]] == list(range(32)), "OLD32_ORDER")
        E = (np.stack(rows,axis=0)-cache["means"].T[None,:,:]).reshape(224,768).T
        base = f64_words(np,inputs["inputs/W1_BASE.f32le"],(768,768))
        parent = f64_words(np,inputs["inputs/W1_PARENT_REFERENCE.f32le"],(768,768))
        adapter = inputs["inputs/ORIGINAL_LATEST.safetensors"]
        hlen = struct.unpack_from("<Q",adapter)[0]; header = json.loads(adapter[8:8+hlen]); off = 8+hlen
        def factor(name, shape):
            x=header[name]
            need(x["dtype"]=="F32" and x["shape"]==list(shape), "FACTOR_SCHEMA")
            lo,hi=x["data_offsets"]
            return f64_words(np,adapter[off+lo:off+hi],shape)
        A0=factor("model.scorer.1.A",(2,768)); B0=factor("model.scorer.1.B",(4,2))
        K=np.zeros((768,2),dtype=np.float64);K[:4]=B0
        W0=base+core.mm(np,K,A0,COUNTS,"actual")  # original ideal scale exactly1
        phase = "TWO_ACTUAL_STATE_GEOMETRY_SVDS"
        save(out/"ACTUAL_GEOMETRY_INTENT.json",{"planned_SVD":2,"counts_before":dict(COUNTS),"incomplete_attempts_not_assumed_zero":True})
        findings, factor_arrays, state_arrays = core.analyze(np,cache["C"],cache["mu"],cache["T"],W0,parent,E,
                                        COUNTS,"actual",contract["svd"]["threshold_factor"],
                                        contract["svd"]["reference_smax_C"],contract["svd"]["A_rank_cap"])
        COUNTS["actual_geometry_families_completed"] = 1
        findings["state_decomposition"] = {
            "definition":"X_ij=mu_bar+C_j+E_ij; E uses all32 within each fixed option",
            "rows":32,"options":7,"state_columns":224,
            "fixed_option_energy_for32_rows_multiplier":32,
            "within_option_E_column_mean_residual_norm":core.sq(np,np.mean(E.T.reshape(32,7,768),axis=0))**0.5,
            "labels_consumed":False,"option_text_and_position_still_confounded":True,
            "predictive_information_or_quality_claimed":False}
        need(COUNTS["actual_SVD_started"]==COUNTS["actual_SVD_completed"]==2,"ACTUAL_SVD_COUNT")
        need(COUNTS["synthetic_SVD_started"]==COUNTS["synthetic_SVD_completed"]==8,"SYNTHETIC_SVD_COUNT")
        need(COUNTS["actual_A_SVD_completed"]==COUNTS["actual_R_SVD_completed"]==1,"ONE_A_ONE_R_SVD")
        need(COUNTS["synthetic_A_SVD_completed"]==COUNTS["synthetic_R_SVD_completed"]==4,"SYNTHETIC_A_R_SVD")
        need(COUNTS["actual_matrix_products_completed"]<=16,"ACTUAL_MM_BOUND")
        need(COUNTS["synthetic_matrix_products_completed"]==56,"SYNTHETIC_MM_COUNT")
        mean_only=json.loads(inputs["inputs/PREVIOUS_MEAN_ONLY_RESULT.json"])
        need(mean_only["status"]=="COMPLETE_MEAN_GEOMETRY_ONLY","PREVIOUS_RESULT_STATUS")
        findings["previous_mean_only_reference"]={
            "result_sha256":sha(inputs["inputs/PREVIOUS_MEAN_ONLY_RESULT.json"]),
            "increment_Frobenius":mean_only["findings"]["increment_Frobenius"],
            "within_option_state_change_relative_to_original":mean_only["findings"]["within_option_state_change_relative_to_original"],
            "within_option_state_energy_polynomial":mean_only["findings"]["within_option_state_energy_polynomial"],
            "no_recomputation_or_selection":True}
        encoded(findings)
        phase = "RECHECK_INPUTS_AND_RUNTIME"
        snapshot("RUNTIME_AFTER.json")
        hash_runtime(profile)
        manifest_read(root,contract["source_manifest"],"source",False)
        manifest_read(root,contract["input_manifest"],"input",False)
        safe_read(args.contract,args.contract_sha256)
        safe_read(root/profile_pin["path"],profile_pin["sha256"],profile_pin["bytes"])
        need(COUNTS["input_file_body_bytes_hashed"]==contract["planned_counts"]["input_file_body_bytes_hashed"],"INPUT_HASH_BYTE_COUNT")
        need(COUNTS["runtime_file_body_bytes_hashed"]==contract["planned_counts"]["runtime_file_body_bytes_hashed"],"RUNTIME_HASH_BYTE_COUNT")
        phase = "SAVE_GEOMETRY_NOT_A_CHECKPOINT"
        need(sum(a.nbytes for a in factor_arrays.values())<=contract["output_layout"]["factor_data_max_bytes"],"FACTOR_EXTENT")
        need(sum(a.nbytes for a in state_arrays.values())<=contract["output_layout"]["state_data_bytes"],"STATE_EXTENT")
        with (out/"STATE_GEOMETRY_FACTORS.private.npz").open("xb") as f:
            np.savez(f,**factor_arrays)
        with (out/"STATE_GEOMETRY_STATE.private.npz").open("xb") as f:
            np.savez(f,**state_arrays)
        result.update({"status":"COMPLETE_STATE_PRESERVATION_GEOMETRY_ONLY","findings":findings,
                       "synthetic_cases":cases,"cache_provenance":contract["cache_provenance"],
                       "rounding_and_thresholded_geometry_not_exact_feasibility":True})
    except BaseException as e:
        failure={"phase":phase,"type":type(e).__name__,"error":str(e),"traceback":traceback.format_exc()}
        result.update({"status":"FAILED_NO_AUTOMATIC_RETRY","failure":failure})
    result.update({"last_phase":phase,"counts":dict(COUNTS),
                   "worker_CPU_until_result":time.process_time()-cpu_started,
                   "worker_wall_until_result":time.monotonic()-started,
                   "peak_RSS_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
                   "timing_excludes_final_receipts_and_exit":True})
    save(out/"RESULT.json",result)
    if failure is None:
        need(sum(p.stat().st_size for p in out.rglob("*") if p.is_file())<=r["output_bytes"],"OUTPUT_CAP")
        save(out/"COMPLETE.json",{"status":"COMPLETE","result":{"sha256":sha((out/"RESULT.json").read_bytes()),
                                                              "bytes":(out/"RESULT.json").stat().st_size}})
    print(json.dumps({"status":result["status"],"counts":COUNTS,"failure":failure},sort_keys=True))
    return 0 if failure is None else 1

if __name__ == "__main__":
    raise SystemExit(main())

