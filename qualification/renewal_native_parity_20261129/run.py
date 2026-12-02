"""Private five-parent numerical qualification. DRAFT refuses real execution."""
import argparse
import ctypes
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
STARTED = time.monotonic()
FITS = (11, 23, 37, 53, 71)
CAP = 32 << 20


def bounded(path, expected):
    with Path(path).open("rb") as stream:
        raw = stream.read(CAP + 1)
    if len(raw) > CAP or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("protocol/source pin differs")
    return raw


def load_sources(protocol):
    locations = {}
    for path, expected in protocol["source_sha256"].items():
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("local source identity")
        bounded(ROOT / relative, expected)
    for path, expected in protocol["runtime_source_sha256"].items():
        relative=Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("fixed Runtime source identity")
        bounded(ROOT.parents[1]/relative,expected)
    sys.path[:0] = [str(ROOT), str(ROOT / "reference")]
    for name, path in protocol["python_modules"].items():
        original = ROOT / path
        if name in sys.modules:
            raise ValueError("fresh research module namespace required")
        spec = importlib.util.find_spec(name)
        if spec is None or spec.origin is None or Path(spec.origin).resolve() != original.resolve():
            raise ValueError("module resolution differs: " + name)
        locations[name] = original
    modules = {}
    for name, path in locations.items():
        module = importlib.import_module(name)
        if Path(module.__file__).resolve() != path.resolve():
            raise ValueError("imported module identity differs")
        bounded(path, protocol["source_sha256"][str(path.relative_to(ROOT))])
        modules[name] = module
    return modules


def execute(config, protocol_sha256):
    raw = bounded(ROOT / "PROTOCOL.json", protocol_sha256)
    protocol = json.loads(raw)
    if protocol["status"] != "FROZEN_FOR_ONE_PARITY_ONCE" or protocol["native_elf_sha256"] is None:
        raise ValueError("native parity source/ELF/owned execution seal is still DRAFT")
    if type(config) is not dict or set(config) != {"data","native","output"}:
        raise ValueError("fixed private execution configuration")
    modules = load_sources(protocol)
    files, compare = modules["native_parity_io"], modules["native_parity_compare"]
    contract, graph_code = modules["data_contract"], modules["value_graph"]
    support, exact = modules["optimal_support"], modules["exact_dag_certificate"]
    np = importlib.import_module("numpy")
    output = Path(config["output"])
    output.mkdir(mode=0o700, exist_ok=False)
    owned_identity = (output.stat().st_dev, output.stat().st_ino)
    files.save(output / "OWNED_ATTEMPT.json", dict(
        schema="hepta.renewal.native-parity-attempt.v1", protocol_sha256=protocol_sha256,
        semantic_identity=protocol["semantic_identity"], fixed_fits=list(FITS),
        original_gen_list_index=0, no_automatic_retry=True, no_new_worlds=True))
    work, rows, observed_files = {}, [], {}
    native_attempted, complete, error, stage = 0, False, None, "PROFILE"
    cleanup_certain, numerical = True, {}
    check_mode = lambda: None
    loaded, final_status = {}, "FAILED_OR_UNKNOWN"

    def budget():
        check_mode()
        if files.cpu() > 180 or time.monotonic()-STARTED > 240:
            raise TimeoutError("native parity whole-process 180CPU/240wall budget")

    manifest = files.decode(files.read(ROOT / "INPUT_MEMBERS.json",
        protocol["input_members_sha256"]))
    pins = {row["path"]: row for row in manifest["files"]}
    if len(pins) != 178:
        raise ValueError("original 178-member manifest identity")

    def source(relative, expected=None):
        spec = pins[relative]
        if expected is not None and spec["sha256"] != expected:
            raise ValueError("original protocol/member identity differs")
        path = files.inside(config["data"], relative)
        raw = files.read(path, spec["sha256"], spec["bytes"])
        observed_files[relative] = spec
        work["authenticated_input_read_bytes"] = work.get("authenticated_input_read_bytes", 0)+len(raw)
        budget()
        return raw

    try:
        if (np.__version__ != "2.3.5" or not sys.dont_write_bytecode
                or len(os.sched_getaffinity(0)) != 1
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            raise ValueError("single-CPU Linux NumPy2.3.5/no-bytecode profile")
        for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
            if os.environ.get(key) != "1":
                raise ValueError("single numerical thread")
        for key in ("LD_PRELOAD", "LD_AUDIT", "PYTHONOPTIMIZE", "NPY_DISABLE_CPU_FEATURES", "NPY_ENABLE_CPU_FEATURES"):
            if os.environ.get(key):
                raise ValueError("dispatcher or preload override")
        source("numeric/mxcsr.so")
        control = ctypes.CDLL(str(files.inside(config["data"], "numeric/mxcsr.so")))
        control.hepta_read_mxcsr.argtypes = []
        control.hepta_read_mxcsr.restype = ctypes.c_uint

        def observe_mode():
            value = int(control.hepta_read_mxcsr())
            if value & 0xe040:
                raise ValueError("RN/gradual numerical mode changed")
            return value
        check_mode = observe_mode
        numerical = dict(numpy_version=np.__version__, python_version=sys.version,
            python_executable_sha256=files.digest(files.read(Path(sys.executable).resolve())),
            numpy_extension_sha256=files.digest(files.read(Path(np._core._multiarray_umath.__file__).resolve())),
            dispatch=np.lib.introspect.opt_func_info(
                func_name="^(exp|add|subtract|multiply|divide)$", signature="float64"),
            mxcsr_before=observe_mode(), affinity=sorted(os.sched_getaffinity(0)),
            original_cpu7_identity_claimed=False, hardware_attestation=False)
        native = Path(config["native"]).resolve()
        files.read(native, protocol["native_elf_sha256"], cap=128 << 20)
        original = files.decode(source("ORIGINAL_PROTOCOL.json"))
        bank = files.decode(source("bank/RESULT.json"))
        if tuple(original["fit_ids"]) != FITS:
            raise ValueError("original five-parent identity")
        stage = "FIVE_FIXED_REFERENCE_INPUTS"
        for fit in FITS:
            budget()
            spec = original["fits"][str(fit)]
            if len(spec["graphs"]) != 32:
                raise ValueError("original GEN layout")
            chosen = spec["graphs"][0]
            raw_model = source("inputs/"+spec["model"]["path"], spec["model"]["sha256"])
            model_text = files.gunzip(raw_model, 1 << 20)
            base = files.decode(model_text)
            raw_hidden = source("inputs/"+spec["hidden"]["path"], spec["hidden"]["sha256"])
            with np.load(io.BytesIO(raw_hidden), allow_pickle=False) as archive:
                full_h = archive["H"]
                lo, hi = chosen["row_start"], chosen["row_end"]
                if (full_h.dtype != np.dtype("<f8") or full_h.ndim != 2 or full_h.shape[1] != 49
                        or type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= len(full_h)):
                    raise ValueError("original full F64 hidden layout")
                hidden = full_h[lo:hi].copy()
            del full_h, raw_hidden
            original_graph = files.decode(files.gunzip(source(
                "inputs/"+chosen["graph"]["path"], chosen["graph"]["sha256"])))
            if (hidden.shape != (len(original_graph["states"]), 49)
                    or not np.isfinite(hidden).all() or np.any(np.abs(hidden) > 1)
                    or not np.array_equal(hidden[:, 48], np.ones(len(hidden)))
                    or original_graph["state_order_sha256"] != chosen["state_order_sha256"]):
                raise ValueError("original cached H/state row binding")
            if (base["fit"] != fit or len(original_graph["keys"]) != len(original_graph["states"])
                    or files.digest(contract.canonical(original_graph["keys"]).encode())
                       != chosen["state_order_sha256"]):
                raise ValueError("original parent and state-order bytes")
            head = contract.head(base)
            if head.shape != (4,49) or not np.isfinite(head).all():
                raise ValueError("original complete head")
            work["python_cached_head_calls_attempted"] = work.get("python_cached_head_calls_attempted", 0)+1
            scores, _, _ = graph_code.strict_scores(head, hidden)
            work["python_cached_head_calls_completed"] = work.get("python_cached_head_calls_completed", 0)+1
            work["python_cached_head_rows"] = work.get("python_cached_head_rows", 0)+len(hidden)
            parent_bank = bank["parents"][str(fit)]
            source_rows = parent_bank["source_reconstruction"]
            if parent_bank["status"] != "BANK83_GENERATION_DIAGNOSTIC_COMPLETE" or len(source_rows) != 32:
                raise ValueError("original Bank result incomplete")
            matches = [row for row in source_rows if row["world_index"] == chosen["world_index"]]
            if len(matches) != 1 or matches[0]["graph_sha256"] != chosen["graph"]["sha256"]:
                raise ValueError("original Bank graph source")
            scores_sha = files.digest(np.ascontiguousarray(scores, dtype="<f8").tobytes())
            old_sha = matches[0]["scores_sha256"]["original_belief"]
            profile = support.prepare(original_graph, scores[:, (0,4,5)].tolist(), work, budget)
            n, order, initial, masks, terminal, edges, _, _ = profile["checked"]
            actions = [compare.first_argmax(row, mask) for row,mask in zip(scores.tolist(),masks)]
            from fractions import Fraction
            current_values = [Fraction(0)] * n
            for node in reversed(order):
                budget()
                action = actions[node]
                current_values[node] = terminal[node][action] if action in (0,4,5) else sum(
                    (p*(current_values[after]-fee) for p,after,fee in edges[node][action-1]), Fraction(0))
                work["reference_current_value_nodes"] = work.get("reference_current_value_nodes", 0)+1
            work["reference_current_value_DPs"] = work.get("reference_current_value_DPs", 0)+1
            request = dict(profile=protocol["graph_profile"], checkpoint_json=model_text.decode(),
                expected_checkpoint_sha256=files.digest(model_text),
                public_json=files.canonical(original_graph["public"]).decode(),
                expected_public_sha256=files.digest(files.canonical(original_graph["public"])))
            record = dict(fit=fit, gen_list_index=0, world_index=chosen["world_index"],
                source_model_sha256=spec["model"]["sha256"], graph_sha256=chosen["graph"]["sha256"],
                hidden_archive_sha256=spec["hidden"]["sha256"],
                state_order_sha256=chosen["state_order_sha256"], score_sha256=scores_sha,
                bank_score_sha256=old_sha, original_host_score_bits_equal=scores_sha==old_sha,
                decoded_model_sha256=request["expected_checkpoint_sha256"],
                decoded_public_sha256=request["expected_public_sha256"],
                expected_head_sha256=files.digest(np.ascontiguousarray(head,dtype="<f8").tobytes()),
                original_exact_initial_upper=exact.pair(profile["values"][initial]),
                original_exact_initial_current=exact.pair(current_values[initial]))
            loaded[fit] = (original_graph, hidden.tolist(), scores.tolist(), profile,
                current_values, request, record)
        files.save(output/"FIVE_REFERENCES_SEALED.json", dict(
            records=[loaded[fit][-1] for fit in FITS], work=work, numerical=numerical,
            mismatch_policy="All fixed five diagnostics proceed; no replacement, tolerance change or optimizer"))
        stage = "FIXED_NATIVE_CHILDREN"
        for fit in FITS:
            budget()
            if files.cpu() > 140 or time.monotonic()-STARTED > 190:
                raise TimeoutError("no remaining admitted native-child reserve")
            graph, hidden, scores, profile, values, request, record = loaded[fit]
            native_attempted += 1
            process = files.native_once(native, request, output/str(fit),
                dict(fit=fit, protocol_sha256=protocol_sha256,
                    native_elf_sha256=protocol["native_elf_sha256"]))
            record["process"] = process
            rows.append(record)
            if not process["child_reaped"] or not process["cleanup_certain"]:
                cleanup_certain = False
                raise RuntimeError("uncertain native child; stop complete probe")
            if not process["complete"]:
                record["status"] = "KNOWN_CHILD_FAILURE_NO_RETRY"
                continue
            native_bytes = files.read(output/str(fit)/"NATIVE.json")
            response = files.decode(native_bytes)
            native_identity = response["graph"]["identity"]
            if (native_identity["fit"] != fit or native_identity["profile"] != protocol["graph_profile"]
                    or native_identity["checkpoint_sha256"] != request["expected_checkpoint_sha256"]
                    or native_identity["public_sha256"] != request["expected_public_sha256"]
                    or native_identity["head_f64_le_sha256"] != record["expected_head_sha256"]
                    or native_identity["source_sha256"] != protocol["graph_source_sha256"]
                    or response["envelope"]["identity"]["source_sha256"] != protocol["envelope_source_sha256"]
                    or response["mxcsr_before"] & 0xe040 or response["mxcsr_after"] & 0xe040):
                raise ValueError("native identity/profile differs")
            record["native_output_sha256"] = files.digest(native_bytes)
            record["native_work"] = response["graph"]["work"]
            record["native_exact_work"] = response["envelope"]["work"]
            record["parity"] = compare.compare(graph,hidden,scores,profile,values,response,work,budget)
            record["all_pass"] = record["parity"]["parity_pass"] and record["original_host_score_bits_equal"]
            record["status"] = "PARITY_PASS" if record["all_pass"] else "NUMERICAL_MISMATCH_RETAINED"
            files.save(output/str(fit)/"COMPARISON.json", record)
        stage = "FINAL_PINS_AND_PROFILE"
        for relative,spec in observed_files.items():
            files.read(files.inside(config["data"],relative),spec["sha256"],spec["bytes"])
        for path,sha in protocol["source_sha256"].items():
            bounded(ROOT/path,sha)
        files.read(native,protocol["native_elf_sha256"],cap=128<<20)
        for path,sha in protocol["runtime_source_sha256"].items():
            bounded(ROOT.parents[1]/path,sha)
        numerical["mxcsr_after"] = observe_mode()
        budget()
        complete = len(rows)==5
        final_status = "COMPLETE_DIAGNOSTIC" if complete else "INCOMPLETE"
    except BaseException:
        error = traceback.format_exc()
    current = output.stat()
    if (current.st_dev,current.st_ino)!=owned_identity:
        raise RuntimeError("owned output directory identity changed")
    result = dict(schema="hepta.renewal.native-five-parity.v1", protocol_sha256=protocol_sha256,
        semantic_identity=protocol["semantic_identity"], status=final_status, stage=stage,
        complete=complete, all_pass=complete and all(row.get("all_pass") is True for row in rows),
        cleanup_certain=cleanup_certain, records=rows, work=work, numerical=numerical,
        native_child_launch_attempts=native_attempted, original_source_members=list(observed_files.values()),
        actual_python_work=dict(graph_code.WORK), error=error,
        cpu_seconds_before_final_receipt=files.cpu(), wall_seconds_before_final_receipt=time.monotonic()-STARTED,
        wall_scope="Entry after stdlib imports; external owner records complete interpreter/startup/teardown",
        private_native_output_contains_model_derived_data=True,
        new_worlds=0, neural_gradients=0, numerical_optimizers=0, candidate_edits=0,
        fresh_quality=False, production_promotions=0)
    files.save(output/"RESULT.json", result)
    budget()
    return result


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",required=True)
    parser.add_argument("--protocol-sha256",required=True)
    args=parser.parse_args()
    with Path(args.config).open("rb") as stream:
        config_raw=stream.read(65537)
    if len(config_raw)>65536:raise ValueError("bounded execution config")
    config=json.loads(config_raw)
    result=execute(config,args.protocol_sha256)
    print(json.dumps({key:result[key] for key in
        ("schema","status","complete","all_pass","native_child_launch_attempts","production_promotions")}))
    if not result["complete"] or not result["cleanup_certain"]:
        raise SystemExit(1)
