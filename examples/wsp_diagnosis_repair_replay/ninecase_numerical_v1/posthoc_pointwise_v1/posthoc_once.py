"""One frozen posthoc diagnostic of retained logits; no model or parameter loading."""
import argparse
from array import array
import ast
from contextlib import ExitStack
from fractions import Fraction
import hashlib
import io
import json
import math
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import struct
import sys
import time
import zipfile

N, K = 10000, 10
ARMS = ("analytical_all_full", "analytical_row_full", "analytical_row_damped",
        "adam_all_weights", "adam_row", "qp_full", "qp_damped")
ROW_ARMS = frozenset(("analytical_row_full", "analytical_row_damped",
                      "adam_row", "qp_full", "qp_damped"))
ROW = struct.Struct("<BbbbBB")
CODE = {-1: "improved", 0: "unchanged", 1: "worsened", 2: "unresolved"}
ZERO_WORK = {"model_forwards": 0, "checkpoint_members_opened": 0,
             "checkpoint_tensor_decodes": 0, "parameter_edits": 0,
             "new_candidates": 0, "alpha_choices": 0, "solver_calls": 0,
             "backpropagation_calls": 0, "fresh_test_examples": 0,
             "bootstrap_replicates": 0, "native_hia_calls": 0}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def f32_order_key(word):
    # Exact finite-binary32 order, with both signed zeros identified.
    if (word & 0x7fffffff) == 0:
        return 0x80000000
    return ((~word) & 0xffffffff) if word & 0x80000000 else word | 0x80000000


def regular(path, expected_bytes, maximum):
    p = Path(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    stream = os.fdopen(fd, "rb")
    st = os.fstat(stream.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_size > maximum or (
            expected_bytes is not None and st.st_size != expected_bytes):
        stream.close()
        raise ValueError("bounded regular file extent differs: " + p.name)
    return stream


class Run:
    def __init__(self, out, plan, plan_sha):
        self.out, self.plan, self.plan_sha = out, plan, plan_sha
        self.started = time.monotonic()
        self.phase, self.case = "admission", None
        self.counters = dict(ZERO_WORK, archive_hashes_started=0,
            archive_hashes_completed=0, archive_bytes_hashed=0,
            npz_reads_started=0, npz_reads_completed=0,
            npy_headers_started=0, npy_headers_completed=0,
            labels_decoded=0, logit_arrays_started=0, logit_arrays_decoded=0,
            metric_arrays_started=0, metric_arrays_completed=0,
            metric_rows_started=0, metric_rows_completed=0,
            exp_calls_started=0, log_calls_started=0,
            arm_comparison_rows_started=0, arm_comparison_rows_completed=0,
            baseline_non_c_order_rows=0, cases_completed=0)
        self.files, self.written, self.results, self.headers = {}, 0, [], []
        self.label_hashes = {}

    def deadline(self):
        if time.monotonic() - self.started > 42:
            raise TimeoutError("fixed 42 second diagnostic deadline")

    def tick(self, key, amount=1):
        self.counters[key] += amount
        cap = self.plan["work_caps"].get(key)
        if cap is not None:
            need(self.counters[key] <= cap, "fixed work cap: " + key)

    def write(self, name, raw):
        need("/" not in name and name not in self.files, "new flat output name")
        need(len(raw) <= 1048576 and self.written + len(raw) <= 8*1024**2,
             "fixed output byte budget")
        with (self.out/name).open("xb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        d = os.open(self.out, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
        self.written += len(raw)
        self.files[name] = {"bytes": len(raw), "sha256": sha(raw)}
        return self.files[name]

    def document(self, name, value):
        return self.write(name, (json.dumps(value, sort_keys=True, indent=2,
                            allow_nan=False)+"\n").encode())

    def ledger(self, value):
        raw = (json.dumps(value, sort_keys=True, allow_nan=False)+"\n").encode()
        need(self.written+len(raw) <= 8*1024**2, "ledger budget")
        with (self.out/"WORK_LEDGER.jsonl").open("ab") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        self.written += len(raw)

    def checked_archive(self, stack, pin):
        self.phase = "opaque_archive_identity"
        self.tick("archive_hashes_started")
        self.ledger({"phase": "archive_hash_intent", "file": pin["file"],
                     "bytes": pin["bytes"], "sha256": pin["sha256"]})
        f = stack.enter_context(regular(pin["path"], pin["bytes"], 9*1024**2))
        h = hashlib.sha256()
        while True:
            b = f.read(65536)
            if not b:
                break
            self.tick("archive_bytes_hashed", len(b))
            h.update(b)
            self.deadline()
        need(h.hexdigest() == pin["sha256"], "original archive SHA differs")
        self.tick("archive_hashes_completed")
        self.ledger({"phase": "archive_hash_completed", "file": pin["file"],
                     "archive_bytes_hashed": self.counters["archive_bytes_hashed"]})
        f.seek(0)
        z = stack.enter_context(zipfile.ZipFile(f))
        infos = z.infolist()
        need(len(infos) == pin["members"] and len({i.filename for i in infos}) == len(infos),
             "outer ZIP member inventory differs")
        return z

    def npy(self, archive, name, shape, descr):
        self.tick("npy_headers_started")
        info = archive.getinfo(name)
        payload_bytes = math.prod(shape)*(1 if descr == "|u1" else 4)
        need(not info.is_dir() and not (info.flag_bits & 1)
             and info.file_size <= payload_bytes+4096
             and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             "bounded NPY ZIP entry")
        with archive.open(info, "r") as f:
            raw = f.read(payload_bytes+4097)
        need(len(raw) == info.file_size and raw[:6] == b"\x93NUMPY", "NPY bytes")
        version = raw[6:8]
        need(version in (b"\x01\x00", b"\x02\x00"), "NPY version")
        prefix = 10 if version == b"\x01\x00" else 12
        hlen = struct.unpack_from("<H" if prefix == 10 else "<I", raw, 8)[0]
        need(0 < hlen <= 4096 and len(raw) == prefix+hlen+payload_bytes, "NPY framing")
        header = ast.literal_eval(raw[prefix:prefix+hlen].decode("latin1"))
        need(type(header) is dict and set(header) == {"descr", "fortran_order", "shape"}
             and header["descr"] == descr and header["fortran_order"] is False
             and type(header["shape"]) is tuple
             and all(type(v) is int for v in header["shape"])
             and header["shape"] == shape, "NPY dtype/order/shape")
        self.headers.append({"case": self.case, "name": name,
            "shape": list(shape), "descr": descr, "fortran_order": False,
            "member_bytes": len(raw), "member_sha256": sha(raw),
            "header_bytes": prefix+hlen})
        self.tick("npy_headers_completed")
        return raw[prefix+hlen:]

    def load_case(self, outer, case):
        self.phase = "retained_npz_decode"
        self.tick("npz_reads_started")
        pin = case["npz"]
        info = outer.getinfo(pin["member"])
        need(not info.is_dir() and not (info.flag_bits & 1)
             and info.file_size == pin["bytes"] and info.file_size <= 3*1024**2,
             "retained NPZ outer extent")
        with outer.open(info, "r") as f:
            raw = f.read(pin["bytes"]+1)
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "retained NPZ identity")
        digests = sorted({v["weight_sha256"] for v in case["arms"].values()})
        expected = {"labels.npy", *("logits_"+d+".npy" for d in digests)}
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            infos = z.infolist()
            need(len(infos) == len(expected) and {i.filename for i in infos} == expected,
                 "exact NPZ whitelist, no pickle or extra arrays")
            labels = self.npy(z, "labels.npy", (N,), "|u1")
            need(all(y < K for y in labels), "label range")
            self.tick("labels_decoded", len(labels))
            lh = sha(labels)
            old = self.label_hashes.setdefault(case["dataset"], lh)
            need(lh == old, "same-dataset retained sample order differs")
            arrays = {}
            for digest in digests:
                self.deadline()
                self.tick("logit_arrays_started")
                data = self.npy(z, "logits_"+digest+".npy", (N, K), "<f4")
                words, values = array("I"), array("f")
                words.frombytes(data)
                values.frombytes(data)
                need(all(((w >> 23) & 255) != 255 for w in words), "finite F32 logits")
                arrays[digest] = (words, values)
                self.tick("logit_arrays_decoded")
        self.tick("npz_reads_completed")
        return labels, arrays

    def metrics(self, labels, words, values):
        self.tick("metric_arrays_started")
        ce, brier = array("d"), array("d")
        pred, tied = bytearray(), bytearray()
        confusion = [[0]*K for _ in range(K)]
        for i, y in enumerate(labels):
            if i % 256 == 0:
                self.deadline()
            self.tick("metric_rows_started")
            row = [float(values[i*K+j]) for j in range(K)]
            keys = [f32_order_key(words[i*K+j]) for j in range(K)]
            key_maximum = max(keys)
            winner = keys.index(key_maximum)
            pred.append(winner)
            tied.append(int(sum(v == key_maximum for v in keys) > 1))
            maximum = max(row)
            confusion[y][winner] += 1
            self.tick("exp_calls_started", K)
            exp = [math.exp(v-maximum) for v in row]
            total = math.fsum(exp)
            self.tick("log_calls_started")
            loss = math.log(total)-(row[y]-maximum)
            score = math.fsum((e/total-int(j == y))**2 for j, e in enumerate(exp))
            need(math.isfinite(loss) and math.isfinite(score), "finite descriptive loss")
            ce.append(loss)
            brier.append(score)
            self.tick("metric_rows_completed")
        self.tick("metric_arrays_completed")
        return {"ce": ce, "brier": brier, "pred": pred, "tied": tied,
                "confusion": confusion, "mean_ce_estimate": math.fsum(ce)/N,
                "mean_brier_estimate": math.fsum(brier)/N}

    @staticmethod
    def bucket():
        return {"rows": 0, "one_logit_bit_contract_rows": 0,
            "non_target_bit_drift_rows": 0, "non_target_real_drift_rows": 0,
            "non_target_changed_words": 0, "source_tie_rows": 0,
            "candidate_tie_rows": 0,
            "target_F32_order": {"lower": 0, "equal": 0, "higher": 0},
            "source_correct_lost": 0,
            "source_wrong_repaired": 0,
            "ce_exact": {v: 0 for v in CODE.values()},
            "brier_exact": {v: 0 for v in CODE.values()},
            "ce_float64_difference_sign": {"negative": 0, "zero": 0, "positive": 0},
            "brier_float64_difference_sign": {"negative": 0, "zero": 0, "positive": 0}}

    @staticmethod
    def exact_gate(counts):
        return "FAIL" if counts["worsened"] else (
            "UNRESOLVED" if counts["unresolved"] else "PASS")

    def compare(self, case, arm, labels, baseline, candidate, bm, cm, non_c_max, rows):
        bw, bv = baseline
        cw, cv = candidate
        c = case["diagnosed_row"]
        buckets = {"all": self.bucket(), "R_original_correct": self.bucket()}
        deltas = {g: {"ce": [], "brier": []} for g in buckets}
        for i, y in enumerate(labels):
            if i % 256 == 0:
                self.deadline()
            self.tick("arm_comparison_rows_started")
            at = i*K
            bit_diff = sum(bw[at+j] != cw[at+j] for j in range(K) if j != c)
            real_diff = sum(f32_order_key(bw[at+j]) != f32_order_key(cw[at+j])
                            for j in range(K) if j != c)
            old_key, new_key = f32_order_key(bw[at+c]), f32_order_key(cw[at+c])
            order = (new_key > old_key)-(new_key < old_key)
            protected = bm["pred"][i] == y
            correct = cm["pred"][i] == y
            one = bit_diff == 0
            same_bits = one and bw[at+c] == cw[at+c]
            same_real = real_diff == 0 and order == 0
            ce_code = 0 if same_real else (order*(-1 if y == c else 1) if one else 2)
            br_code = (0 if same_real else ce_code if one and (non_c_max[i] or y == c) else 2)
            need(not protected or y == c or non_c_max[i], "R correct-source cone consistency")
            flags = (int(protected) | (bm["tied"][i] << 1) | (cm["tied"][i] << 2)
                     | (int(correct) << 3) | (int(one) << 4)
                     | (int(same_bits) << 5) | (int(same_real) << 6)
                     | (non_c_max[i] << 7))
            rows.extend(ROW.pack(flags, order, ce_code, br_code, bit_diff, real_diff))
            dce, dbr = cm["ce"][i]-bm["ce"][i], cm["brier"][i]-bm["brier"][i]
            for group in (("all", "R_original_correct") if protected else ("all",)):
                b = buckets[group]
                b["rows"] += 1
                b["one_logit_bit_contract_rows"] += int(one)
                b["non_target_bit_drift_rows"] += int(bit_diff != 0)
                b["non_target_real_drift_rows"] += int(real_diff != 0)
                b["non_target_changed_words"] += bit_diff
                b["source_tie_rows"] += bm["tied"][i]
                b["candidate_tie_rows"] += cm["tied"][i]
                b["target_F32_order"]["higher" if order > 0 else "lower" if order < 0 else "equal"] += 1
                b["source_correct_lost"] += int(protected and not correct)
                b["source_wrong_repaired"] += int(not protected and correct)
                b["ce_exact"][CODE[ce_code]] += 1
                b["brier_exact"][CODE[br_code]] += 1
                for label, value in (("ce", dce), ("brier", dbr)):
                    b[label+"_float64_difference_sign"][
                        "positive" if value > 0 else "negative" if value < 0 else "zero"] += 1
                    deltas[group][label].append(value)
            self.tick("arm_comparison_rows_completed")
        for group, b in buckets.items():
            for label, values in deltas[group].items():
                b[label+"_difference_estimate"] = {
                    "mean": math.fsum(values)/len(values) if values else None,
                    "min": min(values) if values else None,
                    "max": max(values) if values else None,
                    "rigorous_error_enclosure": False,
                    "uncertainty": "UNENCLOSED_FLOAT64_ESTIMATE_NOT_STRICT_GATE"}
        R = buckets["R_original_correct"]
        need(R["rows"] > 0, "nonempty original correct set")
        source_conf, current_conf = bm["confusion"], cm["confusion"]
        counts = [sum(r) for r in source_conf]
        need(all(n > 0 for n in counts), "ten classes present")
        gain = sum((Fraction(current_conf[j][j]-source_conf[j][j], counts[j])
                    for j in range(K)), Fraction())/K
        retention = all(50*(source_conf[j][j]-current_conf[j][j]) <= counts[j] for j in range(K))
        ce_gate, br_gate = self.exact_gate(R["ce_exact"]), self.exact_gate(R["brier_exact"])
        label_gate = "PASS" if not R["source_correct_lost"] else "FAIL"
        joint = "FAIL" if "FAIL" in (ce_gate, br_gate, label_gate) else (
            "UNRESOLVED" if "UNRESOLVED" in (ce_gate, br_gate) else "PASS")
        old = case["arms"][arm]
        need(buckets["all"]["source_correct_lost"] == old["original_correct_lost"]
             and buckets["all"]["source_wrong_repaired"] == old["original_wrong_repaired"],
             "retained paired outcome metadata differs")
        return {"arm": arm, "weight_sha256": old["weight_sha256"],
            "nominal_parameter_support": "one_diagnosed_row" if arm in ROW_ARMS else "all_readout_weights",
            "selected_before_original_test": old["selection"],
            "same_source_artifact": old["weight_sha256"] == case["arms"]["source"]["weight_sha256"],
            "buckets": buckets,
            "R_label_gate": label_gate, "R_exact_CE_gate": ce_gate,
            "R_exact_Brier_gate": br_gate, "R_joint_gate": joint,
            "rational_2pp_retention": retention,
            "class_denominators": counts,
            "per_class_net_correct_change": [current_conf[j][j]-source_conf[j][j] for j in range(K)],
            "non_target_drift_scope": (
                "OBSERVED_F32_NON_TARGET_DRIFT_NOT_A_SINGLE_LOGIT_FAMILY; "
                "prior frozen parameter/hidden checks are provenance, not reexecuted; "
                "rounding mechanism is not newly diagnosed"
                if arm in ROW_ARMS and buckets["all"]["non_target_bit_drift_rows"]
                else "NONE_OBSERVED_IN_NOMINAL_ROW_ARM" if arm in ROW_ARMS
                else "MULTIROW_ARM_NOT_ASSUMED_SINGLE_LOGIT"),
            "rational_paper_style_positive_gain_and_retention": bool(gain > 0 and retention),
            "balanced_accuracy_gain_exact": str(gain),
            "original_test_gate_diagnostic_only": old["test_gate_diagnostic_only"],
            "original_test_gate_is_not_rewritten": True,
            "numeric_means": {"CE": cm["mean_ce_estimate"], "Brier": cm["mean_brier_estimate"]},
            "numeric_original_mean_difference": {
                "CE": cm["mean_ce_estimate"]-old["metrics"]["CE"],
                "Brier": cm["mean_brier_estimate"]-old["metrics"]["Brier_sum_classes"]},
            "numeric_comparison_is_not_a_proof": True}

    def process_case(self, outer, case):
        self.case, self.phase = case["id"], "case_intent"
        self.ledger({"phase": "case_intent", "case": self.case,
            "npz_sha256": case["npz"]["sha256"], "maximum_sample_arm_comparisons": 70000})
        labels, arrays = self.load_case(outer, case)
        self.phase = "frozen_logit_descriptive_metrics"
        metrics = {}
        for digest, (words, values) in arrays.items():
            observed = self.metrics(labels, words, values)
            expected = [v["metrics"]["confusion"] for v in case["arms"].values()
                        if v["weight_sha256"] == digest]
            need(expected and all(observed["confusion"] == v for v in expected),
                 "first-index argmax confusion differs from retained metadata")
            metrics[digest] = observed
        source = case["arms"]["source"]["weight_sha256"]
        self.phase = "frozen_baseline_non_c_order"
        non_c_max = bytearray()
        source_words = arrays[source][0]
        c = case["diagnosed_row"]
        for i, y in enumerate(labels):
            if i % 256 == 0:
                self.deadline()
            self.tick("baseline_non_c_order_rows")
            target_key = f32_order_key(source_words[i*K+y])
            non_c_max.append(int(y != c and all(
                target_key >= f32_order_key(source_words[i*K+j])
                for j in range(K) if j != c)))
        self.phase = "frozen_sample_arm_comparisons"
        records, binary = [], bytearray()
        for arm in ARMS:
            digest = case["arms"][arm]["weight_sha256"]
            records.append(self.compare(case, arm, labels, arrays[source], arrays[digest],
                                        metrics[source], metrics[digest], non_c_max, binary))
        need(len(binary) == len(ARMS)*N*ROW.size, "fixed row evidence extent")
        row_spec = self.write(self.case+"_ROW_FLAGS.bin", binary)
        answer = {"case": self.case, "dataset": case["dataset"],
            "diagnosed_row_from_original_metadata": case["diagnosed_row"],
            "source_classifier_weight_sha256": source, "npz": case["npz"],
            "unique_logit_arrays": len(arrays), "labels_payload_sha256": sha(labels),
            "R_defined_by_retained_F32_source_first_argmax": True,
            "baseline_mean_estimates": {"CE": metrics[source]["mean_ce_estimate"],
                                       "Brier": metrics[source]["mean_brier_estimate"]},
            "row_flags": row_spec, "arms": records}
        self.document(self.case+"_RESULT.json", answer)
        self.results.append(answer)
        self.tick("cases_completed")
        self.ledger({"phase": "case_completed", "case": self.case, "counters": self.counters})

    def execute(self):
        with ExitStack() as stack:
            archives = {a["file"]: self.checked_archive(stack, a) for a in self.plan["archives"]}
            for case in self.plan["cases"]:
                self.deadline()
                self.process_case(archives[case["npz"]["archive"]], case)
        for key, expected in self.plan["complete_counts"].items():
            need(self.counters[key] == expected, "completed fixed work count: "+key)
        self.deadline()

    def finish(self, status, error):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.document("INPUT_AUDIT.json", {"plan_sha256": self.plan_sha,
            "phase": self.phase, "case": self.case, "counters": self.counters,
            "headers": self.headers, "labels_payload_hashes": self.label_hashes,
            "opaque_archives_hashed_only": True, "checkpoint_members_opened": 0})
        method_summary = {}
        for arm in ARMS:
            entries = [next(v for v in c["arms"] if v["arm"] == arm) for c in self.results]
            method_summary[arm] = {
                "completed_cases": len(entries),
                "validation_accepts_already_frozen": sum(v["selected_before_original_test"]["validation_accepted"] for v in entries),
                "original_test_paper_gate_passes": sum(v["original_test_gate_diagnostic_only"] for v in entries),
                "rational_2pp_joint_gate_passes": sum(v["rational_paper_style_positive_gain_and_retention"] for v in entries),
                "R_joint_gate_counts": {g: sum(v["R_joint_gate"] == g for v in entries) for g in ("PASS", "FAIL", "UNRESOLVED")},
                "R_rows_image_model_pairs": sum(v["buckets"]["R_original_correct"]["rows"] for v in entries),
                "R_certified_CE_worsened_image_model_pairs": sum(v["buckets"]["R_original_correct"]["ce_exact"]["worsened"] for v in entries),
                "R_certified_Brier_worsened_image_model_pairs": sum(v["buckets"]["R_original_correct"]["brier_exact"]["worsened"] for v in entries)}
        result = {"schema": "ninecase-retained-logit-pointwise-gates-v1", "status": status,
            "error": error, "plan_sha256": self.plan_sha, "counters": self.counters,
            "cases": self.results, "method_summary": method_summary,
            "wall_seconds": time.monotonic()-self.started,
            "scope": "posthoc fixed historical test logits; not a fresh holdout",
            "same_dataset_images_shared_across_models": True,
            "case_counts_are_correlated_image_model_pairs": True,
            "new_confidence_intervals_or_independent_trial_claims": False,
            "test_based_reselection_or_retry": False,
            "parameters_or_original_evidence_modified": False}
        result_spec = self.document("RESULTS.json", result)
        manifest = dict(self.files)
        ledger = (self.out/"WORK_LEDGER.jsonl").read_bytes()
        manifest["WORK_LEDGER.jsonl"] = {"bytes": len(ledger), "sha256": sha(ledger)}
        self.document("OUTPUT_MANIFEST.json", {"files": manifest, "status": status})
        if status == "COMPLETE":
            self.document("COMPLETE.json", {"status": status, "result": result_spec,
                "plan_sha256": self.plan_sha, "completed_without_new_forward": True})
        print(json.dumps({"status": status, "result": result_spec, "counters": self.counters},
                         sort_keys=True, allow_nan=False))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plan", required=True)
    p.add_argument("--plan-sha256", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    with regular(a.plan, None, 262144) as f:
        raw = f.read()
    need(sha(raw) == a.plan_sha256, "plan SHA")
    plan = json.loads(raw)
    need(plan["schema"] == "ninecase-posthoc-pointwise-gate-plan-v1"
         and plan["status"] == "FROZEN_NO_EXECUTION_YET", "plan identity")
    need(sha(Path(__file__).read_bytes()) == plan["source"]["sha256"], "source SHA")
    need(str(Path(a.out)) == plan["out"] and Path(a.out).is_absolute(), "one fixed output")
    need(list(sys.version_info[:3]) == plan["runtime"]["python_version"]
         and sys.byteorder == "little" and array("I").itemsize == 4
         and array("f").itemsize == 4 and struct.pack("<f", 1.0) == b"\x00\x00\x80\x3f",
         "fixed binary32 host representation")
    need(len(os.sched_getaffinity(0)) == 1, "one CPU affinity")
    need(resource.getrlimit(resource.RLIMIT_AS) == (448*1024**2,)*2
         and resource.getrlimit(resource.RLIMIT_CPU) == (44, 44),
         "exact remote child address-space and CPU caps")
    need(shutil.disk_usage(Path(a.out).parent).free >= 256*1024**2, "minimum free disk 256MiB")
    out = Path(a.out)
    out.mkdir(mode=0o700, exist_ok=False)
    r = Run(out, plan, a.plan_sha256)
    r.document("ATTEMPT.json", {"request_id": plan["request_id"], "plan_sha256": a.plan_sha256,
        "no_retry": True, "maximum_cases": 9, "original_test_already_exposed": True})
    r.ledger({"phase": "attempt_admitted", "request_id": plan["request_id"],
              "counters": r.counters})
    status, error = "FAILED", None
    def timeout(signum, frame):
        raise TimeoutError("fixed diagnostic alarm")
    signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(signal.ITIMER_REAL, 42)
    try:
        r.execute()
        status = "COMPLETE"
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc)[:2048],
                 "phase": r.phase, "case": r.case}
    try:
        r.finish(status, error)
    except BaseException as exc:
        print(json.dumps({"status": "FINALIZATION_FAILED", "prior_status": status,
            "error": type(exc).__name__+": "+str(exc)[:1024], "counters": r.counters},
            sort_keys=True), file=sys.stderr)
        raise
    if status != "COMPLETE":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
