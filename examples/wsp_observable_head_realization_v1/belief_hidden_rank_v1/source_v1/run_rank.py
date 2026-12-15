"""One frozen retained-H modular rank audit. Preparation does not execute this file."""
from pathlib import Path
from array import array
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
import resource
import signal
import shutil
import stat
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
REQUEST = "wsp-belief-hidden-rank-65537-20261215-5177-v1"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}

def parse(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def bad(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)

def stable(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read(path, expected=None, cap=16*1024*1024):
    path = Path(path)
    need(path.is_absolute(), "absolute input path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap, "regular bounded file")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(cap + 1)
        need(stable(before) == stable(os.fstat(fd)) and len(raw) <= cap, "stable bounded read")
        if expected is not None:
            need(pin(raw) == expected, "complete input byte identity")
        return raw
    finally:
        os.close(fd)

class Output:
    def __init__(self, path):
        self.root = Path(path)
        need(self.root.is_absolute(), "absolute unique output")
        self.root.mkdir(exist_ok=False)
        (self.root / "private").mkdir(exist_ok=False)
        self.files = {}
        self.bytes = 0
    def save(self, name, obj):
        need(name not in self.files and name in {
            "STARTED.json", "QUALIFICATION.json", "INPUT_AUDIT.json", "RESULTS.json",
            "OUTPUT_MANIFEST.json", "private/MINOR_CERTIFICATE.json"}, "output whitelist")
        raw = (canonical(obj) + "\n").encode()
        need(len(raw) <= 1024*1024 and self.bytes + len(raw) <= 2*1024*1024, "output cap")
        fd = os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        self.files[name] = pin(raw)
        self.bytes += len(raw)

def load_classes(raw, inputs, counts, check):
    expected = inputs["class_certificate"]
    pairs = []
    seen = set()
    class_hashes = set()
    worlds = list(inputs["hidden_files"])
    offsets = {}
    at = 0
    for name in worlds:
        offsets[name] = at
        at += inputs["hidden_files"][name]["rows"]
    logical = 0
    hh = hashlib.sha256()
    pair_hash = hashlib.sha256()
    previous_anchor = -1
    classes = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        while True:
            check()
            line = f.readline(1024*1024 + 1)
            if not line:
                break
            logical += len(line)
            need(len(line) <= 1024*1024 and logical <= expected["logical_bytes"], "class logical extent")
            hh.update(line)
            row = parse(line)
            counts["class_JSONL_records_decoded"] += 1
            if counts["class_JSONL_records_decoded"] == 1:
                need(row == {"schema": "retained-belief-class-diagnostics-v1"}, "class header")
                continue
            need(row["ordinal"] == classes and type(row["members"]) is list and
                 0 < len(row["members"]) <= 21, "fixed class ordinal/extent")
            cb = row["CB"]
            need(type(cb) is str and digest(cb.encode()) == row["CB_sha256"], "class key identity")
            key = parse(cb)
            need(type(key) is list and len(key) == 4 and
                 key[:3] == ["fit53-nongru-belief-information-v1",
                             inputs["parent_canonical_sha256"], 6], "class parent/target identity")
            need(row["CB_sha256"] not in class_hashes, "unique information class")
            class_hashes.add(row["CB_sha256"])
            members = []
            ordinals = []
            for loc in row["members"]:
                need(type(loc) is list and len(loc) == 2 and type(loc[0]) is str and
                     loc[0] in offsets and type(loc[1]) is int and
                     0 <= loc[1] < inputs["hidden_files"][loc[0]]["rows"], "bounded class member")
                name, index = loc
                identity = (name, index)
                need(identity not in seen, "each retained state belongs once")
                seen.add(identity)
                members.append(identity)
                ordinals.append(offsets[name] + index)
            need(ordinals == sorted(ordinals) and ordinals[0] > previous_anchor, "original class/member order")
            previous_anchor = ordinals[0]
            for member in members[1:]:
                item = (classes, row["CB_sha256"], members[0], member)
                pairs.append(item)
                encoded = (canonical(item) + "\n").encode()
                pair_hash.update(encoded)
            classes += 1
            need(classes <= 4986 and len(pairs) <= 10080 and len(seen) <= 15066, "fixed coverage caps")
    need(logical == expected["logical_bytes"] and hh.hexdigest() == expected["logical_sha256"]
         and counts["class_JSONL_records_decoded"] == 4987 and classes == 4986 and
         len(seen) == 15066 and len(pairs) == 10080 and at == 15066, "complete original membership")
    counts["all_members_validated"] = len(seen)
    counts["all_classes_validated"] = classes
    counts["scheduled_anchor_differences"] = len(pairs)
    return pairs, pair_hash.hexdigest()

def decode_hidden(raws, inputs, core, counts, check):
    result = {}
    need(array("I").itemsize == 4, "four-byte modular storage")
    for name, raw in raws.items():
        values = array("I")
        n = inputs["hidden_files"][name]["rows"]
        need(len(raw) == n * 49 * 8, "H49 row-major extent")
        for i in range(n):
            if i % 64 == 0:
                check()
            words = struct.unpack_from("<49Q", raw, i * 392)
            need(words[48] == core.ONE, "exact +1 appended bias")
            for word in words[:48]:
                values.append(core.hidden_residue(word))
            counts["hidden_rows_decoded"] += 1
            counts["hidden_words_decoded"] += 49
        result[name] = values
    need(counts["hidden_rows_decoded"] == 15066 and counts["hidden_words_decoded"] == 738234,
         "complete captured H decode")
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", required=True)
    parser.add_argument("--binding-sha256", required=True)
    args = parser.parse_args()
    started, cpu0 = time.monotonic(), time.process_time()
    binding_raw = read(args.binding, cap=8192)
    need(digest(binding_raw) == args.binding_sha256, "external binding SHA")
    binding = parse(binding_raw)
    need(binding["request_id"] == REQUEST, "unique fixed request")
    need(sys.version_info[:2] in ((3,12),(3,13)), "admitted CPython")
    need(binding["cpu"] in os.sched_getaffinity(0), "available bound CPU")
    os.sched_setaffinity(0, {binding["cpu"]})
    resource.setrlimit(resource.RLIMIT_AS, (512*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CPU, (45,45))
    def expired(*_):
        raise TimeoutError("55 second hard alarm")
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(55)
    def check():
        if time.monotonic() - started > 40:
            raise TimeoutError("40 second scientific acceptance deadline")
    need(shutil.disk_usage(Path(binding["out"]).parent).free >= 256*1024*1024,
         "256 MiB output admission")
    output = Output(binding["out"])
    counts = {k:0 for k in ("input_file_reads_started", "input_file_reads_completed",
        "input_bytes_hashed", "class_JSONL_records_decoded", "all_members_validated",
        "all_classes_validated", "scheduled_anchor_differences", "hidden_rows_decoded",
        "hidden_words_decoded", "anchor_differences_examined", "selected_minor_rows",
        "modular_elimination_coordinate_updates", "model_calls", "DP_calls",
        "solver_calls", "native_calls", "new_hidden_capture", "checkpoint_reads",
        "target_array_reads", "bank_reconstruction", "class_metric_values_used",
        "rank_arithmetic_dispatch_started", "anchor_differences_started",
        "basis_rows_stored_at_finalization")}
    witness = None
    result = {"schema":"retained-belief-hidden-rank-result-v1",
              "request_id":REQUEST, "status":"STARTED", "counts":counts,
              "exact_reference_H_only":True, "original_machine_or_unknown_law_exclusion":False}
    output.save("STARTED.json", {"request_id":REQUEST, "binding":pin(binding_raw),
                               "source_seal_sha256":binding["source_seal_sha256"],
                               "original_scientific_runs_reexecuted":0})
    try:
        seal_raw = read(HERE/"SOURCE_SEAL.json", cap=65536)
        need(digest(seal_raw) == binding["source_seal_sha256"], "source seal")
        seal = parse(seal_raw)
        for name, expected in seal["files"].items():
            need("/" not in name and name not in (".",".."), "flat source whitelist")
            read(HERE/name, expected)
        read(sys.executable, binding["python_elf"], cap=32*1024*1024)
        protocol = parse(read(HERE/"RANK_PROTOCOL.json"))
        need(protocol["request_id"] == REQUEST and protocol["fixed_prime"] == 65537
             and protocol["maximum_anchor_differences"] == 10080, "protocol identity")
        inputs = parse(read(HERE/"INPUT_PINS.json"))
        expected = inputs["class_certificate"]["original_gzip"]
        def data_read(path, expected):
            check()
            counts["input_file_reads_started"] += 1
            raw = read(path, expected)
            counts["input_file_reads_completed"] += 1
            counts["input_bytes_hashed"] += len(raw)
            return raw
        class_raw = data_read(binding["class_gzip"], expected)
        capture = Path(binding["capture_root"])
        for name, expected in inputs["capture_metadata"].items():
            data_read(capture/name, expected)
        raws = {}
        for name, rec in inputs["hidden_files"].items():
            raws[name] = data_read(capture/rec["relative_path"], rec["identity"])
        need(counts["input_file_reads_completed"] == 35 and
             counts["input_bytes_hashed"] == 6815559, "fixed minimal input budget")
        spec = importlib.util.spec_from_file_location("frozen_modular_minor", HERE/"modular_minor.py")
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        output.save("QUALIFICATION.json", core.qualify(check))
        pairs, pair_sha = load_classes(class_raw, inputs, counts, check)
        residues = decode_hidden(raws, inputs, core, counts, check)
        output.save("INPUT_AUDIT.json", {"counts":dict(counts),
            "complete_membership_checked_before_rank":True,
            "pair_order_sha256":pair_sha, "input_pins":pin(read(HERE/"INPUT_PINS.json")),
            "capture_provenance":"local H from the original completed capture; no old ROG H identity"})
        counts["rank_arithmetic_dispatch_started"] = 1
        witness = core.RankWitness(48)
        for ordinal, cb_sha, anchor, member in pairs:
            check()
            a, b = residues[anchor[0]], residues[member[0]]
            ai, bi = anchor[1] * 48, member[1] * 48
            values = [(b[bi+j] - a[ai+j]) % core.P for j in range(48)]
            identity = {"class_ordinal":ordinal, "CB_sha256":cb_sha,
                        "anchor":list(anchor), "member":list(member)}
            added = witness.add(values, identity, check)
            counts["anchor_differences_examined"] = witness.rows_examined
            counts["modular_elimination_coordinate_updates"] = witness.elimination_updates
            counts["selected_minor_rows"] = len(witness.selected)
            need(witness.rows_examined <= 10080 and witness.elimination_updates <= 23224320,
                 "bounded fixed modular work")
            if added:
                selected = witness.selected[-1]
                selected["anchor_48_words_le_hex"] = [
                    raws[anchor[0]][anchor[1]*392+j*8:anchor[1]*392+j*8+8].hex()
                    for j in range(48)]
                selected["member_48_words_le_hex"] = [
                    raws[member[0]][member[1]*392+j*8:member[1]*392+j*8+8].hex()
                    for j in range(48)]
            if len(witness.selected) == 48:
                break
        check()
        full = len(witness.selected) == 48
        result.update(status=("NONZERO_48_MINOR_CERTIFIED" if full else
                              "NO_FULL_MINOR_CERTIFICATE_AT_FIXED_PRIME"),
                      rank_lower_bound=len(witness.selected),
                      rational_hidden_rank_exact=(48 if full else None),
                      all_scheduled_differences_examined=(witness.rows_examined == 10080),
                      rank_deficiency_claim=False,
                      only_bias_exact_invariant_readout_proven=full,
                      approximate_invariance_or_conditioning_certified=False,
                      same_CB_membership_source_trust_separate=True,
                      pair_order_sha256=pair_sha)
    except BaseException as exc:
        result.update(status="FAILED_OR_INCOMPLETE", error_type=type(exc).__name__,
                      error=str(exc), rank_deficiency_claim=False,
                      only_bias_exact_invariant_readout_proven=False)
    finally:
        if witness is not None:
            counts["anchor_differences_started"] = witness.rows_examined
            counts["basis_rows_stored_at_finalization"] = len(witness.selected)
            cert = witness.certificate()
            cert.update(schema="retained-H-dyadic-modular-minor-certificate-v1",
                        request_id=REQUEST,
                        delta_definition="member_hidden48 minus first_class_member_hidden48",
                        input_pins_sha256=digest(read(HERE/"INPUT_PINS.json")),
                        no_float_subtraction=True, no_adaptive_prime=True,
                        full_rank_claim=result["status"] == "NONZERO_48_MINOR_CERTIFIED")
            output.save("private/MINOR_CERTIFICATE.json", cert)
        result["scientific_elapsed_before_final_evidence_seconds"] = time.monotonic()-started
        result["scientific_CPU_before_final_evidence_seconds"] = time.process_time()-cpu0
        result["separate_owner_deadline_exit_and_reap_required"] = True
        output.save("RESULTS.json", result)
        output.save("OUTPUT_MANIFEST.json", {"schema":"rank-output-manifest-v1",
                                            "files":dict(output.files)})
        signal.alarm(0)
    return 0 if result["status"] in ("NONZERO_48_MINOR_CERTIFIED",
                                    "NO_FULL_MINOR_CERTIFICATE_AT_FIXED_PRIME") else 1

if __name__ == "__main__":
    raise SystemExit(main())
