"""One-shot qualification of the three unchanged joint-bias design modules.
Only synthetic fractions/word encodings. No actual graph/model/provider/native.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from fractions import Fraction as F
import wordbox as w
import bound_certificate as c
import bounded_oracle as o

PINS = {
 "wordbox.py": (5779, "246b711408b2178931a3c7cd00646666a89f572d877cd670ff2ecf18bf7c22b7"),
 "bound_certificate.py": (7963, "8bb52fe01e1bc7ef43106cfce862639623585d69eea8a2bcfccf57a75d0c4782"),
 "bounded_oracle.py": (2243, "6b0908f5552d50987570592296c91e789a00127a35c0e8c702b7be0ebba72b7b"),
}
NAMES = ("ordered_keys", "radius_zero", "radius_closed", "nan_word",
 "infinite_word", "key_overflow", "RNE_tie_even_down", "RNE_tie_even_up",
 "signed_RNE", "subnormal_half", "subnormal_normal_boundary", "zero_addition",
 "overflow", "earlier_action_tie", "later_action_tie",
 "single_state_endpoint_witness", "cross_state_incompatibility", "negative_DAG",
 "source_fee", "upper_counterexample", "tree_partition", "tree_hole_duplicate",
 "prune_counterexample", "budget_frontier")
CAPS = {"cases": 24, "synthetic_oracle_DP": 3, "synthetic_state_rows": 12,
        "binary64_word_operations": 512, "word_decoding_entries": 4096}
# "word operations" are actual invocations of RNE addition or RNE rounding.
# add_word calls round_word: both are counted. Decoding/key/interval-search
# calls are separately counted and bounded, not silently labelled arithmetic.
WORD_OP_CODES = {w.add_word.__code__, w.round_word.__code__}
DECODE_CODES = {w.word.__code__, w.value.__code__, w.key.__code__,
               w.from_key.__code__, w.parse_key.__code__}
ZERO, NEGZERO = 0, 1 << 63
ONE, NEXT_ONE, NEXT_EVEN = 0x3ff0000000000000, 0x3ff0000000000001, 0x3ff0000000000002
MINUS_ONE = ONE | NEGZERO
ZK, NZK = 1 << 63, (1 << 63) - 1

def require(ok, text):
    if not ok:
        raise AssertionError(text)

def reject(fn, allowed=(ValueError, OverflowError)):
    try:
        fn()
    except allowed as exc:
        return type(exc).__name__
    raise AssertionError("required refusal did not occur")

def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()

def save(out, name, obj):
    raw = canonical(obj)
    require(len(raw) <= 65536, "small qualification output")
    target = out / name
    with target.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"name": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def view(legal, t=(ZERO, ZERO, ZERO), terminal=(ZERO, ZERO)):
    return {"t3": [w.hexword(x) for x in t],
            "fixed": {"0": w.hexword(ZERO), "4": w.hexword(terminal[0]),
                      "5": w.hexword(terminal[1])},
            "mask": [a in legal for a in range(6)]}

def box0():
    return ((ZK, ZK), (ZK, ZK), (ZK, ZK))

def serial_box(b):
    return [[str(lo), str(hi)] for lo, hi in b]

def run(out):
    started = time.monotonic()
    source = {}
    base = Path(__file__).resolve().parent
    for name, (size, sha) in PINS.items():
        raw = (base / name).read_bytes()
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha,
                "unchanged source: " + name)
        source[name] = {"bytes": size, "sha256": sha}
    save(out, "SOURCE_BINDING.json", source)
    counts = {k: 0 for k in CAPS}
    done, saved, active = [], [], None
    oracle_ledger, intents = {}, []
    def check():
        require(time.monotonic() - started < 18, "qualification wall acceptance")
        for name, cap in CAPS.items():
            require(counts[name] <= cap, "qualification cap: " + name)
    def profile(frame, event, arg):
        if event == "call":
            code = frame.f_code
            if code in WORD_OP_CODES:
                counts["binary64_word_operations"] += 1
                require(counts["binary64_word_operations"] <= 512, "word operation cap")
            elif code in DECODE_CODES:
                counts["word_decoding_entries"] += 1
                require(counts["word_decoding_entries"] <= 4096, "word decoding cap")
    def dp(rows, allowed):
        counts["synthetic_oracle_DP"] += 1
        counts["synthetic_state_rows"] += len(rows)
        check()
        def retain(intent):
            intents.append(intent)
            save(out, "DP_INTENT_%02d.json" % len(intents), intent)
        return o.upper(rows, allowed, oracle_ledger, check, retain)
    def finish(name, details=None):
        nonlocal active
        require(name == NAMES[len(done)], "fixed case order")
        counts["cases"] += 1
        check()
        record = {"ordinal": len(done)+1, "name": name, "status": "PASS",
                  "details": details or {}, "counts": dict(counts)}
        saved.append(save(out, "CASE_%02d.json" % (len(done)+1), record))
        done.append(name)
        active = None
    def begin(name):
        nonlocal active
        active = name
        require(name == NAMES[len(done)], "case sequence")
        check()
    sys.setprofile(profile)
    try:
        begin("ordered_keys")
        require(w.from_key(w.MIN_KEY) == 0xffefffffffffffff and
                w.from_key(w.MAX_KEY) == 0x7fefffffffffffff, "finite endpoints")
        require(NZK + 1 == ZK and w.value(NEGZERO) == w.value(ZERO), "signed zero adjacency")
        finish(active)

        begin("radius_zero")
        require(w.radius_interval(ZERO, F(0)) == (NZK, ZK), "closed zero radius retains both")
        finish(active)

        begin("radius_closed")
        lo, hi = w.radius_interval(ONE, F(1, 16))
        require(w.value(w.from_key(lo)) == F(15, 16) and
                w.value(w.from_key(hi)) == F(17, 16), "closed exact radius ends")
        require(w.radius_interval(1, F(0)) == (w.key(1), w.key(1)), "subnormal parent")
        finish(active)

        begin("nan_word")
        reject(lambda: w.word("7ff8000000000000"))
        finish(active)

        begin("infinite_word")
        for text in ("7ff0000000000000", "fff0000000000000"):
            reject(lambda text=text: w.word(text))
        finish(active)

        begin("key_overflow")
        reject(lambda: w.parse_key(str(w.MIN_KEY-1)))
        reject(lambda: w.parse_key(str(w.MAX_KEY+1)))
        reject(lambda: w.parse_key(ZK))
        finish(active)

        begin("RNE_tie_even_down")
        require(w.round_word(F(1)+F(1, 1 << 53)) == ONE, "even lower normal")
        finish(active)

        begin("RNE_tie_even_up")
        require(w.round_word(F(1)+F(3, 1 << 53)) == NEXT_EVEN, "odd lower normal")
        finish(active)

        begin("signed_RNE")
        require(w.round_word(-F(1)-F(1, 1 << 53)) == (ONE | NEGZERO) and
                w.round_word(-F(1)-F(3, 1 << 53)) == (NEXT_EVEN | NEGZERO),
                "negative tie mirrors")
        finish(active)

        begin("subnormal_half")
        require(w.round_word(F(1, 1 << 1075)) == ZERO and
                w.round_word(-F(1, 1 << 1075)) == NEGZERO, "signed half minimum")
        finish(active)

        begin("subnormal_normal_boundary")
        require(w.round_word(F(1, 1 << 1022)-F(1, 1 << 1075)) ==
                0x0010000000000000, "even smallest normal")
        finish(active)

        begin("zero_addition")
        require(w.add_word(NEGZERO, NEGZERO) == NEGZERO and
                w.add_word(ZERO, NEGZERO) == ZERO and
                w.add_word(ONE, MINUS_ONE) == ZERO, "IEEE exact zeros")
        finish(active)

        begin("overflow")
        s = view({1}, t=(0x7fefffffffffffff, ZERO, ZERO))
        b = ((w.MAX_KEY, w.MAX_KEY), (ZK, ZK), (ZK, ZK))
        original = copy.deepcopy((s, b))
        reject(lambda: w.possible_actions(s, b), (OverflowError,))
        require((s, b) == original, "rejected domain not mutated or trimmed")
        finish(active)

        begin("earlier_action_tie")
        require(w.possible_actions(view({0, 1}), box0()) == (0,), "earlier wins tie")
        finish(active)

        begin("later_action_tie")
        require(w.possible_actions(view({1, 4}), box0()) == (1,), "later cannot win tie")
        finish(active)

        begin("single_state_endpoint_witness")
        lo, hi = w.key(MINUS_ONE), w.key(ONE)
        box = ((lo, hi),) * 3
        s = view({1, 2, 3})
        require(w.possible_actions(s, box) == (1, 2, 3), "three locally possible")
        for a in (1, 2, 3):
            keys = [lo, lo, lo]
            keys[a-1] = hi
            require(w.action_at(s, keys) == a, "simultaneous endpoint witness")
        finish(active)

        begin("cross_state_incompatibility")
        s = view({1, 4})
        box = ((lo, hi), (ZK, ZK), (ZK, ZK))
        require(w.possible_actions(s, box) == (1, 4), "both local actions possible")
        # With identical view, action1 requires b>=0 and action4 requires b<0.
        # Relaxed statewise optimum picks action1 then action4. Any shared
        # bias uses the same action at both states and has root value zero.
        rows17 = ({1: (F(1), ((1, F(1)),)), 4: (F(0), ())},
                  {1: (F(-1), ((2, F(1)),)), 4: (F(0), ())},
                  {0: (F(0), ())})
        out17 = dp(rows17, ((1, 4), (1, 4), (0,)))
        require(out17["values_exact"] == ["1", "0", "0"] and
                out17["relaxed_witness_actions"] == [1, 4, 0], "strict relaxation witness")
        for k in (lo, ZK, hi):
            a = w.action_at(s, (k, ZK, ZK))
            require(a in (1, 4), "same shared action")
            root = F(1) + F(-1) if a == 1 else F(0)
            require(root == 0 < F(out17["root_exact"]), "not a realizable relaxed policy")
        require(all((F(1)+F(-1) if a == 1 else F(0)) == 0 for a in (1, 4)),
                "both possible common actions exhausted analytically")
        finish(active, {"relaxed_root": "1", "shared_policy_root": "0",
                        "proof_scope": "identical views force the same action; both common actions checked"})

        begin("negative_DAG")
        rows18 = ({1: (F(-1), ((1, F(1)),)), 4: (F(-5), ())},
                  {2: (F(-1), ((2, F(1)),)), 4: (F(-4), ())},
                  {4: (F(-2), ()), 5: (F(-3), ())})
        allowed18 = ((1, 4), (2, 4), (4, 5))
        out18 = dp(rows18, allowed18)
        require(out18["values_exact"] == ["-4", "-3", "-2"], "negative optimum")
        check18 = c.verify_upper_rows(rows18, allowed18, out18["values_exact"], True)
        require(check18["inequalities"] == 6 and check18["new_DP"] == 0, "substitution only")
        finish(active)

        begin("source_fee")
        views19 = (view({1}), view({4}), view({4}))
        raw19 = (
            {"actions": {"1": {"kind": "continue", "edges": [
                {"child": 1, "probability_word": "4000000000000000",
                 "fee_word": "3fe0000000000000"},
                {"child": 2, "probability_word": "4018000000000000",
                 "fee_word": "bfd0000000000000"}]}}},
            {"actions": {"4": {"kind": "terminal", "reward_word": "4000000000000000"}}},
            {"actions": {"4": {"kind": "terminal", "reward_word": "c000000000000000"}}})
        rows19 = c.normalize_original_rows(raw19, views19)
        require(rows19[0][1] == (F(1, 16), ((1, F(1, 4)), (2, F(3, 4)))),
                "normalize before folding both signed fees")
        out19 = dp(rows19, ((1,), (4,), (4,)))
        require(out19["values_exact"] == ["-15/16", "2", "-2"], "exact folded reward")
        c.verify_upper_rows(rows19, ((1,), (4,), (4,)), out19["values_exact"], True)
        finish(active, {"folded_reward": "1/16", "root": "-15/16"})

        begin("upper_counterexample")
        reject(lambda: c.verify_upper_rows(rows19, ((1,), (4,), (4,)),
                                           ["-1", "2", "-2"]))
        finish(active)

        begin("tree_partition")
        rootbox = ((NZK, ZK), (ZK, ZK), (ZK, ZK))
        axis, cut, left, right = w.split_box(rootbox)
        require((axis, cut) == (0, NZK) and left[0][1]+1 == right[0][0],
                "nonempty exact zero-adjacent partition")
        tree = {"root": "0", "nodes": {
            "0": {"box": serial_box(rootbox), "upper": "2", "bound": ["certificate", "r"],
                  "kind": "split", "axis": axis, "cut": str(cut), "children": ["1", "2"]},
            "1": {"box": serial_box(left), "upper": "2", "bound": ["parent"], "kind": "frontier"},
            "2": {"box": serial_box(right), "upper": "2", "bound": ["parent"], "kind": "frontier"}}}
        checked = {"r": (rootbox, F(2))}
        report = c.verify_partition(tree, rootbox, checked, F(1))
        require(report["gap"] == "1" and report["nodes"] == 3, "complete partition gap")
        finish(active)

        begin("tree_hole_duplicate")
        missing = copy.deepcopy(tree); del missing["nodes"]["2"]
        reject(lambda: c.verify_partition(missing, rootbox, checked, F(1)))
        duplicate = copy.deepcopy(tree); duplicate["nodes"]["0"]["children"] = ["1", "1"]
        reject(lambda: c.verify_partition(duplicate, rootbox, checked, F(1)))
        disconnected = copy.deepcopy(tree)
        disconnected["nodes"]["3"] = copy.deepcopy(tree["nodes"]["1"])
        reject(lambda: c.verify_partition(disconnected, rootbox, checked, F(1)))
        finish(active, {"independent_malformed_trees": 3})

        begin("prune_counterexample")
        bad = copy.deepcopy(tree); bad["nodes"]["1"]["kind"] = "pruned"
        reject(lambda: c.verify_partition(bad, rootbox, checked, F(1)))
        finish(active)

        begin("budget_frontier")
        partial = copy.deepcopy(tree)
        partial["nodes"]["1"].update(upper="0", bound=["certificate", "l"], kind="pruned")
        evidence = {"r": (rootbox, F(2)), "l": (left, F(0))}
        report = c.verify_partition(partial, rootbox, evidence, F(1))
        require(report["upper"] == "2" and report["gap"] == "1" and
                report["frontier"] == 1, "uncomputed child keeps parent bound")
        finish(active)

        sys.setprofile(None)
        require(tuple(done) == NAMES, "all24 fixed cases")
        require(counts["synthetic_oracle_DP"] == 3 and
                counts["synthetic_state_rows"] == 9 and
                oracle_ledger["DP_completed"] == 3 and
                oracle_ledger["state_intents"] == 9 and
                oracle_ledger["action_intents"] == 14 and
                oracle_ledger["edge_intents"] == 6 and
                counts["binary64_word_operations"] == 135, "exact toy counts")
        require(not any(x in sys.modules for x in ("numpy", "scipy", "torch")),
                "no numeric/model dependencies")
        for name, (size, sha) in PINS.items():
            raw = (base / name).read_bytes()
            require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha,
                    "source unchanged after qualification")
        result = {"schema": "joint3-pure-qualification-v1", "status": "PASS_24_FIXED_CASES",
                  "cases_passed": len(done), "case_names": done, "counts": counts,
                  "caps": CAPS, "oracle_counts": oracle_ledger,
                  "word_operation_definition": "all add_word and round_word entries, including nested",
                  "word_decoding_definition": "word/value/key/from_key/parse_key entries while tests run",
                  "source_binding": source, "case_artifacts": saved,
                  "wall_seconds": time.monotonic()-started,
                  "zero_operations": {"actual_world": 0, "model": 0, "solver": 0,
                    "native": 0, "training": 0, "provider": 0, "candidate": 0,
                    "original_data_DP": 0},
                  "scope": "synthetic arithmetic and certificate controls only"}
        identity = save(out, "RESULTS.json", result)
        save(out, "COMPLETE.json", {"status": result["status"], "results": identity})
        print(json.dumps({"status": result["status"], "counts": counts,
                          "results": identity}, sort_keys=True))
        return 0
    except BaseException as exc:
        sys.setprofile(None)
        failure = {"status": "QUALIFICATION_FAILED_OR_INCOMPLETE", "active_case": active,
                   "completed_cases": done, "counts": counts, "oracle_counts": oracle_ledger,
                   "error_type": type(exc).__name__, "error": str(exc)[:4096],
                   "wall_seconds": time.monotonic()-started,
                   "source_binding": source,
                   "no_retry": True}
        try:
            save(out, "FAILURE.json", failure)
        except BaseException as persistence_error:
            print(json.dumps({"failure_persistence": type(persistence_error).__name__,
                              "original_failure": failure}, sort_keys=True), file=sys.stderr)
        raise

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=False, exist_ok=False)
    fd = os.open(out.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return run(out)

if __name__ == "__main__":
    raise SystemExit(main())
