"""Tiny host-only qualification of new row/tie/profile logic, without science.

This never opens a checkpoint/snapshot, instantiates a model, loads the native
image, calls a solver, or repeats the already completed WSP28 qualification.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import time
import numpy as np
from common import (PUBLIC_PROFILE_KEYS, PRIVATE_PROFILE_KEYS, bound, canonical,
                    compare_profile, module, parse, regular, sha, write)
import gate_rows

HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("common.py", "gate_rows.py", "qualify_rows.py")
KERNEL_SHA = "fdfc59856750d36fbb13af423018bafb2767fcdba9304bfc6b1070fb1cab701d"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wsp28-root", type=Path, required=True)
    ap.add_argument("--seal", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    started = time.perf_counter()
    seal_raw = regular(args.seal)
    seal = parse(seal_raw)
    if (seal["schema"] != "wsp32-host-row-source-seal-v1"
            or set(seal["source_sha256"]) != set(SOURCE_NAMES)
            or seal["wsp28_kernel_protocol_sha256"] != KERNEL_SHA):
        raise ValueError("host source seal differs")
    for name, expected in seal["source_sha256"].items():
        bound(HERE / name, expected)
    kernel = parse(bound(args.wsp28_root / "PROTOCOL_FROZEN.json", KERNEL_SHA))
    for name in ("contract.py", "api.py", "reference.py"):
        bound(args.wsp28_root / name, kernel["source_sha256"][name])
    contract = module("contract", args.wsp28_root / "contract.py")
    api = module("api", args.wsp28_root / "api.py")
    reference = module("reference", args.wsp28_root / "reference.py")
    records, failure, assemble_calls = [], None, 0
    try:
        grid = F(1, contract.MARGIN_SCALE)
        cases = (
            ("zero_weak", F(0), False, True, True),
            ("zero_strict", F(0), True, False, False),
            ("positive_half_grid_strict", grid / 2, True, True, False),
            ("positive_grid_strict", grid, True, True, True),
            ("negative_half_grid_weak", -grid / 2, False, False, False),
            ("negative_grid_strict", -grid, True, False, False),
        )
        for name, gap, strict, semantic_expected, native_contract_expected in cases:
            target, competitor = (1, 0) if strict else (0, 1)
            semantic = gate_rows.tie_pass(target, competitor, gap)
            packet = api.encode_row(api.point_row((), (), gap,
                gate_rows.terminal_threshold(strict, contract.MARGIN_SCALE)))
            oracle = reference.bounds(api.decode_valid_packet(packet))
            okay = (semantic == semantic_expected and oracle["accepted"] == native_contract_expected
                    and oracle["lower"] <= gap <= oracle["upper"]
                    and oracle["upper"] - oracle["lower"] <= grid)
            if not okay:
                raise AssertionError("terminal tie/grid case failed: " + name)
            records.append(dict(case=name, pass_check=True, semantic=semantic,
                                host_interval_accepted=oracle["accepted"], native_called=False))
        packet = api.encode_row(api.point_row((F(1, 3),), (F(1, 32),), F(1, 16), F(1, 65536)))
        oracle = reference.bounds(api.decode_valid_packet(packet))
        gap = F(5, 96)
        width_bound = F(17, 16 * contract.COEFFICIENT_SCALE) + grid
        if not (oracle["lower"] <= gap <= oracle["upper"] and oracle["accepted"]
                and oracle["upper"] - oracle["lower"] <= width_bound):
            raise AssertionError("one-term exact interval enclosure failed")
        records.append(dict(case="one_term_rational_enclosure", pass_check=True, native_called=False))
        if F(.2) - F(-.1) == F(.2 - (-.1)):
            raise AssertionError("stored-word subtraction distinction did not hold")
        records.append(dict(case="actual_word_delta_not_rounded_subtraction", pass_check=True))
        H = np.zeros((2, 49), dtype=np.float64)
        H[:, -1] = 1.
        H[0, 0] = 1. / 3.
        scores = np.zeros((2, 6), dtype=np.float64)
        scores[0, 4], scores[0, 5] = .25, -.25
        theta = np.zeros((3, 49), dtype=np.float64)
        updated = theta.copy()
        updated[0, 0] = 1. / 32.
        delta = tuple(F(float(n)) - F(float(o)) for n, o in zip(
            updated.ravel(), theta.ravel(), strict=True))
        synthetic = dict(H=H, base_scores=scores,
            action_map=[[0, 1, 2, 4, 5], [0, 1, 2, 3, 4, 5]],
            target=np.asarray([1, 0], dtype=np.int64))
        protocol = dict(required_margin="1/65536", comparison_structure=dict(
            editable_comparisons=7, fixed_terminal_comparisons=2,
            strict_tie_comparisons=1, weak_tie_comparisons=6, exact_row_width=147))
        assemble_calls += 1
        groups, identity = gate_rows.assemble([synthetic], theta, updated, delta,
                                              protocol, contract.MARGIN_SCALE)
        first = groups["Q"][0]
        if not (first["meta"]["target"] == 1 and first["meta"]["competitor"] == 0
                and first["gap"] == F(float(H[0, 0])) / 32
                and first["coefficients"][0] == -F(float(H[0, 0]))
                and all(x["gap"] == 0 and x["threshold"] == 0
                        for x in groups["terminal"])):
            raise AssertionError("synthetic comparison assembly orientation failed")
        records.append(dict(case="two_synthetic_state_assembly", pass_check=True,
                            identity=identity, actual_model=False))
        public = {k: None for k in PUBLIC_PROFILE_KEYS}
        private = {k: None for k in PRIVATE_PROFILE_KEYS}
        public["loaded_libraries"] = dict(status="available",
            files=[dict(name="libm.so", bytes=1, sha256="a" * 64)])
        public["libc_version"] = ("glibc", "host-fixture")
        private["numpy_show_config"] = dict(value=("serialized", "tuple"))
        expected_public, expected_private = parse(canonical(public)), parse(canonical(private))
        same = compare_profile(public, private, expected_public, expected_private)
        changed = copy.deepcopy(public)
        changed["loaded_libraries"]["files"][0]["sha256"] = "b" * 64
        mismatch = compare_profile(changed, private, expected_public, expected_private)
        if (not same["all_declared_profile_gates_pass"]
                or mismatch["all_declared_profile_gates_pass"]):
            raise AssertionError("profile identity fail-closed gate failed")
        records.append(dict(case="profile_persisted_json_pass_changed_binary_fail", pass_check=True))
    except Exception as error:
        failure = dict(exception=type(error).__name__, message=str(error))
    report = dict(schema="wsp32-host-row-qualification-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        all_pass=failure is None and len(records) == 10, checks_passed=len(records),
        checks=records, failure=failure, source_sha256=seal["source_sha256"],
        source_seal_sha256=sha(seal_raw), wsp28_kernel_protocol_sha256=KERNEL_SHA,
        model_calls=0, native_calls=0, solver_calls=0, checkpoint_weight_reads=0,
        snapshot_loaded=False, synthetic_assemble_calls=assemble_calls,
        already_completed_native_qualification_repeated=False,
        scope="new host row, tie, stored-word and profile logic only",
        wall_seconds=time.perf_counter() - started)
    write(args.output, report)
    print(canonical(dict(all_pass=report["all_pass"], checks_passed=len(records),
                         model_calls=0, native_calls=0, solver_calls=0)))
    raise SystemExit(0 if report["all_pass"] else 1)


if __name__ == "__main__":
    main()
