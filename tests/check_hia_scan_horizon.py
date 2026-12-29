# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed-horizon paired SDK projection experiment. No service or rollout.

Use -IB ROOT DIRECT CONTROLLER_FLAT G3_DIRECTORY PRIOR_SCAN_JSON.
Progress goes to stderr. Retain that log even if the run does not finish.
The ordinary entry point measures its private child through process exit.
"""
from time import monotonic_ns
from hashlib import sha256
import ctypes
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys


BLOCKS = 32
ARM = 16384
COUNT = 2 * ARM * BLOCKS
PRIOR = "9f1291ae2233a4234084c1a226b21962471dddd83d120f3ea85a6f9df63be97c"
EDIT = "f5a6c541e0fbaef89c2d5df194c077ab94524deeea7602c0585e4071cdc89307"
EDIT_IMAGE = "0dacf9ce9715313c350bfba1cc21f7878dacf8152b4cd93a9539a90dd3646770"
PAIR = "fdb497fcfb0436dab0afdc1cfe79e7ba4037b2563a88f2c78fbaf179d7444c17"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def event(**data):
    print(json.dumps(data, sort_keys=True), file=sys.stderr, flush=True)


def pinned(path, expected):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == expected, "changed fixture " + path.name)
    return raw


def run_image(image, packet, capacity, scratch=None):
    if scratch is None:
        scratch = ctypes.create_string_buffer(8)
    source = ctypes.create_string_buffer(packet)
    output = ctypes.create_string_buffer(capacity+8)
    n = image._checked_default_entry(source, len(packet), output, capacity, scratch, len(scratch))
    need(n <= capacity and source.raw == packet+b"\0" and output.raw[capacity:] == bytes(8),
         "unexpected image result")
    return output.raw[:n]


def trial(root, direct, control, g3, previous):
    start = monotonic_ns()
    here = Path(__file__).resolve().parent
    prior = json.loads(pinned(previous, PRIOR))
    first = prior["sustained_forecast"]["first_hypothetical_break_even_plus_one"]
    need(first == 553542 and COUNT == 1048576, "different planning input")
    event(phase="registered", prior_threshold=first, calls_per_image=COUNT,
          blocks=BLOCKS, messages_per_arm=ARM)

    def local(name, pin):
        path = here/name
        pinned(path, pin)
        return runpy.run_path(str(path))

    sdk = local("check_hia_native_sdk_loop.py",
                "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7")
    ctx = local("check_hia_context_decision.py",
                "abcd9680f746b62f88578496b9aa9acde44454012195a8be702c1a89d92726aa")
    workload = local("check_hia_request_workload.py",
                     "e059b4a4eed7e4ffeda14d7fa0f4237078dd53c664494fec1b9fc6950c91dc00")
    scan = local("check_hia_scan_workload.py",
                 "235239f1281628a0a697a0ce2b1a3bdc91a651c427c63445ffe0fffe072b9d6d")
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    pinned(direct/"selector", scan["SELECTOR"])
    pinned(direct/"bounded3", scan["BOUNDED"])
    pinned(g3/"flat", ctx["AGENT"])
    proof = scan["proof"](root)
    need(len(proof["checks"]) == 6 and proof["copies_checked"] == 3, "predicate proof")
    need(prior["source_sha256"] == [scan["SOURCE"], scan["REWRITE"]]
         and prior["flat_sha256"] == list(scan["FLAT"]), "different candidate subjects")

    def build(path, source_pin, flat_pin):
        src = pinned(path, source_pin)
        p = subprocess.run([g3/"flat", "assemble"], input=src, capture_output=True,
                           timeout=20, env={}, check=True)
        need(not p.stderr, "unexpected assembler diagnostics")
        return NativeHiaJsonImage(p.stdout, flat_pin)

    gate = build(here/"context_decision.hepta", ctx["SOURCE"], ctx["FLAT"])
    editor = build(here/"request_scan_edit.hepta", EDIT, EDIT_IMAGE)
    sha = build(root/"examples/hia_bootstrap/sha256_stream.hepta",
                "8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6",
                "8d5827ea98ef546f19df2cd4c2a24ebcdd9a106a41e4ff24d40aafcb1f685ad0")

    def digest(raw):
        memory = ctypes.create_string_buffer(1184)
        need(not run_image(sha, b"\0", 32, memory)
             and not run_image(sha, b"\x01"+raw, 32, memory), "stream initialization")
        result = run_image(sha, b"\x02", 32, memory)
        need(result == sha256(raw).digest(), "stream identity")
        return result

    source = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta", scan["SOURCE"])
    fragment = pinned(here/"mcp_sdk_request_ascii.hepta.inc", scan["FRAGMENT"])
    pair = source + fragment
    pin = digest(pair)
    need(pin.hex() == PAIR, "edit pair drift")

    def emit(word):
        return run_image(editor, b"HIAEDIT1"+word+pin+pair, 322271)

    need(not emit(struct.pack("<Q", 2)), "unknown choice accepted")
    for position in range(32):
        other = bytearray(pin)
        other[position] ^= 1
        need(not run_image(editor, b"HIAEDIT1"+struct.pack("<Q", 1)+bytes(other)+pair, 322271),
             "different digest accepted")
    code = []
    for index in (0, 1):
        text = emit(struct.pack("<Q", index))
        need(digest(text).hex() == prior["source_sha256"][index], "HIA edit differs")
        code.append(scan["compile_image"](direct, text, index))
    need(code[0] == pinned(direct/"mcp_sdk_request.raw", scan["FLAT"][0]), "original image drift")
    original = images[scan["ROLE"]]
    rewrite = NativeHiaJsonImage(code[1], scan["FLAT"][1])
    subjects = (original, rewrite)
    setup_end = monotonic_ns()
    train_rows, train_summary = workload["capture"](sdk, names, images, "training")
    batch = workload["Batch"](train_rows)
    for subject in subjects:
        batch.check(subject)
    training_capture_end = monotonic_ns()
    private = dict(images)
    history = []
    for _ in range(19):
        begin = monotonic_ns()
        private[scan["ROLE"]] = NativeHiaJsonImage(code[1], scan["FLAT"][1])
        batch.check(private[scan["ROLE"]])
        switched = monotonic_ns()
        private[scan["ROLE"]] = original
        batch.check(private[scan["ROLE"]])
        restored = monotonic_ns()
        history.append([switched-begin, restored-switched])
    history_end = monotonic_ns()
    training = workload["paired"](batch, subjects)
    for subject in subjects:
        batch.check(subject)
    training_end = monotonic_ns()
    prefix_ns = training_end - start
    signal = workload["decide"](ctx, gate, history, training, prefix_ns, COUNT)
    short = workload["decide"](ctx, gate, history, training, prefix_ns, len(train_rows))
    words = [ctx["MAGIC"], prefix_ns, COUNT, 1]
    for row in history:
        words.extend(row)
    for row in training:
        words.extend(row[key] for key in ("ab_a_ns", "ab_b_ns", "ba_a_ns", "ba_b_ns"))
    frame = struct.pack("<90Q", *words)
    need(digest(frame).hex() == signal["frame_sha256"], "training frame mismatch")
    choice = run_image(gate, frame, 8)
    need(choice == struct.pack("<Q", ctx["reference"](words)), "HIA decision mismatch")
    selected = int.from_bytes(choice, "little")
    edited = emit(choice)
    need(digest(edited).hex() == prior["source_sha256"][selected], "different selected source")
    deployed = scan["compile_image"](direct, edited, selected)
    need(deployed == code[selected], "different selected image")
    private[scan["ROLE"]] = NativeHiaJsonImage(deployed, scan["FLAT"][selected])
    selected_at = monotonic_ns()
    event(phase="selected_private_image", signal=signal["signal"], prefix_ns=prefix_ns)
    # The holdout is generated after the signal and selected bytes are frozen.
    holdout_rows, holdout_summary = workload["capture"](sdk, names, private, "holdouts")
    need(train_rows != holdout_rows, "identical capture")
    held = workload["Batch"](holdout_rows)
    for subject in subjects:
        held.check(subject)
    holdout_start = monotonic_ns()
    observations = []
    for i in range(BLOCKS):
        order = "ABBA" if i % 2 == 0 else "BAAB"
        indices = range(i*ARM, (i+1)*ARM)
        samples = [held.measure(subjects[int(letter == "B")], indices) for letter in order]
        need(min(samples) > 0, "invalid timing")
        for subject in subjects:
            held.check(subject)
        row = {"block": i+1, "order": order, "arm_ns": samples}
        observations.append(row)
        event(phase="measured", **row)
    holdout_end = monotonic_ns()
    private[scan["ROLE"]] = original
    held.check(private[scan["ROLE"]])
    restored_at = monotonic_ns()
    phases = {"setup_assembly_and_proof": setup_end-start,
              "training_capture": training_capture_end-setup_end,
              "switch_history": history_end-training_capture_end,
              "training_pairs": training_end-history_end,
              "decision_edit_assembly_mapping": selected_at-training_end,
              "holdout_capture_and_checks": holdout_start-selected_at,
              "holdout_blocks": holdout_end-holdout_start,
              "private_restore": restored_at-holdout_end}
    need(sum(phases.values()) == restored_at-start, "unaccounted phase")
    return {"prior_report_sha256": PRIOR, "previous_threshold": first, "forecast_calls": COUNT,
            "training_capture": train_summary, "holdout_capture": holdout_summary,
            "phase_ns": phases, "fresh_training": training, "switch_history_ns": history,
            "selected": signal, "single_trace": short, "editor_refusals": 33,
            "editor_sha256": EDIT_IMAGE, "source_pair_sha256": PAIR,
            "source_sha256": prior["source_sha256"], "flat_sha256": list(scan["FLAT"]),
            "selected_flat_sha256": scan["FLAT"][selected], "predicate_proof": proof,
            "observations": observations, "private_mapping_restored": True,
            "messages_per_arm": ARM, "block_count": BLOCKS, "installation_changed": False,
            "worker_started": False, "server_started": False}


def account(data):
    need(data["prior_report_sha256"] == PRIOR and data["block_count"] == BLOCKS
         and data["messages_per_arm"] == ARM and data["forecast_calls"] == COUNT
         and len(data["observations"]) == BLOCKS and data["private_mapping_restored"] is True,
         "incomplete horizon")
    elapsed = data["wall_ns"]
    phases = data["phase_ns"]
    need(all(type(n) is int and n > 0 for n in phases.values()), "phase timing")
    outer = elapsed-sum(phases.values())
    total_a = total_b = 0
    cumulative, savings, ab, ba = [], [], [], []
    for i, row in enumerate(data["observations"]):
        order = "ABBA" if i % 2 == 0 else "BAAB"
        need(row["block"] == i+1 and row["order"] == order and len(row["arm_ns"]) == 4
             and all(type(t) is int and t > 0 for t in row["arm_ns"]), "missing or reordered arm")
        a, b, c, d = row["arm_ns"]
        if order == "BAAB":
            a, b, c, d = c, d, a, b
        total_a += a+d
        total_b += b+c
        ab.append(a-b)
        ba.append(d-c)
        savings.append(a+d-b-c)
        cumulative.append(total_a-total_b)
    nested = phases["holdout_blocks"]-total_a-total_b
    need(outer >= 0 and nested >= 0, "timing overlap")
    # Wall includes a complete control arm and a complete treatment arm.
    # Neither of those is also billed as fixed preparation or validation.
    fixed = elapsed-total_a-total_b
    need(fixed == outer+nested+sum(t for k, t in phases.items() if k != "holdout_blocks"),
         "double-charged time")
    gain = total_a-total_b
    net = gain-fixed
    prefix_net = [n-fixed for n in cumulative]
    first = next((i+1 for i, value in enumerate(prefix_net) if value > 0), None)
    stable = next((i+1 for i in range(BLOCKS) if min(prefix_net[i:]) > 0), None)
    observed = {
        "calls_per_image": COUNT, "both_arms_total_calls": 2*COUNT,
        "baseline_ns": total_a, "rewrite_ns": total_b,
        "gross_saving_ns": gain, "gross_saving_ratio": gain/total_a,
        "outer_child_startup_ipc_exit_ns": outer, "holdout_checks_and_preparation_ns": nested,
        "full_fixed_trial_ns": fixed, "full_fixed_ns_per_message": fixed/COUNT,
        "rewrite_plus_fixed_ns": total_b+fixed,
        "net_saving_ns": net, "net_ns_per_message": net/COUNT,
        "net_ratio": net/total_a, "positive_after_full_trial_charge": net > 0,
        "net_after_additional_hypothetical_reserve_ns": net-data["selected"]["historical_reserve_ns"],
        "positive_blocks": sum(v > 0 for v in savings),
        "ab_saving_ns": sum(ab), "ba_saving_ns": sum(ba),
        "paired_savings_interval_ns_per_message": [
            sorted(savings)[9]/(2*ARM), sorted(savings)[-10]/(2*ARM)],
        "prefix_net_after_full_charge_ns": prefix_net,
        "first_observed_positive_calls": first*2*ARM if first else None,
        "first_remaining_positive_through_end_calls": stable*2*ARM if stable else None,
        "signal_agrees_with_observed_sign": (
            (data["selected"]["signal"] == "consider_rewrite") == (net > 0)),
    }
    return observed


def main(paths):
    start = monotonic_ns()
    child = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), "--measure", *paths],
                           stdout=subprocess.PIPE, check=False, stdin=subprocess.DEVNULL)
    elapsed = monotonic_ns()-start
    need(child.returncode == 0, "measurement failed, retain stderr and do not claim a result")
    data = json.loads(child.stdout)
    data.update(schema="hepta.audit.request_scan_horizon.v1", wall_ns=elapsed)
    data["accounting"] = account(data)
    data["scope"] = ("One private child launch through exit. Includes both arms. The fixed charge "
                     "excludes only those two measured arms. The parent startup, final reporting, "
                     "earlier design and prior experiments are outside this observation. "
                     "Held-out protocol messages are cycled. They are not unique end-user sessions.")
    return data


if __name__ == "__main__":
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == "--replay":
        report = json.loads(Path(sys.argv[2]).read_bytes())
        need(report["schema"] == "hepta.audit.request_scan_horizon.v1" and
             account(report) == report["accounting"], "replay discrepancy")
        result = report["accounting"]
    elif len(sys.argv) == 7 and sys.argv[1] == "--measure":
        result = trial(*(Path(arg).resolve(strict=True) for arg in sys.argv[2:]))
    else:
        need(len(sys.argv) == 6, "supply ROOT DIRECT CONTROLLER_FLAT G3_DIRECTORY PRIOR_SCAN_JSON")
        result = main(sys.argv[1:])
    print(json.dumps(result, sort_keys=True))
