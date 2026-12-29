# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Benchmark an explicit, local HIA rewrite of the actual SDK request parser.

No installation or network access. Two independent private stores supply
training and holdout traffic. Only the in-memory request projection varies.
Run beside check_hia_native_sdk_loop.py and check_hia_context_decision.py.
"""
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns


ROLE = "mcp_sdk_request"
SOURCE = "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9"
FRAGMENT = "a167bac5c50fc192a8b1b43f7471353e69c9c086e4de919a9aff4a8f010cd181"
REWRITE = "5e7ad470dc1e91784772cde0689ce8fee78945a9bfb189c2d0fc4b001f405a46"
SELECTOR = "bd02cb0de4024846b51bfa5511a068c7742fe7317c3511ccf3279a49711dd815"
BOUNDED = "f7fe3276bd5e34ab784c4acd3584c0d747e3b327160e07d5e126057f5d557501"
FLAT = ("82d0f66ecb2bf7b485b9fb55e16b47b4a1e8318d9c77765a5624f264fc771c54",
        "a19b3943e3a9a97e711869db2e05b97795bfefe0c51874745f0dcaef242f9d27")
OBJECT = ("fc57563512c29202c9b07869bdfaa0014efc030ae8fcef5a7742b0e24c67523e",
          "d444d48de33412d2a77aa22bfad20e570300bfb4b4354749fd71f0e1f74e4f10")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    raw = path.read_bytes()
    need(digest(raw) == expected, "changed " + path.name)
    return raw


def execute(program, raw, refusal=False):
    p = subprocess.run([program], input=raw, capture_output=True, timeout=20, env={})
    need(not p.stderr and (p.returncode == 2 and not p.stdout if refusal
                           else p.returncode == 0 and p.stdout), "unexpected " + program.name)
    return p.stdout


def compile_image(direct, src, which):
    execute(direct/"bounded3", src, refusal=True)
    both = []
    for mode, pin in ((b"F", FLAT[which]), (b"O", OBJECT[which])):
        tagged = execute(direct/"selector", mode+src)
        need(tagged.startswith(b"HBR1"), "missing recursion profile")
        image = execute(direct/"bounded3", tagged)
        need(digest(image) == pin, "assembly differs from independent reference execution")
        both.append(image)
    code, obj = both
    table, = struct.unpack_from("<Q", obj, 40)
    stride, count = struct.unpack_from("<HH", obj, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", obj, table+i*stride) for i in range(count)]
    text, = [s for s in sections if s[2] & 4]
    need(obj[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", obj, 16) == (1, 62)
         and obj[text[4]:text[4]+text[5]] == code, "different executable bytes")
    return code


def capture(sdk, names, images, prefix):
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient, scripted_loop
    rows = []

    class Observed(sdk["Local"]):
        def run(self, name, raw, *args, **kwargs):
            n, result = super().run(name, raw, *args, **kwargs)
            if name == ROLE:
                need(n == 160 and result[:8] == b"HIASDK01", "unhandled SDK input")
                rows.append((raw, result, digest(self.work[:32768])))
            return n, result

    start = monotonic_ns()
    with TemporaryDirectory(prefix="request-workload-") as directory:
        service = HIAAgentService(Path(directory)/"private")
        try:
            adapter = Observed(names, images, service.call)
            client = ToolClient(adapter.invoke)
            session = Session(client, prefix=prefix)
            fixture = scripted_loop(session, target_slot=prefix, source_format="hia-asm.v2")
            need(fixture["slot_status"]["active_artifact"] == fixture["baseline_build"]["native_artifact"],
                 "unrestored private slot")
            tools = Counter(row["tool"] for row in client.records)
            need(set(tools) == set(names) and len(rows) == 2+sum(tools.values()), "SDK coverage")
        finally:
            service.close()
    metadata = {"tools": tools, "messages": len(rows), "input_bytes": sum(len(x[0]) for x in rows),
                "wall_ns": monotonic_ns()-start, "private_rollback": True}
    return rows, metadata


class Batch:
    def __init__(self, rows):
        self.rows = rows
        self.packets = [(ctypes.create_string_buffer(raw), len(raw)) for raw, _, _ in rows]
        self.out = ctypes.create_string_buffer(160)
        self.work = ctypes.create_string_buffer(32768)

    def check(self, image):
        for (raw, expected, scratch), (source, size) in zip(self.rows, self.packets):
            ctypes.memset(self.out, 0, 160)
            ctypes.memset(self.work, 0, 32768)
            n = image._checked_default_entry(source, size, self.out, 160, self.work, 32768)
            need(n == 160 and self.out.raw == expected and digest(self.work.raw) == scratch
                 and source.raw == raw+b"\0", "request projection or scratch drift")

    def measure(self, image, indices):
        fn, out, work = image._checked_default_entry, self.out, self.work
        ready = [self.packets[i % len(self.packets)] for i in indices]
        start = monotonic_ns()
        for source, size in ready:
            ctypes.memset(out, 0, 160)
            ctypes.memset(work, 0, 32768)
            if fn(source, size, out, 160, work, 32768) != 160:
                raise ValueError("projection failed in timed region")
        return monotonic_ns() - start


def paired(batch, images):
    # Every arm of a block receives the same ordered 1,024 messages.
    # Native host time includes FFI, buffer initialization and projection.
    rows = []
    for i in range(12):
        order = "ABBA" if i % 2 == 0 else "BAAB"
        indices = range(i*1024, (i+1)*1024)
        samples = [batch.measure(images[int(key == "B")], indices) for key in order]
        a, b, c, d = samples if i % 2 == 0 else samples[2:] + samples[:2]
        rows.append({"order": order, "ab_a_ns": a, "ab_b_ns": b, "ba_a_ns": d, "ba_b_ns": c})
    return rows


def decide(ctx, gate, history, rows, elapsed, forecast, reverse=False):
    words = [ctx["MAGIC"], elapsed, forecast, 1]
    for adoption, rollback in history:
        words.extend((rollback, adoption) if reverse else (adoption, rollback))
    pairs, ab, ba = [], [], []
    for row in rows:
        a, b, c, d = (row[key] for key in ("ab_a_ns", "ab_b_ns", "ba_a_ns", "ba_b_ns"))
        if reverse:
            a, b, c, d = d, c, b, a
        words.extend((a, b, c, d))
        ab.append(a-b)
        ba.append(c-d)
        pairs.append((a-b)+(c-d))
    request = struct.pack("<90Q", *words)
    source = ctypes.create_string_buffer(request)
    output, scratch = ctypes.create_string_buffer(8), ctypes.create_string_buffer(8)
    size = gate._checked_default_entry(source, len(request), output, 8, scratch, 8)
    value = ctx["reference"](words)
    need(value in (0, 1) and size == 8 and output.raw == struct.pack("<Q", value),
         "timings lie outside HIA profile or verdict differs")
    reserve = 2*(max(words[4:42:2]) + max(words[5:42:2]))
    floor, upper = sorted(pairs)[2], sorted(pairs)[9]
    charge = elapsed + reserve
    return {"forecast_calls": forecast, "paired_savings_ns_per_message": [floor/2048, upper/2048],
            "observed_savings_ns": sum(pairs), "measured_messages_per_image": 12*2048,
            "directional_lower_medians_ns": [sorted(ab)[5], sorted(ba)[5]],
            "historical_reserve_ns": reserve, "charge_ns": charge,
            "first_hypothetical_break_even_plus_one": (charge*2048//floor+1 if floor > 0 else None),
            "signal": "consider_rewrite" if value else "keep_baseline", "frame_sha256": digest(request)}


def main(root, direct, control, g3):
    started = monotonic_ns()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    here = Path(__file__).parent

    def sibling(filename, expected):
        path = here/filename
        pinned(path, expected)
        return runpy.run_path(str(path))

    sdk = sibling("check_hia_native_sdk_loop.py",
                  "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7")
    ctx = sibling("check_hia_context_decision.py",
                  "abcd9680f746b62f88578496b9aa9acde44454012195a8be702c1a89d92726aa")
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    pinned(direct/"selector", SELECTOR)
    pinned(direct/"bounded3", BOUNDED)
    pinned(g3/"flat", ctx["AGENT"])
    gate_source = pinned(here/"context_decision.hepta", ctx["SOURCE"])
    agent = subprocess.run([g3/"flat", "assemble"], input=gate_source, capture_output=True,
                           check=True, timeout=20, env={})
    need(not agent.stderr, "unexpected gate diagnostics")
    gate = NativeHiaJsonImage(agent.stdout, ctx["FLAT"])
    base = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta", SOURCE)
    base_code = compile_image(direct, base, 0)
    need(base_code == pinned(direct/(ROLE+".raw"), FLAT[0]), "private baseline drift")
    training, training_meta = capture(sdk, names, images, "train")
    train = Batch(training)

    preparation = monotonic_ns()
    fragment = pinned(here/"mcp_sdk_request_words.hepta.inc", FRAGMENT)
    candidate = base[:base.index(b"\nfn f7(")] + fragment + base[base.index(b"fn f9("):]
    need(digest(candidate) == REWRITE, "wrong function splice")
    code = compile_image(direct, candidate, 1)
    original = images[ROLE]
    rewritten = NativeHiaJsonImage(code, FLAT[1])
    subjects = (original, rewritten)
    for image in subjects:
        train.check(image)
    local_prepare_ns = monotonic_ns() - preparation

    # Private adapter changes only. The immutable system profile and SDK
    # slot ledger do not participate in these process-local mapping timings.
    history = []
    private = dict(images)
    for _ in range(19):
        start = monotonic_ns()
        private[ROLE] = NativeHiaJsonImage(code, FLAT[1])
        train.check(private[ROLE])
        switch = monotonic_ns() - start
        start = monotonic_ns()
        private[ROLE] = original
        train.check(private[ROLE])
        restore = monotonic_ns() - start
        history.append([switch, restore])
    train_rows = paired(train, subjects)
    for image in subjects:
        train.check(image)
    observed = monotonic_ns() - started
    count = len(training)
    short = decide(ctx, gate, history, train_rows, observed, count)
    sustained = decide(ctx, gate, history, train_rows, observed, 100_000_000)
    reverse = decide(ctx, gate, history, train_rows, observed, 100_000_000, reverse=True)
    need(short["signal"] == "keep_baseline" and
         not (sustained["signal"] == reverse["signal"] == "consider_rewrite"), "contradictory gate")

    # A new independent SDK instance supplies holdout messages only after
    # every training observation and signal is frozen.
    private[ROLE] = rewritten
    holdout, holdout_meta = capture(sdk, names, private, "holdout")
    private[ROLE] = original
    batch = Batch(holdout)
    for image in subjects:
        batch.check(image)
    short_indices = range(len(holdout))
    short_a = batch.measure(original, short_indices)
    short_b = batch.measure(rewritten, short_indices)
    holdout_rows = paired(batch, subjects)
    for image in subjects:
        batch.check(image)
    validation = decide(ctx, gate, history, holdout_rows, observed, 100_000_000)
    # Validate post-observation economics separately from the forecast.
    total_a = sum(r["ab_a_ns"] + r["ba_a_ns"] for r in holdout_rows)
    total_b = sum(r["ab_b_ns"] + r["ba_b_ns"] for r in holdout_rows)
    saving = total_a - total_b
    need(saving == validation["observed_savings_ns"], "aggregate holdout mismatch")
    return {"schema": "hepta.audit.native_mcp_projection.v1",
        "source_sha256": [SOURCE, REWRITE], "flat_sha256": FLAT, "elf_sha256": OBJECT,
        "flat_bytes": [len(base_code), len(code)], "bounded_untagged_refusals": 2,
        "adapter_history_ns": history, "wall_through_training_ns": observed,
        "candidate_prepare_and_check_ns": local_prepare_ns,
        "training": training_meta, "training_blocks": train_rows,
        "one_trace": short, "sustained_forecast": sustained, "reverse_forecast": reverse,
        "holdout": holdout_meta, "holdout_blocks": holdout_rows, "holdout_projection": validation,
        "holdout_measured": {"original_ns": total_a, "rewrite_ns": total_b,
            "saving_ns": saving, "saving_ratio": saving / total_a,
            "one_trace_original_ns": short_a, "one_trace_rewrite_ns": short_b,
            "one_trace_after_preparation_ns": short_a-short_b-local_prepare_ns,
            "after_preparation_ns": saving-local_prepare_ns,
            "after_full_training_and_reserve_ns": saving-sustained["charge_ns"],
            "neither_forecast_nor_adoption": True},
        "gate_outcome_repeated": sustained["signal"] == validation["signal"],
        "projection_match": True, "worker_started": False, "server_started": False,
        "installation_changed": False,
        "scope": "Two independent local SDK traces. Projection timings include ctypes and scratch reset. "
                 "No whole-service speedup, production demand or deployment claim."}


if __name__ == "__main__":
    need(len(sys.argv) == 5, "supply ROOT DIRECT CONTROLLER_FLAT G3_DIRECTORY")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
