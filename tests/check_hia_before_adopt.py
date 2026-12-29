# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private adoption preflight on the complete scripted scalar-u8 evidence.

The only state is a fresh temporary SQLite root. No server, external Worker,
configured device, installed slot or production policy is used or changed.
"""
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

PROTOCOL = "baf949dac187c9b5ba9959409b4a7df5f5e50572a1bf518149ee16225b465021"
PATCH = "b1a96b6c83432bd53e8bcfd963d4bf4542bd61a6e7597cc5578ec67be2a4a099"
SOURCE = "695b1e197779f277eee6f59bc02120bdf3e1624efaeb7e4b19a9cf2665c3f1b3"
IMAGE = "a7169f16af00dca9f25cf87dd2d58376f35863963f62d5fcaf5c2e9711e05766"
SLOT = "protocol"
CAPACITY = 32 + 16384
APPROVE, KEEP_SIZE, KEEP_COST = 1, 2, 3


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "missing " + path.name)
    raw = path.read_bytes()
    need(digest(raw) == expected, "changed " + path.name)
    return raw


def parts(raw):
    pieces = raw.split(b"\nend\n")
    need(not pieces.pop(), "missing function boundary")
    result = {}
    for piece in pieces:
        found = re.findall(rb"^fn f([0-9]+)\(", piece, re.M)
        need(len(found) == 1 and int(found[0]) not in result, "invalid function overlay")
        result[int(found[0])] = piece
    return result


def assemble(here, base, g3):
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    funcs = parts(pinned(here / "protocol_transcript.hepta", base["SOURCE"]))
    update = parts(pinned(here / "protocol_before_adopt.hepta.inc", PATCH))
    need(sorted(update) == [0, 27, 37, 43, 58, 87, 88, 89], "unexpected overlay")
    funcs.update(update)
    text = b"\nend\n".join(funcs[k] for k in sorted(funcs)) + b"\nend\n"
    need(digest(text) == SOURCE, "different preflight program")
    pinned(g3 / "flat", base["G3"])
    built = subprocess.run([g3 / "flat", "assemble"], input=text, capture_output=True,
                           check=True, timeout=90, env={})
    need(not built.stderr and digest(built.stdout) == IMAGE, "different flat preflight")
    return NativeHiaJsonImage(built.stdout, IMAGE)


def decide(reader, trace, bodies, proposal, lengths, policy, minimum, *, capacity=CAPACITY):
    payloads = tuple(bodies) + (proposal,)
    raw = b"HIAPRE01" + struct.pack("<11Q", policy, minimum, *lengths,
                                  *map(len, payloads)) + b"".join(payloads) + trace
    source = ctypes.create_string_buffer(raw)
    output = ctypes.create_string_buffer(b"\xa5" * (CAPACITY+32), CAPACITY+32)
    work = ctypes.create_string_buffer(b"\xa5" * 544, 544)
    started = monotonic_ns()
    n = reader._checked_default_entry(source, len(raw), output, capacity, work, 512)
    elapsed = monotonic_ns() - started
    need(n <= capacity and source.raw == raw+b"\0" and work[512:] == b"\xa5"*32
         and output[n:] == b"\xa5"*(CAPACITY+32-n), "guard output or ownership")
    if n == 0:
        return 0, b"", elapsed
    code, before, after, epoch = struct.unpack_from("<4Q", output)
    need(code in (APPROVE, KEEP_SIZE, KEEP_COST) and (before, after) == lengths
         and str(epoch) == json.loads(proposal)["expected_current"]["epoch"], "guard receipt")
    dispatched = output[32:n]
    need((code == APPROVE and dispatched == proposal)
         or (code != APPROVE and n == 32), "unexpected pending dispatch")
    return code, dispatched, elapsed


def control_cases(base, reader, trace, bodies, proposal, lengths):
    refused = []

    def reject(name, *, pending=proposal, evidence=bodies, history=trace, sizes=lengths,
               policy=0, minimum=1, capacity=CAPACITY):
        code, data, _ = decide(reader, history, evidence, pending, sizes, policy, minimum,
                               capacity=capacity)
        need(code == 0 and not data, "accepted " + name)
        refused.append(name)

    reject("truncated_exchange", history=trace[:-1])
    reject("unsupported_policy", policy=2)
    reject("zero_threshold", minimum=0)
    reject("short_dispatch_space", capacity=32)
    reject("different_binary_extent", sizes=(lengths[0]+1, lengths[1]))
    for label, key in (("candidate", "candidate_artifact"), ("receipt", "evaluation_receipt"),
                       ("context", "context")):
        invalid = json.loads(proposal)
        invalid[key]["sha256"] = "0"*64
        reject(label, pending=base["encode"](invalid))
    invalid = json.loads(proposal)
    invalid["expected_current"]["epoch"] = "1"
    reject("stale_epoch", pending=base["encode"](invalid))
    invalid = json.loads(proposal)
    invalid["verification_receipts"].reverse()
    reject("reordered_proofs", pending=base["encode"](invalid))
    invalid = dict(json.loads(proposal), extra_field=True)
    reject("unknown_field", pending=base["encode"](invalid))
    invalid = json.loads(bodies[0])
    invalid["observations"][255]["candidate_native"]["values"] = [7]
    invalid["native_runs"]["candidate"]["normal"]["report"]["observations"][255]["values"] = [7]
    reject("incorrect_candidate_both_copies", evidence=[base["encode"](invalid)] + list(bodies[1:]))
    return refused


def snapshot(client, session, key):
    return client.result("hia_slot_status", dict(catalog_sha256=session.catalog_sha256,
                         request_key="guard-slot-"+key, target_slot=SLOT))


def exercise(service, base, sdk, names, images, reader, integrity, restored):
    from tools.hia_agent_native_qualification import Session, ToolClient, scripted_loop
    phase = "restored" if restored else "empty"
    frames = []
    effects = Counter()
    tool_counts = Counter()
    observations = []

    def domain(name, args):
        tool_counts[name] += 1
        if name in ("hia_adopt", "hia_rollback"):
            effects[name] += 1
        return service.call(name, args)

    class Observed(sdk["Local"]):
        def run(self, name, raw, *args, **kwargs):
            n, result = super().run(name, raw, *args, **kwargs)
            if name == "mcp_sdk_request":
                self.raw = raw
            elif name == "mcp_service_session":
                if n == 0xffffffeb:
                    self.route = self.output[:64]
                else:
                    frames.append((bytes(64), bytes(64), self.raw, b"", b"", result))
            elif name == "mcp_service_admission":
                self.admitted = result
            elif name in ("agent_response_schema", "agent_verify_response_schema"):
                self.response = raw
            elif name == "mcp_service_reply":
                binding = base["journal"](json.loads(self.raw))
                frames.append((self.route, binding, self.raw, self.admitted, self.response, result))
            return n, result

    class Pending(Exception):
        pass

    class UntilProposal(ToolClient):
        def result(self, tool, arguments):
            if tool == "hia_adopt":
                # Stop before ToolClient records an intent or contacts the service.
                raise Pending(arguments)
            return super().result(tool, arguments)

    adapter = Observed(names, images, domain)
    client = UntilProposal(adapter.invoke)
    # Deliberately replay the original keys on reopen. These are the very
    # same artifacts and receipts, with separately keyed live observations.
    session = Session(client, prefix="guarded")
    try:
        scripted_loop(session, target_slot=SLOT, source_format="hia-asm.v2")
    except Pending as pending:
        requested = pending.args[0]
    else:
        raise ValueError("no pending selection")
    evaluations = [row for row in client.records if row["tool"] == "hia_evaluate"]
    need(len(evaluations) == 1 and not effects, "selection was not intercepted")
    evaluation = evaluations[0]["response"]["result"]
    initial = evaluation["baseline_artifact"]
    rewrite = evaluation["candidate_artifact"]
    session.read_json(evaluation["measurements"])
    session.read_json(evaluation["full_cost_ledger"])
    state = snapshot(client, session, phase)
    need(state["present"] == restored and state["in_flight_leases"] == 0
         and state["current"] == {"generation":"0", "epoch":"2" if restored else "0"}
         and state["active_artifact"] == (initial if restored else None), "wrong preflight slot")
    prefix = tuple(frames)
    need(len(prefix) == len(client.records)+2, "missing exchange")
    documents = []
    evidence = integrity.verify(prefix, reader, documents)
    trace = b"".join(base["record"](*frame) for frame in prefix)
    need(evidence["transcript_sha256"] == digest(base["TAG"]+trace), "different capture")
    # These extra reads occur outside the checked protocol prefix. The SDK
    # validates page continuity and native HIA hashes the same actual files.
    lengths = []
    for ref in (initial, rewrite):
        body = session.read(ref)
        need(body.startswith(b"\x7fELF\x02\x01") and body[18:20] == b"\x3e\x00"
             and integrity.checksum([body]) == ref["sha256"], "artifact identity")
        lengths.append(len(body))
    need(lengths == evidence["artifact_size_pair"], "incorrect size evidence")
    lengths = tuple(lengths)
    requested["request_key"] = "guard-approve-"+phase
    requested["expected_current"] = state["current"]
    proposal = base["encode"](requested)
    refusals = control_cases(base, reader, trace, documents, proposal, lengths)
    choices = []

    def choose(policy, minimum):
        code, message, duration = decide(reader, trace, documents, proposal, lengths, policy, minimum)
        need(code != 0, "unexpected refusal during "+phase+" preflight")
        choices.append(dict(policy=policy, minimum_bytes=minimum, code=code,
                            emitted_bytes=len(message), native_ns=duration))
        return code, message

    saving = lengths[0]-lengths[1]
    need(choose(1, 1) == (KEEP_COST, b""), "missing costs did not retain")
    need(choose(0, saving+1) == (KEEP_SIZE, b""), "insufficient saving did not retain")
    unchanged = snapshot(client, session, phase+"-unchanged")
    for field in ("current", "active_artifact", "present", "in_flight_leases"):
        need(unchanged[field] == state[field], "retention changed "+field)
    need(not effects, "a rejected proposal reached the service")

    def acquire(ref, generation):
        handle = service.acquire_slot(SLOT)
        need(handle["artifact"] == ref and handle["generation"] == generation,
             "unexpected retained version")
        return handle

    def consume(handle, x, stage):
        result = service.invoke_lease(handle, "transform", [x])
        need(result["generation"] == handle["generation"] and result["artifact"] == handle["artifact"]
             and result["status"] == "returned" and result["termination_confirmed"]
             and result["values"] == [(x+7) & 255], "actual consumer disagreement")
        observations.append(dict(stage=stage, generation=handle["generation"], argument=x,
                                 returned=result["values"][0]))

    def release(handle):
        result = service.release_slot(handle)
        need(result["released"] and result["generation"] == handle["generation"], "release")

    if restored:
        # This is the complete policy for this actual retained slot.
        # Neither decision supplied a proposal, so there is no mutation.
        lease = acquire(initial, "0")
        consume(lease, 249, "reopened_baseline")
        release(lease)
    else:
        # One explicit file-size-only experiment. This is the sole adoption
        # call in the harness. Only the bytes emitted by HIA are dispatched.
        code, dispatch = choose(0, 1)
        need(code == APPROVE and dispatch == proposal, "no authorized private proposal")
        args = json.loads(dispatch)
        need(base["encode"](args) == dispatch, "proposal changed after approval")
        changed = client.call("hia_adopt", args)["result"]
        need(effects == {"hia_adopt":1} and changed["previous"] == state["current"]
             and changed["current"] == {"generation":"1", "epoch":"1"}
             and changed["active_artifact"] == rewrite, "unexpected selection")
        live = snapshot(client, session, "changed")
        need(live["current"] == changed["current"] and live["active_artifact"] == rewrite,
             "new slot not visible")
        pending_call = acquire(rewrite, "1")
        consume(pending_call, 255, "candidate")
        rollback = client.result("hia_rollback", session.arguments(target_slot=SLOT,
            expected_current=changed["current"], retained_generation=changed["previous"]["generation"],
            reason="restore the private measured baseline"))
        need(rollback["current"] == {"generation":"0", "epoch":"2"}
             and rollback["active_artifact"] == initial and rollback["future_calls_only"]
             and not rollback["past_effects_reversed"], "rollback state")
        consume(pending_call, 248, "prior_lease_after_rollback")
        active = acquire(initial, "0")
        consume(active, 255, "new_lease_after_rollback")
        release(active)
        release(pending_call)
    final = snapshot(client, session, phase+"-final")
    need(final["current"] == {"generation":"0", "epoch":"2"} and final["active_artifact"] == initial
         and final["present"] and final["in_flight_leases"] == 0, "baseline or leases differ")
    need(effects == ({} if restored else {"hia_adopt":1, "hia_rollback":1}), "mutation count")
    return dict(phase=phase, prefix_exchanges=len(prefix), integrity=evidence,
                artifact_sha256=[initial["sha256"], rewrite["sha256"]],
                additional_exchanges=len(frames)-len(prefix), tools=tool_counts,
                choices=choices, rejected_inputs=refusals, domain_mutations=effects,
                consumers=observations, restored_current=final["current"],
                remaining_leases=final["in_flight_leases"])


def main(root, direct, control, g3):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    start = monotonic_ns()
    here = Path(__file__).resolve().parent
    checker = here / "check_hia_protocol.py"
    pinned(checker, PROTOCOL)
    base = runpy.run_path(str(checker))
    adapter = here / "check_hia_native_sdk_loop.py"
    pinned(adapter, base["SDK"])
    sdk = runpy.run_path(str(adapter))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_agent_service import HIAAgentService
    reader = assemble(here, base, g3)
    integrity = base["Integrity"](root, direct)
    trials = []
    with TemporaryDirectory(prefix="hia-before-") as directory:
        path = Path(directory) / "private"
        for restored in (False, True):
            service = HIAAgentService(path)
            try:
                trials.append(exercise(service, base, sdk, names, images, reader, integrity, restored))
            finally:
                service.close()
    need(trials[0]["artifact_sha256"] == trials[1]["artifact_sha256"], "different images on reopen")
    return dict(schema="hepta.audit.before_adopt.v1", protocol_sha256=PROTOCOL, patch_sha256=PATCH,
                source_sha256=SOURCE, image_sha256=IMAGE, trials=trials, wall_ns=monotonic_ns()-start,
                scope="Private byte-size selection with incomplete net cost and a journal replay",
                production_changed=False, server_started=False, worker_started=False)


if __name__ == "__main__":
    need(len(sys.argv) == 5, "supply ROOT DIRECT CONTROLLER_FLAT G3")
    print(json.dumps(main(*(Path(p).resolve(strict=True) for p in sys.argv[1:])), sort_keys=True))
