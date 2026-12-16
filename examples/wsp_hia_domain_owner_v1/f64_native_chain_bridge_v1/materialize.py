# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Byte-only builder. It emits four requests but never calls H, ctypes or a model."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
from worker import read, retain, sync_directory, canonical, parse, need, sha, GATE_SHA, PATCH_SHA, PROTOCOL

PARENT = {"bytes": 162370, "sha256": "f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"}
CANDIDATE = {"bytes": 162368, "sha256": "cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0"}
PCAN = {"bytes": 384439, "sha256": "a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2"}
CCAN = {"bytes": 384439, "sha256": "84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3"}
PYTHON_SHA = "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PYTHON_PATH = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PATCH_PATH = "/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2/profile_context_after_application_fence_v1/dependencies/patch_target/word_patch.so"
GATE_PATH = "/home/qian-qi/wsp_hia_domain_owner_20261215_5177_v2/build_attempt_v1/output/owner_gate.so"
CONTROLLER_SHA = "5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c"
NDU_SHA = "318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5"


def pin(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}


def request_digest(request):
    # Exact source RequestBinding order at fixed Runtime24cba. Only ASCII is
    # admitted. The Rust owner recomputes this with jobs::request_digest before
    # any launch, so this serializer is not an independent authorization issuer.
    names = ("args", "cpu_quota_percent", "cwd", "env", "executable", "host",
             "memory_max_bytes", "nice", "stdin", "timeout_seconds")
    value = {key: request[key] for key in names}
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    need(raw.isascii(), "closed ASCII request paths")
    return sha(raw.encode())


def store(root, name, raw):
    # Canonical/model evidence is bounded separately from tiny worker files.
    need(len(raw) <= 1048576 and "/" not in name, "small materialized input")
    with (root / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        import os
        os.fsync(stream.fileno())
    sync_directory(root)
    return {"path": str(root / name), "pin": pin(raw)}


def model(raw):
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        expanded = stream.read(16 * 1024 * 1024 + 1)
    need(len(expanded) <= 16 * 1024 * 1024, "bounded complete checkpoint")
    value = parse(expanded)
    need(value["schema"] == "joint-policy-v1" and value["family"] == "renewal" and
         value["public_dimensions"] == 43 and value["head_dimensions"] == [85, 48, 4], "frozen layout")
    canon = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    w, b = value["network"]["w2"], value["network"]["b2"]
    need(len(w) == len(b) == 4 and all(len(row) == 48 for row in w), "4x49 source layout")
    words = struct.pack("<196d", *[x for row, bias in zip(w, b, strict=True) for x in [*row, bias]])
    return value, canon, words


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def write_word(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value)


def rollback(before, controller, receipt):
    event = bytearray(2048)
    event[:8] = b"WSPDEV1\0"
    for off, value in ((8, 1), (16, 6), (64, 2)):
        write_word(event, off, value)
    for e, s in ((24, 16), (32, 24), (40, 32), (48, 48), (56, 56), (88, 64), (96, 40), (104, 72)):
        write_word(event, e, word(before, s))
    event[128:896] = before[128:896]
    event[896:1696] = controller
    event[1952:1984] = bytes.fromhex(receipt)
    event[1984:2016] = before[960:992]
    out = bytearray(before)
    for offset, value in ((16, 7), (24, word(before, 24) + 1), (32, word(before, 40) + 1),
                          (40, word(before, 40) + 1), (48, word(before, 48) + 1), (56, word(before, 56) + 1)):
        write_word(out, offset, value)
    out[896:928] = controller[608:640]
    out[960:992] = bytes.fromhex(receipt)
    out[992:1024] = before[320:352]
    return bytes(event), bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inputs", required=True, type=Path)
    ap.add_argument("--history-pins", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--transaction-directory", required=True, type=Path)
    ap.add_argument("--remote-stage", required=True, type=Path)
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--owner-closure-sha256", required=True)
    args = ap.parse_args()
    need(args.namespace.startswith("wsp-f64-native-chain-") and len(args.namespace) < 151 and
         all(c.isascii() and (c.isalnum() or c == "-") for c in args.namespace), "new fixed namespace")
    need(len(args.owner_closure_sha256) == 64 and all(c in "0123456789abcdef" for c in args.owner_closure_sha256)
         and args.owner_closure_sha256 != "0" * 64, "qualified actual operator closure pin")
    for path in (args.inputs, args.out, args.transaction_directory, args.remote_stage):
        need(path.is_absolute() and ".." not in path.parts, "explicit absolute namespace")
    hp = parse(read(args.history_pins, 32768))
    need(hp["schema"] == "wsp-f64-retained-history-pins.v1" and len(hp["members"]) == 34, "all34 historical originals")
    members = {}
    authorities = []
    for entry in hp["members"]:
        relative = Path(entry["name"])
        need(not relative.is_absolute() and ".." not in relative.parts, "closed history relative path")
        raw = read(args.inputs / "history" / relative, 1048576,
                   {"bytes": entry["bytes"], "sha256": entry["sha256"]})
        members[entry["name"]] = raw
        authorities.append({"path": str(args.inputs / "history" / relative), "pin": pin(raw)})
    review = read(args.inputs / "ROOT_FULL_REVIEW.json", 16384,
                  {"bytes": hp["root_review"]["bytes"], "sha256": hp["root_review"]["sha256"]})
    authorities.append({"path": str(args.inputs / "ROOT_FULL_REVIEW.json"), "pin": pin(review)})
    parent_raw = read(args.inputs / "parent.json.gz", 4 * 1024 * 1024, PARENT)
    candidate_raw = read(args.inputs / "candidate.json.gz", 4 * 1024 * 1024, CANDIDATE)
    pmodel, pcanon, phead = model(parent_raw)
    cmodel, ccanon, chead = model(candidate_raw)
    need(pin(pcanon) == PCAN and pin(ccanon) == CCAN, "exact previous canonical serialization")
    changed = [i for i in range(196) if phead[i*8:i*8+8] != chead[i*8:i*8+8]]
    need(changed == [97] and chead[97*8:98*8].hex() == "7e715639388084bf", "fixed AXIS1 READ word")
    # Reconstructing the entire model forbids every non-head parameter change.
    rebuilt = parse(pcanon)
    rebuilt["network"]["b2"][1] = cmodel["network"]["b2"][1]
    need(json.dumps(rebuilt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() == ccanon,
         "full model outside one READ bias unchanged")
    forward = struct.pack("<Q", 97) + phead[776:784] + chead[776:784]
    inverse = struct.pack("<Q", 97) + chead[776:784] + phead[776:784]
    vi = parse(members["evidence/private/call_04_INTENT.json"])
    vr = parse(members["evidence/private/call_04_RETURN.json"])
    ri = parse(members["evidence/private/call_06_INTENT.json"])
    before = bytes.fromhex(vi["state_hex"])
    event = bytes.fromhex(vi["event_hex"])
    after = bytes.fromhex(vr["output_after_hex"])
    need(len(before) == len(after) == 1024 and len(event) == 2048 and
         vr["full_u64_status"] == "1024" and vr["state_input_after_hex"] == vi["state_hex"] and
         vr["event_input_after_hex"] == vi["event_hex"] and vr["expected_output_hex"] == vr["output_after_hex"],
         "complete retained original VERIFY frame")
    controller = bytes.fromhex(ri["event_hex"])[896:1696]
    bindings = [event[128+i*32:160+i*32].hex() for i in range(24)]
    need(bindings[6:12] == [PARENT["sha256"], PCAN["sha256"], sha(phead),
                            CANDIDATE["sha256"], CCAN["sha256"], sha(chead)], "complete6 model identities")
    args.out.mkdir(mode=0o700, exist_ok=False)
    sync_directory(args.out.parent)
    worker_raw = read(Path(__file__).with_name("worker.py").resolve(), 65536)
    worker = store(args.out, "worker.py", worker_raw)
    pcanfile, ccanfile = store(args.out, "parent.canonical.json", pcanon), store(args.out, "candidate.canonical.json", ccanon)
    control_file = store(args.out, "rollback_controller.bin", controller)
    remote = str(args.remote_stage)
    calls, remote_files = [], {"worker.py": {"content": worker_raw.decode(), **pin(worker_raw)}}

    def call(ordinal, kind, x, y, size, image_path, image_pin):
        spec = {"schema": "wsp-f64-single-native-call.v1", "ordinal": str(ordinal), "kind": kind,
                "claim_directory": remote + "/claim_%02d" % ordinal,
                "python_image_sha256": PYTHON_SHA, "worker_sha256": sha(worker_raw),
                "image_path": image_path, "image_pin": image_pin, "input0_hex": x.hex(), "input1_hex": y.hex(),
                "output_bytes": str(size), "context_path": remote + "/call_%02d.context.json" % ordinal if kind == "gate" else None}
        raw = canonical(spec)
        name = "call_%02d.json" % ordinal
        local_spec = store(args.out, name, raw)
        request = {"host": "rog", "executable": PYTHON_PATH,
                   "args": ["-I", "-B", "-u", remote + "/worker.py", remote + "/" + name, sha(raw)],
                   "cwd": remote, "env": {"OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"},
                   "stdin": None, "timeout_seconds": 12, "idempotency_key": args.namespace + "-" + str(ordinal),
                   "nice": None, "cpu_quota_percent": 100, "memory_max_bytes": 268435456}
        entry = {"request": request, "spec": local_spec, "context": None}
        calls.append(entry)
        remote_files[name] = {"content": raw.decode(), **pin(raw)}
        return entry

    call(1, "patch", phead, forward, 1568, PATCH_PATH, {"bytes": 27632, "sha256": PATCH_SHA})
    vcall = call(2, "gate", before, event, 1024, GATE_PATH, {"bytes": 167232, "sha256": GATE_SHA})
    icall = call(3, "patch", chead, inverse, 1568, PATCH_PATH, {"bytes": 27632, "sha256": PATCH_SHA})
    c_auth = sha(members["evidence/AUTHORITY.json"])
    n_auth = sha(members["evidence/NATIVE192_HISTORY_AUDIT.json"])
    context = {"schema": "hepta.wsp-verify-full-frame.v1", "profile": "fixed-fit53-renewal-f64",
               "source_protocol_sha256": PROTOCOL, "qualified_image_sha256": GATE_SHA,
               "controller_image_sha256": CONTROLLER_SHA, "ndu_image_sha256": NDU_SHA,
               "original_request_digest": request_digest(vcall["request"]),
               "owner_closure_sha256": args.owner_closure_sha256,
               "controller_authority_sha256": c_auth, "ndu_authority_sha256": n_auth,
               "bindings": bindings, "before_hex": before.hex(), "event_hex": event.hex(),
               "old_controller_sha256": sha(event[896:1696]), "expected_after_sha256": sha(after)}
    vraw = canonical(context)
    vcall["context"] = store(args.out, "call_02.context.json", vraw)
    remote_files["call_02.context.json"] = {"content": vraw.decode(), **pin(vraw)}
    receipt = sha(canonical({"schema": "wsp-f64-planned-inverse-dependency.v1", "namespace": args.namespace,
                            "inverse_request_digest": request_digest(icall["request"]), "parent": sha(phead),
                            "candidate": sha(chead), "verify_after": sha(after),
                            "dispatch_requires_fresh_observed_inverse": True}))
    revent, rafter = rollback(after, controller, receipt)
    rcall = call(4, "gate", after, revent, 1024, GATE_PATH, {"bytes": 167232, "sha256": GATE_SHA})
    rcontext = {"schema": "wsp-f64-native-rollback-context.v1", "source_protocol_sha256": PROTOCOL,
                "qualified_image_sha256": GATE_SHA, "original_request_digest": request_digest(rcall["request"]),
                "controller_authority_sha256": c_auth, "ndu_authority_sha256": n_auth,
                "before_hex": after.hex(), "event_hex": revent.hex(), "expected_after_sha256": sha(rafter),
                "inverse_original_request_digest": request_digest(icall["request"]),
                "inverse_bound_receipt_sha256": receipt, "parent_payload_sha256": sha(phead),
                "candidate_payload_sha256": sha(chead)}
    rraw = canonical(rcontext)
    rcall["context"] = store(args.out, "call_04.context.json", rraw)
    remote_files["call_04.context.json"] = {"content": rraw.decode(), **pin(rraw)}
    plan = {"schema": "wsp-f64-native-chain-plan.v1", "namespace": args.namespace,
            "directory": str(args.transaction_directory), "worker": worker, "worker_sha256": sha(worker_raw),
            "operator_owner_closure_sha256": args.owner_closure_sha256,
            "retained_quality_scope": "AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192",
            "parent": {"artifact": {"path": str(args.inputs / "parent.json.gz"), "pin": PARENT}, "canonical": pcanfile,
                       "pins": {"artifact": PARENT, "canonical": PCAN, "payload": pin(phead)}},
            "candidate": {"artifact": {"path": str(args.inputs / "candidate.json.gz"), "pin": CANDIDATE}, "canonical": ccanfile,
                          "pins": {"artifact": CANDIDATE, "canonical": CCAN, "payload": pin(chead)}},
            "support": [97], "authority_files": authorities, "rollback_controller": control_file, "calls": calls}
    prow = canonical(plan)
    saved = store(args.out, "PLAN.json", prow)
    store(args.out, "REMOTE_PAYLOAD.json", canonical({"schema": "wsp-f64-private-remote-stage.v1",
                                                    "root": remote, "files": remote_files}))
    print(json.dumps({"status": "PREPARED_NOT_EXECUTED", "plan": saved, "files": len(remote_files),
                      "native_calls": 0, "model_calls": 0, "DP_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()

