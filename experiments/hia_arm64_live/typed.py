# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add the typed AArch64 tool and cross-function proof to the existing session."""
import json
from pathlib import Path
import resource
import struct
import subprocess
import sys

from objects import digest, inspect

ROOT = Path(__file__).resolve().parent
TARGET = "aarch64-unknown-linux-gnu"
IMAGE = "546204ab1e9fbf7b5de595aa82f6ba0e28785c60a0dca564bafe13d729bb0e02"
OBJECT = "hia_arm64_object"
COMPARE = "hia_arm64_verify_calls"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def catalog(api):
    src = {"type": "string", "minLength": 1, "maxLength": 1048576}
    target = {"type": "string", "const": TARGET}
    return [
        {"name": OBJECT, "description": "Assemble one HIA v1/v2 text or Core JSON into Linux AArch64 ELF. "
         "Preserve the ABI. Read pages with hia_cross_read. No execution, installation or rollback.",
         "inputSchema": api.schema({"source": src, "target": target})},
        {"name": COMPARE, "description": "Compare an explicit HIAREG01 plan with the original multi-function "
         "HIA assembly and its actual typed AArch64 code. One pure acyclic u32 interface. Select by text size "
         "only after proof. Baseline is a comparison without replacement. No speed or execution claim.",
         "inputSchema": api.schema({"source": dict(src, maxLength=65536), "target": target,
                                    "proposal": dict(src, maxLength=4096),
                                    "objective": {"type": "string", "enum": ["baseline", "text_bytes"]},
                                    "minimum_saving": {"type": "integer", "minimum": 1, "maximum": api.MIB}})}
    ]


def limits():
    for key, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 20),
                     (resource.RLIMIT_AS, 2 << 30), (resource.RLIMIT_FSIZE, 8 << 20),
                     (resource.RLIMIT_STACK, 8 << 20)):
        resource.setrlimit(key, (cap, cap))


def emit(api, raw):
    api.verify(ROOT/"hia-as", IMAGE)
    child = subprocess.run(["/usr/bin/qemu-aarch64", ROOT/"hia-as"], input=raw, env=ENV,
                           timeout=15, cwd=ROOT, capture_output=True, preexec_fn=limits)
    api.need(not child.stderr and not child.returncode, "assembler_rejected")
    obj = child.stdout
    body, funcs = inspect(obj)
    public = [name for name, v in funcs.items() if v[2]]
    data = dict(mode="typed", target=TARGET, format="elf64-rel", functions=len(funcs),
                exports=len(public), public=public[:16], public_list_complete=len(public)<=16,
                areas={"artifact": dict(offset=0, bytes=len(obj), sha256=digest(obj)),
                       "text": dict(offset=64, bytes=len(body), sha256=digest(body))})
    return obj, data


def compare(api, session, args, original, meta, raw):
    need = api.need
    plan = args["proposal"].encode()
    for name, stamp in api.HELPERS.items():
        api.verify(ROOT/name, stamp)
    reply = session.limited(ROOT/"frontend", raw, build=True, mib=128)
    need(not reply.returncode and not reply.stderr and 0 < len(reply.stdout) <= 262144, "core")
    doc = json.loads(reply.stdout, object_pairs_hook=api.unique)
    public = doc.get("exports")
    need(isinstance(public, list) and len(public) == 1 and meta["public"] == public, "one_export")
    entries = [f for f in doc["functions"] if f["name"] == public[0]]
    need(len(entries) == 1, "public_entry")
    fn = entries[0]
    n = len(fn["params"])
    need(1 <= n <= 6 and fn["returns"] == ["u32"] and all(p["type"] == "u32" for p in fn["params"])
         and all(not f["effects"] for f in doc["functions"]), "pure_u32")
    header = f"HIAREG01 {n} {public[0]}\n".encode("ascii")
    need(plan.startswith(header) and plan.endswith(b"ret\n"), "plan_interface")
    candidate, alt = session.emit("reg", TARGET, plan)
    receipt = session.invoke(("check "+TARGET+"\n").encode()+header+candidate)
    size = alt["areas"]["text"]["bytes"]
    need(receipt[64:] == candidate and struct.unpack_from("<8s4Q", receipt) ==
         (b"HIAOKR01", n, len(public[0]), len(candidate), size), "candidate_layout")
    request = dict(core=doc, original=original.hex(), candidate=candidate.hex(),
                   proposal=args["proposal"], source_sha256=digest(raw), core_sha256=digest(reply.stdout),
                   original_image=IMAGE, candidate_image=api.IMAGE, receipt_sha256=digest(receipt))
    wire = api.dumps(request).encode("ascii")
    old = meta["areas"]["text"]["bytes"]
    info = dict(action="KeepBaseline", proof="none", reason="proof_unavailable", speed_measured=False,
                baseline_sha256=digest(original), baseline_text=old, saving_bytes=old-size,
                candidate_sha256=digest(candidate), candidate_text=size, proposal_sha256=digest(plan),
                objective=args["objective"], minimum_saving=args["minimum_saving"],
                request_id=digest(wire), core_sha256=digest(reply.stdout), receipt_sha256=digest(receipt),
                original_image=IMAGE, candidate_image=api.IMAGE)
    try:
        child = subprocess.run([sys.executable, "-IB", ROOT/"typed_worker.py"], input=wire, cwd=ROOT,
                               capture_output=True, env=ENV, timeout=18)
    except (OSError, subprocess.TimeoutExpired):
        return original, meta, info
    if child.returncode or child.stderr or len(child.stdout) > 3072:
        return original, meta, info
    verdict = json.loads(child.stdout, object_pairs_hook=api.unique)
    need(verdict["request_id"] == digest(wire), "proof_identity")
    info.update(verification=verdict)
    if verdict["status"] != "unproved":
        info["proof"] = "pure_u32_return"
    if verdict["status"] == "proved":
        if args["objective"] == "text_bytes" and old-size >= args["minimum_saving"]:
            info.update(action="Replace", reason="verified_text_reduction")
            alt.update(functions=1, exports=1, public=public, public_list_complete=True)
            return candidate, alt, info
        info["reason"] = "explicit_baseline" if args["objective"] == "baseline" else "saving_below_threshold"
    elif verdict["status"] == "different":
        info.update(reason="counterexample", proof="counterexample")
    return original, meta, info


def produce(api, session, name, args):
    need = api.need
    need(type(args) is dict and args.get("target") == TARGET and type(args.get("source")) is str,
         "target_or_source")
    raw = args["source"].encode()
    need(0 < len(raw) <= 1048576 and raw.lstrip().startswith((b"hia-asm.v1", b"hia-asm.v2", b"{")),
         "source")
    if name == OBJECT:
        need(set(args) == {"target", "source"}, "object_arguments")
    else:
        need(name == COMPARE and set(args) == {"target", "source", "proposal", "objective", "minimum_saving"}
             and args["objective"] in ("baseline", "text_bytes") and type(args["minimum_saving"]) is int
             and 1 <= args["minimum_saving"] <= 1048576 and len(raw) <= 65536 and raw.startswith(b"hia-asm.v")
             and type(args["proposal"]) is str and 0 < len(args["proposal"].encode()) <= 4096, "compare_arguments")
    original, meta = emit(api, raw)
    out = original
    info = {"action": "Assemble", "proof": "none", "speed_measured": False}
    if name == COMPARE:
        out, meta, info = compare(api, session, args, original, meta, raw)
    session.current = (meta["areas"], out)
    return dict(status="ok", generation=session.generation, sha256=digest(out), source_sha256=digest(raw),
                page_bytes=api.PAGE, assembler_sha256=IMAGE if out is original else api.IMAGE,
                artifact_execution=False, decision=info, **meta)
