# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay one measured SDK comparison through four native HIA roles.

The local SDK trial and both direct assembly sources are immutable.
Only the explicitly named sensitivity scenarios vary. No SDK state is
opened, no slot is updated and no public cost rule is changed.
"""
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory


REPORT = "3c12e9f5179ac9a517b0daa01d49c62aff11ce536a153a00760baaa22f4c9a23"
FRAME = "51125fe81dba1a827978b7ede718347b449d7e3ff89e355286f151942addbf02"
BINDING = "7775ace40a7b84f49a2d722d50136acfd59d4cb474691a776c69f1afce559789"
SELECT_SOURCE = "9a4e7d0fd461fb62458adbc4cac24d1c02571b367c8f0147f048366a04f046bc"
SELECT_FLAT = "476e2eaa0d6cd697abb13ec6edfc850035a40658c0d68d157abe7411d41e4548"
HASH_SOURCE = "8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6"
HASH_FLAT = "8d5827ea98ef546f19df2cd4c2a24ebcdd9a106a41e4ff24d40aafcb1f685ad0"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, pin):
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == pin, "fixture drift " + path.name)
    return raw


def fixture(path, pin):
    pinned(path, pin)
    return runpy.run_path(str(path))


def word(value):
    return struct.pack("<Q", value)


def invoke(image, raw, capacity, scratch=None):
    if scratch is None:
        scratch = ctypes.create_string_buffer(8)
    source = ctypes.create_string_buffer(raw)
    output = ctypes.create_string_buffer(capacity + 8)
    length = image._checked_default_entry(source, len(raw), output, capacity, scratch, len(scratch))
    need(length <= capacity and source.raw == raw+b"\0"
         and output.raw[capacity:] == bytes(8), "native boundary")
    return output.raw[:length]


def main(root, g3, report_path):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    here = Path(__file__).parent
    ctx = fixture(here/"check_hia_context_decision.py",
                  "abcd9680f746b62f88578496b9aa9acde44454012195a8be702c1a89d92726aa")
    direct = fixture(here/"check_hia_native_direct_u8.py",
                     "15de73e3c11d8b755672df513f043dbdea66dcfeb216db03084540ec91de3909")
    raw = pinned(report_path, REPORT)
    report = json.loads(raw)
    original = ctx["frame"](report)
    need(report["requests"] == 149 and len(report["images_sha256"]) == 2, "different SDK trial")
    pinned(root/"hepta/hia_json_preflight_native.py", ctx["ADAPTER"])
    pinned(root/"tools/hia_agent_native_qualification.py", direct["QUALIFICATION"])
    pinned(g3/"flat", ctx["AGENT"])
    pinned(g3/"elf", direct["AGENT"])
    sys.path.insert(0, str(root))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from tools.hia_agent_native_qualification import add_assembly_v2

    def image(path, source_pin, flat_pin):
        source = pinned(path, source_pin)
        code = direct["command"](g3/"flat", "assemble", source)
        need(sha256(code).hexdigest() == flat_pin, "assembler drift " + path.name)
        return NativeHiaJsonImage(code, flat_pin)

    sha = image(root/"examples/hia_bootstrap/sha256_stream.hepta", HASH_SOURCE, HASH_FLAT)
    gate = image(here/"context_decision.hepta", ctx["SOURCE"], ctx["FLAT"])
    picker = image(here/"context_source.hepta", SELECT_SOURCE, SELECT_FLAT)
    digests = 0

    def native_digest(data):
        nonlocal digests
        scratch = ctypes.create_string_buffer(1184)
        need(not invoke(sha, b"\x00", 32, scratch)
             and not invoke(sha, b"\x01"+data, 32, scratch), "stream initialization")
        actual = invoke(sha, b"\x02", 32, scratch)
        need(actual == sha256(data).digest(), "independent digest mismatch")
        digests += 1
        return actual

    baseline = struct.pack("<90Q", *original)
    need(native_digest(baseline).hex() == FRAME, "SDK frame mismatch")
    names = ("baseline", "rewrite")
    sources = [s.replace("\n#", "\nexports(transform)\n#", 1).encode("ascii") for s in
               (add_assembly_v2(redundant_additions=128), add_assembly_v2(optimized=True))]
    source_hashes = [native_digest(s) for s in sources]
    need([h.hex() for h in source_hashes] == [direct["PINS"][name][0] for name in names], "source mismatch")
    sdk_hashes = b"".join(bytes.fromhex(h) for h in report["images_sha256"])
    # This binds an ordered SDK image pair and the two corresponding direct
    # sources. Shared SDK images and direct objects use different ABIs here.
    payload = (b"HIABIND1" + native_digest(raw) + sdk_hashes + bytes.fromhex(FRAME)
               + bytes.fromhex(ctx["FLAT"]) + b"".join(source_hashes) + b"".join(sources))
    bound = native_digest(payload)
    need(bound.hex() == BINDING and len(payload) == 7836, "unrecognized SDK comparison")

    # Derive counterfactual boundaries from measured integers only.
    charge = original[1] + 2 * (max(original[4:42:2]) + max(original[5:42:2]))
    pairs = [r["ab_a_ns"] + r["ba_a_ns"] - r["ab_b_ns"] - r["ba_b_ns"] for r in report["blocks"]]
    low = sorted(pairs)[2]
    forecast = original[2]
    first_refusal = (low * forecast + 2047) // 2048 - charge
    first_demand = charge * 2048 // low + 1
    decision = report["decision"]["forecast"]
    need(charge == decision["total_charge_ns"] and pairs == decision["block_savings_ns"]
         and first_demand == decision["first_strictly_positive_demand"]
         and first_refusal > 1 and decision["signal"] == "consider_rewrite", "inconsistent arithmetic")
    cases = [
        ("recorded_forecast", 0, forecast, 1),
        ("last_lower_cost", first_refusal-1, forecast, 1),
        ("first_higher_cost", first_refusal, forecast, 0),
        ("last_short_horizon", 0, first_demand-1, 0),
        ("first_long_horizon", 0, first_demand, 1),
        ("one_call", 0, 1, 0),
    ]
    objects, results = {}, []
    for label, additional, calls, expected in cases:
        changed = original.copy()
        changed[1] += additional
        changed[2] = calls
        packet = struct.pack("<90Q", *changed)
        need(packet[:8] == baseline[:8] and packet[24:] == baseline[24:], "sample drift")
        signal = invoke(gate, packet, 8)
        need(signal == word(expected) and ctx["reference"](changed) == expected, "timing rule mismatch")
        interval = invoke(picker, bound + signal, 16)
        need(len(interval) == 16, "missing source selection")
        offset, length = struct.unpack("<QQ", interval)
        source = payload[offset:offset+length]
        need(source == sources[expected] and offset + length <= len(payload), "wrong source")
        obj = direct["command"](g3/"elf", "assemble", source)
        subject = names[expected]
        _, pin, size, text_size, _ = direct["PINS"][subject]
        need(native_digest(obj).hex() == pin and len(obj) == size
             and len(direct["object_code"](obj)) == text_size, "unexpected direct output")
        need(objects.setdefault(subject, obj) == obj, "same source emitted differently")
        results.append({"scenario": label, "additional_ns": additional, "forecast_calls": calls,
                        "frame_sha256": native_digest(packet).hex(), "selected": subject,
                        "object_bytes": len(obj), "object_sha256": pin})

    # No refusal may yield an assembly source. These checks do not invoke
    # the final assembler on a rejected interval or on unknown source data.
    refused = Counter()

    def refuse(category, request, capacity=16):
        need(not invoke(picker, request, capacity), "source emitted on " + category)
        refused[category] += 1

    for i in range(32):
        altered = bytearray(bound)
        altered[i] ^= 1
        refuse("digest", bytes(altered)+word(0))
    for size in range(40):
        refuse("short_request", (bound+word(1))[:size])
    for capacity in range(16):
        refuse("short_output", bound+word(1), capacity)
    for value in (2, (1 << 64)-1):
        refuse("word", bound+word(value))
    refuse("trailing", bound+word(1)+b"!")
    for i in (0, 8, 40, 72, 104, 136, 168, 200, 232, 7547):
        altered = bytearray(payload)
        altered[i] ^= 1
        refuse("binding_field", native_digest(bytes(altered))+word(1))
    incomplete = original.copy()
    incomplete[3] = 0
    need(not invoke(gate, struct.pack("<90Q", *incomplete), 8), "incomplete cost report")
    need(sum(refused.values()) == 101 and set(objects) == set(names), "missing controls")

    observed = {}
    with TemporaryDirectory(prefix="context-replay-") as directory:
        for name, obj in objects.items():
            actual = direct["execute"](Path(directory), name, obj)
            need(actual == bytes((x + 7) & 255 for x in range(256)), "execution mismatch")
            observed[name] = native_digest(actual).hex()
    return {"schema": "hepta.audit.native_hia_context_replay.v1",
            "recorded_report_sha256": REPORT, "ordered_sdk_images": report["images_sha256"],
            "binding_sha256": bound.hex(), "gate_sha256": ctx["FLAT"], "selector_sha256": SELECT_FLAT,
            "digest_image_sha256": HASH_FLAT, "digest_comparisons": digests,
            "measured_block_savings_floor_ns": low, "charge_ns": charge,
            "first_hypothetical_extra_cost_rejected_ns": first_refusal,
            "first_hypothetical_call_count_considered": first_demand,
            "scenarios": results, "selector_refusals": refused, "incomplete_cost_refused": True,
            "outputs_sha256": observed, "invocations_per_unique_object": 256,
            "public_decision": "keep_baseline", "slot_activated": False,
            "scope": "Recorded SDK timing inputs. Conditional forecast and sensitivity controls. "
                     "Objects are assembled again, not installed. GNU ld is used for execution."}


if __name__ == "__main__":
    need(len(sys.argv) == 4, "supply ROOT G3_DIRECTORY SDK_DECISION_JSON")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
