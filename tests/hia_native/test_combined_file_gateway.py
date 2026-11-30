"""Execute admitted gateway HIA and original parameter/plan HIA through the public VM."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from combined_file_gateway_vm_observer import Buffer, BufferVM

HERE = Path(__file__).resolve().parents[2]
PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument("--source", type=Path, default=HERE)
PARSER.add_argument("--hepta", type=Path, required=True)
PARSER.add_argument("--output", type=Path, required=True)
ARGS = PARSER.parse_args()
NATIVE = ARGS.source.resolve(strict=True) / "native"
COMPILER = ARGS.hepta.resolve(strict=True)
CALL = 0xfffffff0
DELIVERY = 0xffffffcd
INVALID = 0xffffffff
CANCELLED = 0xfffffff7
GROW = 0xffffffd0
WORD = lambda text: int.from_bytes(text.encode("ascii"), "little")
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
get = lambda raw, offset: struct.unpack_from("<Q", raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value)


def load_vm(stem):
    metadata = json.loads((NATIVE / (stem + "_composition.json")).read_text())
    return BufferVM((NATIVE / (stem + ".hepta")).read_bytes(), metadata["aliases"], COMPILER)


INPUT_PATHS = [Path(__file__).resolve(), Path(__file__).resolve().with_name("combined_file_gateway_vm_observer.py")]
INPUT_PATHS += [NATIVE / (stem + suffix) for stem in
                ("filebytes_gateway_combined", "filebytes_gateway_v3", "file_info_params", "binary_read_params", "binary_call_plan")
                for suffix in (".hepta", "_composition.json")]
INPUT_PATHS += sorted((COMPILER / "hepta").rglob("*.py")) + sorted((COMPILER / "tools").rglob("*.py"))
INPUTS = {str(path): path.read_bytes() for path in INPUT_PATHS}


GATEWAY = load_vm("filebytes_gateway_combined")
ORIGINAL = load_vm("filebytes_gateway_v3")
PARAMS = {1: load_vm("file_info_params"), 2: load_vm("binary_read_params")}
PLAN = load_vm("binary_call_plan")
CHECKS = []


def check(name, condition, **details):
    if not condition:
        raise AssertionError((name, details))
    CHECKS.append({"name": name, **details})


def frame(kind, *, old=False, caller=b"caller-\xce\xb1"):
    payload = b'{"host":"alpha","path":"/tmp/x"}'
    if old:
        return b"HFBGWQ01" + Q(kind, bool(caller), len(payload), 0, 0) + payload
    return (b"HRDIQ002" if kind == 1 else b"HRDRQ002") + Q(1, len(payload), bool(caller), len(caller), 0) + payload + caller


class State:
    def __init__(self, vm, request, *, output=256, work=8192):
        self.vm, self.s, self.o, self.w = vm, request, bytes(output), bytes(work)
        self.last_code = None

    def clone(self):
        other = State(self.vm, self.s)
        other.o, other.w, other.last_code = self.o, self.w, self.last_code
        return other

    def call(self):
        result = self.vm.invoke("entry", [Buffer("s", "readbuf", self.s),
                                         Buffer("o", "mutbuf", self.o),
                                         Buffer("w", "mutbuf", self.w)])
        assert result["buffers"]["s"] == self.s
        self.o, self.w = result["buffers"]["o"], result["buffers"]["w"]
        self.last_code = result["values"][0]
        resources = result["report"]["vm"]["resources"]
        assert resources["live_owners"] == resources["live_bytes"] == resources["live_local_loans"] == 0
        return self.last_code

    def request(self):
        at, size = get(self.w, 288), get(self.w, 296)
        return self.w[at:at + size]

    def raw_reply(self, code, data, *, size=None):
        w = bytearray(self.w)
        at, capacity = get(w, 304), get(w, 312)
        assert len(data) <= capacity
        w[at:at + len(data)] = data
        put(w, 320, get(w, 16))
        put(w, 328, code)
        put(w, 352, len(data) if size is None else size)
        self.w = bytes(w)
        return self.call()

    def reply(self, code, data):
        if len(data) > get(self.w, 312):
            seq = get(self.w, 16)
            assert self.grow(self.raw_reply(DELIVERY, b"", size=len(data))) == CALL
            assert get(self.w, 16) == seq and get(self.w, 280) == 1
            assert get(self.w, 312) >= len(data)
        return self.grow(self.raw_reply(code, data))

    def grow(self, code):
        count = 0
        while code == GROW:
            assert get(self.o, 0) == WORD("HGRWS002")
            kind, needed = get(self.o, 8), get(self.o, 16)
            if kind == 1:
                assert needed > len(self.w)
                self.w += bytes(needed - len(self.w))
            elif kind == 2:
                assert needed > len(self.o)
                self.o += bytes(needed - len(self.o))
            else:
                raise AssertionError(("unexpected finite fixture growth", kind, needed))
            count += 1
            assert count < 24
            code = self.call()
        return code


def parameters(kind):
    payload = b'{"host":"alpha","path":"/tmp/x"}'
    source = b"HBPRQ001" + Q(len(payload), kind) + payload
    result = PARAMS[kind].invoke("entry", [Buffer("s", "readbuf", source),
                                           Buffer("o", "mutbuf", bytes(512)),
                                           Buffer("w", "mutbuf", bytes(66048), False)])
    out = result["buffers"]["o"]
    check("actual-typed-params-kind-" + str(kind), result["values"] == [256]
          and get(out, 0) == WORD("HBPRR001") and get(out, 8) == 0 and get(out, 16) == kind)
    size = 256 + sum(get(out, offset) for offset in range(88, 152, 8))
    return out[:size]


TYPED = {kind: parameters(kind) for kind in (1, 2)}


def ready(kind, *, old=False, vm=GATEWAY, work=8192):
    state = State(vm, frame(kind, old=old), work=work)
    code = state.call()
    grows = 0
    while code == GROW:
        assert get(state.o, 0) == WORD("HGRWS002") and get(state.o, 8) == 1
        required = get(state.o, 16)
        assert required > len(state.w)
        state.w += bytes(required - len(state.w))
        code = state.call()
        grows += 1
        assert grows < 8
    assert code == CALL and get(state.w, 8) == 1 and get(state.w, 48) == kind - 1
    request = state.request()
    expected = b"HBPRQ001" + Q(len(b'{"host":"alpha","path":"/tmp/x"}'), kind) + b'{"host":"alpha","path":"/tmp/x"}'
    check("typed-request-exact-" + str(kind) + ("-old" if old else "-current"), request == expected, work_growths=grows)
    assert state.reply(256, TYPED[kind]) == CALL
    if old:
        assert get(state.w, 8) == 2 and get(state.w, 48) == 2
    else:
        check("selection-query20-exact-" + str(kind), get(state.w, 8) == 7
              and get(state.w, 48) == 3 and state.request() == b"HRCFGQ01" + Q(20, 5) + b"alpha")
    return state


READY = {kind: ready(kind) for kind in (1, 2)}
SELECTED = {}
for kind in (1, 2):
    for classification in range(4):
        state = READY[kind].clone()
        sequence = get(state.w, 16)
        result = state.reply(64, b"HRCFGM01" + Q(0, 0, 32, WORD("HRCFSL01"), 1, classification, 0))
        if classification < 3:
            check(f"fallback-marker-{kind}-{classification}", result == 32
                  and state.o[:32] == b"HFBSEL01" + Q(classification, 0, 0)
                  and get(state.w, 8) == 0 and get(state.w, 16) == sequence)
        else:
            check("selected-plan-child-" + str(kind), result == CALL and get(state.w, 8) == 2
                  and get(state.w, 48) == 2 and get(state.w, 16) == sequence + 1
                  and state.request()[:8] == b"HBPLQ001")
            SELECTED[kind] = state


normal = b"HRCFGM01" + Q(0, 0, 32, WORD("HRCFSL01"), 1, 0, 0)
for offset, value in [(0, 0), (8, 1), (16, 1), (24, 31), (32, 0), (40, 0),
                      (48, 4), (48, (1 << 64) - 1), (56, 1)]:
    state = READY[1].clone()
    payload = bytearray(normal)
    put(payload, offset, value)
    code = state.reply(64, payload)
    check(f"selection-field-refusal-{offset}-{value}", code == INVALID and state.o[:8] != b"HFBSEL01")
for code in (0, 63, 65, INVALID, CANCELLED):
    state = READY[1].clone()
    result = state.reply(code, normal)
    check("selection-code-refusal-" + str(code), result == INVALID and state.o[:8] != b"HFBSEL01")
for size in (0, 63, 65):
    state = READY[1].clone()
    result = state.raw_reply(64, normal, size=size)
    check("selection-size-refusal-" + str(size), result == INVALID)
for offset, value in [(272, 2), (280, 2), (320, 0), (336, 1), (344, 1), (360, 1)]:
    state = READY[1].clone()
    w = bytearray(state.w)
    at = get(w, 304)
    w[at:at + 64] = normal
    put(w, 320, get(w, 16))
    put(w, 328, 64)
    put(w, 352, 64)
    put(w, offset, value)
    state.w = bytes(w)
    check("selection-action-refusal-" + str(offset), state.call() == INVALID)


for kind in (1, 2):
    for offset in (48 + 10, len(READY[kind].s) - 1):
        state = READY[kind].clone()
        source = bytearray(state.s)
        source[offset] ^= 1
        state.s = bytes(source)
        before = state.w
        check(f"complete-input-refusal-{kind}-{offset}", state.call() == INVALID and state.w == before)
    state = READY[kind].clone()
    source = bytearray(state.s)
    put(source, 16, get(source, 16) - 1)
    put(source, 32, get(source, 32) + 1)
    state.s = bytes(source)
    check("header-boundary-change-refusal-" + str(kind), state.call() == INVALID)


for kind in (1, 2):
    current = ready(kind, old=True)
    original = ready(kind, old=True, vm=ORIGINAL)
    check("legacy-request-plan-identical-" + str(kind), current.request() == original.request())
    for state in (current, original, SELECTED[kind].clone()):
        result = PLAN.invoke("entry", [Buffer("s", "readbuf", state.request()),
                                       Buffer("o", "mutbuf", bytes(512)),
                                       Buffer("w", "mutbuf", bytes(4096), False)])
        code = result["values"][0]
        plan = result["buffers"]["o"][:code]
        assert code < 512 and get(plan, 8) == 2
        assert state.reply(code, plan) == CALL
        check("original-plan-root-query9", get(state.w, 8) == 3 and get(state.w, 48) == 3
              and state.request()[:16] == b"HRCFGQ01" + Q(9))
        error = b"root-denied"
        assert state.reply(32 + len(error), b"HRCFGM01" + Q(1, 0, len(error)) + error) == CALL
        result = PLAN.invoke("entry", [Buffer("s", "readbuf", state.request()),
                                       Buffer("o", "mutbuf", bytes(512)),
                                       Buffer("w", "mutbuf", bytes(4096), False)])
        code = result["values"][0]
        plan = result["buffers"]["o"][:code]
        assert state.reply(code, plan) == 32
        check("original-root-error-never-fallback", state.o[:8] == b"HRCFGM01"
              and get(state.o, 8) == 1 and state.o[32:32 + len(error)] == error
              and get(state.w, 8) == 0)


for kind in (1, 2):
    state = SELECTED[kind].clone()
    # Exact admitted original plan/config reply fixtures advance the unchanged
    # six-phase gateway; this controls the routing boundary, not an SSH execution.
    root_request = b"HRCFGQ01" + Q(9, 0)
    first = b"HBPLR001" + Q(2, kind, 2, 0, 0, 0, len(root_request)) + root_request
    assert state.reply(len(first), first) == CALL
    assert state.reply(32, b"HRCFGM01" + Q(0, 0, 0)) == CALL
    second = b"HBPLR001" + Q(3, kind, 0, kind, 0, 1, 0)
    assert state.reply(len(second), second) == CALL
    check("transport-host-query17-" + str(kind), state.request() == b"HRCFGQ01" + Q(17, 5) + b"alpha")
    assert state.reply(32, b"HRCFGM01" + Q(0, 0, 0)) == CALL
    check("transport-pin-query19-" + str(kind), state.request() == b"HRCFGQ01" + Q(19, 5) + b"alpha")
    assert state.reply(32, b"HRCFGM01" + Q(0, 0, 0)) == CALL
    check("selected-transport-child-" + str(kind), get(state.w, 48) == 4
          and get(state.w, 8) == 6 and state.request()[:8] == b"HFBTRQ03")
    for code, payload in [(32, b"HRCFGM01" + Q(1, 0, 4) + b"fail"), (CANCELLED, b""), (INVALID, b"")]:
        attempt = state.clone()
        returned = attempt.reply(code, payload)
        check(f"transport-error-no-fallback-{kind}-{code}", returned == code
              and attempt.o[:8] != b"HFBSEL01" and get(attempt.w, 8) == 0)


state = ready(1, work=4096)
check("original-scratch-growth-then-selection", get(state.w, 8) == 7)
state = State(GATEWAY, frame(1), work=4096)
assert state.call() == GROW and get(state.w, 8) == 100
required = get(state.o, 16)
source = bytearray(state.s)
put(source, 16, get(source, 16) - 1)
put(source, 32, get(source, 32) + 1)
state.s = bytes(source)
state.w += bytes(required - len(state.w))
check("pre-capture-json-caller-boundary-change-refused", state.call() == INVALID)
for mutation in ("unknown-magic", "version", "caller-flag", "caller-length", "reserved", "json-size"):
    state = State(GATEWAY, frame(1))
    source = bytearray(state.s)
    if mutation == "unknown-magic":
        source[0] ^= 1
    else:
        offset = {"version": 8, "caller-flag": 24, "caller-length": 32, "reserved": 40, "json-size": 16}[mutation]
        put(source, offset, {"version": 2, "caller-flag": 2, "caller-length": 1000,
                             "reserved": 1, "json-size": (1 << 64) - 1}[mutation])
    state.s = bytes(source)
    check("input-frame-refusal-" + mutation, state.call() == INVALID)


vms = [GATEWAY, ORIGINAL, *PARAMS.values(), PLAN]
assert all(Path(path).read_bytes() == raw for path, raw in INPUTS.items())
report = {
    "input_files": {path: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for path, raw in INPUTS.items()},
    "all_observed_source_inputs_unchanged": True,
    "schema": "hia.runtime.combined-file-gateway.vm-controls.v1",
    "status": "PASS", "checks": CHECKS, "check_count": len(CHECKS),
    "actual_hia_vm_calls": sum(len(vm.calls) for vm in vms),
    "actual_parameter_sources_executed": True,
    "actual_original_plan_source_executed": True,
    "all_product_functions_unchanged_by_observer": True,
    "all_observer_owners_and_loans_dropped": True,
    "actual_config_query20_executed": False,
    "actual_ssh_transport_executed": False,
    "complete_runtime_qualified": False,
    "source_sha256": GATEWAY.source_sha256,
    "calls": [call for vm in vms for call in vm.calls],
}
output = ARGS.output.resolve()
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
print(json.dumps({"status": report["status"], "checks": len(CHECKS),
                  "actual_hia_vm_calls": report["actual_hia_vm_calls"],
                  "report": str(output), "bytes": output.stat().st_size,
                  "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}), flush=True)
