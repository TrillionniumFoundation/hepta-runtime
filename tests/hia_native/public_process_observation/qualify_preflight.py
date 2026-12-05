#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the native read/status preflight with real record I/O and exact child bytes."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
from types import ModuleType

import qualify_admission as admission
import qualify_binding as binding
from qualify_binding import encode, pack, sha, word
from qualify_directory import NativeDirectory
from qualify_native_wire import CARRIER_PIN, INVALID, original_reply


CALL = 0xfffffff0
GROW = 0xffffffd0
DELIVERY = 0xffffffcd
CANCELLED = 0xfffffff7
ACTION = 256
MAX_RECORD = 4 * 1024 * 1024
TASKS = (0, 1, 2, 3, 4, 5, 6, 2, 3, 7, 2, 7)


def load_images(build, carrier_path):
    receipt = json.loads((build / "CONSTRUCTION.json").read_bytes())
    assert receipt["status"] == "PASS" and not receipt["public_route_qualified"]
    raw = carrier_path.read_bytes()
    assert sha(raw) == CARRIER_PIN
    carrier = ModuleType("observation_preflight_carrier")
    exec(compile(raw, str(carrier_path), "exec"), carrier.__dict__)
    images = {}
    for name, row in receipt["components"].items():
        images[name] = carrier.CurrentImage(
            build / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
            admission=build / "COMPILER_ADMISSION.json", admission_sha256=receipt["compiler_admission"]["sha256"])
    return carrier, images


def message(payload=b"", *, error=0):
    return b"HRCFGM01" + pack(int(bool(error)), error, len(payload)) + payload


def actual_config(carrier, images, root, hosts):
    raw = encode({"state_dir": str(root), "hosts": hosts})
    wire = b"HRCFGJ01" + pack(2, 100, 6, len(raw)) + b"/state" + raw
    out, work = carrier.Guarded(1 << 20), carrier.Guarded(1 << 20)
    used = images["config_json"].call(wire, out, work)
    assert 64 < used < out.size
    arena = ctypes.string_at(out.address, used)
    assert arena[:8] == b"HRCFGA01"
    return message(b"HRCFGI01" + pack(3, len(arena)) + arena)


class RegistryRead:
    """Run the unchanged mechanical syscall bridge and fresh HIA record reader."""

    def __init__(self, runtime, output, carrier, image):
        source = runtime / "authoring/public_process_v1/record_io_bridge.S"
        original = source.read_bytes()
        library_path = output / "retained-record-io-abi.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-Wl,-z,noexecstack", str(source),
                        "-o", str(library_path)], check=True)
        assert source.read_bytes() == original
        self.library = ctypes.CDLL(str(library_path))
        self.run = self.library.runtime_process_record_io_call
        self.run.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.run.restype = ctypes.c_uint64
        self.carrier, self.image = carrier, image
        self.source_sha256 = sha(original)

    def __call__(self, wire):
        buffer = ctypes.create_string_buffer(wire, len(wire))
        out = self.carrier.Guarded(64 + MAX_RECORD)
        work = self.carrier.Guarded(8 << 20)
        before = set(os.listdir("/proc/self/fd"))
        code = self.run(self.image._address, ctypes.addressof(buffer), len(wire),
                        out.address, out.size, work.address, work.size)
        assert buffer.raw == wire
        assert set(os.listdir("/proc/self/fd")) == before
        out.check()
        work.check()
        head = ctypes.string_at(out.address, 64)
        assert code == 64 and head[:8] == b"PJIOR001", (code, head.hex())
        used = word(head, 32)
        assert used <= MAX_RECORD
        return code, ctypes.string_at(out.address, 64 + used)


class FixtureChildren:
    """Loan one physical read and the frozen config; do not open a remote job."""

    def __init__(self, carrier, images, directory, record_read, root, hosts, *, config_error=False):
        self.carrier, self.images, self.record_read = carrier, images, record_read
        self.root, self.config_error = root, config_error
        self.directory, self.directory_syscalls = directory, []
        self.snapshot = actual_config(carrier, images, root, hosts)
        self.jobs = root / "jobs"

    def native(self, name, wire, output=1 << 20, workspace=1 << 20):
        out, work = self.carrier.Guarded(output), self.carrier.Guarded(workspace)
        code = self.images[name].call(wire, out, work)
        assert code < 0xffff0000, (name, hex(code))
        data = ctypes.string_at(out.address, out.size)
        if name == "value":
            assert code == 32 and data[:8] == b"HJSVR002"
            return code, data[:32 + word(data, 16)]
        if name == "params":
            assert code == 256 and data[:8] == b"PJOPR001"
            state = word(data, 8)
            assert state < 2, (name, state)
            size = word(data, 56) + word(data, 64) if state == 0 else word(data, 72)
            return code, data[:256 + size]
        if name == "binding":
            assert code == 64 and data[:8] == b"PJBOR001"
            assert word(data, 8) != 2
            return code, data[:64 + word(data, 24)]
        if name == "record":
            assert code == 512 and data[:8] == b"PJRCR001"
            assert word(data, 8) != 2 and word(data, 8) != 3
            return code, data[:512 + word(data, 56)]
        return code, data[:code]

    def deliver(self, phase, wire):
        if phase == 1:
            return self.native("value", wire)
        if phase == 2:
            return self.native("params", wire)
        if phase in (3, 8, 11):
            return self.native("binding", wire)
        if phase in (4, 9):
            assert wire == b"HRCFGQ01" + pack({4: 6, 9: 16}[phase], 0)
            if self.config_error and phase == 9:
                value = message(b"retained configuration diagnostic", error=12)
            else:
                value = message(os.fsencode(self.root)) if phase == 4 else self.snapshot
            return len(value), value
        if phase == 5:
            target = os.fsencode(self.jobs)
            assert wire == b"PJODQ001" + pack(1, len(target), 0, 0, 0, 0, 0) + target
            code, value, trace, _ = self.directory.drive(wire)
            self.directory_syscalls.extend(trace)
            return code, value
        if phase == 6:
            length = word(wire, 16)
            assert wire[:64] == b"PJIOQ001" + pack(1, length, 0, 0, 0, 0, 0)
            assert wire[64:].startswith(os.fsencode(self.jobs) + b"/")
            return self.record_read(wire)
        if phase == 7:
            name, size = word(wire, 16), word(wire, 24)
            assert wire[:64] == b"PJRCQ001" + pack(1, name, size, 0, 0, 0, 0)
            return self.native("record", wire, output=512 + len(wire), workspace=max(1 << 20, len(wire) + 70000))
        assert phase in (10, 12)
        assert wire[:8] == (b"HPCFQ001" if phase == 10 else b"HPCNQ001")
        assert wire[32 + word(wire, 8):] == self.snapshot
        return self.native("profile", wire)


def drive(carrier, module, children, kind, raw, *, pooled=False, cancel=0, corrupt=None):
    request = b"PJOGQ001" + pack(kind, pooled, len(raw), 0) + raw
    out, work = carrier.Guarded(64), carrier.Guarded(1024)
    deliveries = {}
    arrivals, actions, growth = [], [], []
    expected_phase = 1
    for _ in range(100):
        code = module.call(request, out, work)
        if code == GROW:
            frame = ctypes.string_at(out.address, 32)
            assert frame[:8] == b"HGRWS002" and word(frame, 24) == 0
            which, size = word(frame, 8), word(frame, 16)
            growth.append((which, size))
            if which == 1:
                work = work.grow(size)
            else:
                assert which == 2
                out = out.grow(size)
            continue
        if code != CALL:
            head = ctypes.string_at(out.address, 64)
            if code == 64:
                assert head[:8] == b"PJOGR001" and word(head, 16) == kind
                extent = 64 + sum(word(head, at) for at in (24, 32, 40, 48, 56))
                assert extent <= out.size
                result = ctypes.string_at(out.address, extent)
                assert module.call(request, out, work) == INVALID
            else:
                result = None
            return code, result, arrivals, actions, growth
        state = ctypes.string_at(work.address, ACTION + 112)
        action = state[ACTION:]
        assert action[:8] == b"PJOGA001"
        phase = word(state, 8)
        sequence, target, reset = (word(action, offset) for offset in (8, 16, 24))
        source, length, destination, capacity = (word(action, offset) for offset in (32, 40, 48, 56))
        assert target == TASKS[phase - 1] and reset in (0, 1)
        assert word(action, 64) == 0
        wire = ctypes.string_at(work.address + source, length)
        if reset == 0:
            assert phase == expected_phase and sequence == phase
            arrivals.append(phase)
            if cancel == phase:
                reply_code, reply = CANCELLED, b""
            else:
                reply_code, reply = children.deliver(phase, wire)
                actions.append({"phase": phase, "child": target, "input_sha256": sha(wire),
                                "output_sha256": sha(reply), "child_code": reply_code})
            deliveries[sequence] = (wire, reply_code, reply)
        else:
            previous, reply_code, reply = deliveries[sequence]
            assert previous == wire and phase in (1, 2, 3, 4, 7, 8, 9, 10, 11, 12)
        if len(reply) > capacity:
            assert phase not in (5, 6)
            reply_code, used = DELIVERY, len(reply)
        else:
            ctypes.memmove(work.address + destination, reply, len(reply))
            used = len(reply)
            expected_phase = phase + 1
        if corrupt is not None and corrupt[0] == phase:
            ctypes.c_uint64.from_address(work.address + ACTION + corrupt[1]).value = corrupt[2]
        ctypes.c_uint64.from_address(work.address + ACTION + 64).value = sequence
        ctypes.c_uint64.from_address(work.address + ACTION + 72).value = reply_code
        ctypes.c_uint64.from_address(work.address + ACTION + 96).value = used
    raise AssertionError(("preflight did not finish", arrivals, actions, growth))


def split(result):
    cursor = 64
    spans = []
    for offset in (24, 32, 40, 48, 56):
        count = word(result, offset)
        spans.append(result[cursor:cursor + count])
        cursor += count
    assert cursor == len(result)
    return spans


def config_row(profile):
    row = {k: profile[k] for k in ("ssh_target", "remote_state_dir", "execution_mode")}
    if profile["native"]:
        roles = admission.fixture("installed")["configured"]
        row["native_jobs"] = {role: {"executable": item["path"], "sha256": item["pin"]}
                              for role, item in roles.items()}
    return row


def compare_binding(proc, kind, params, record, profile, pooled, plan):
    request = dict(stage="plan", kind=kind, params=params, record=record, profile=profile, pooled=pooled)
    expected = original_reply(proc, request)
    status = word(plan, 8)
    tag = word(plan, 16)
    assert status == 0, hex(status)
    actual = {"plan": tag, "seconds": word(plan, 40)}
    if tag == 3:
        actual["hex"] = plan[64:].hex()
    else:
        actual["body"] = ""
    assert actual == expected, (request, actual, expected)


def fixtures():
    for kind in (1, 2):
        for native in (False, True):
            for pooled in (False, True):
                yield f"{kind}-{native}-{pooled}", kind, native, pooled, binding.RECORD, binding.PARAMS
    yield "system-read", 1, False, True, binding.RECORD | {"system_jobctl": True}, binding.PARAMS | {"limit": (1 << 64) - 1}
    yield "system-status", 2, False, False, binding.RECORD | {"system_jobctl": True}, binding.PARAMS


def qualify(args):
    args.output.mkdir()
    carrier, images = load_images(args.native, args.carrier)
    oracle, rust_source = binding.oracle(args.runtime, args.output)
    io = RegistryRead(args.runtime, args.output, carrier, images["record_io"])
    directory = NativeDirectory(carrier, images)
    results = []
    try:
        with subprocess.Popen([oracle], stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8") as original:
            for label, kind, native, pooled, record, params in fixtures():
                root = args.output / label
                (root / "jobs").mkdir(parents=True)
                (root / "jobs/job-01.json").write_bytes(encode(record))
                case_profile = binding.PROFILE | {"native": native}
                hosts = {"rog": config_row(case_profile)}
                children = FixtureChildren(carrier, images, directory, io, root, hosts)
                code, result, arrivals, actions, growth = drive(
                    carrier, images["preflight"], children, kind, encode(params), pooled=pooled)
                assert code == 64 and word(result, 8) == 0, (label, code, result, actions)
                plan, typed, projected, profile, pins = split(result)
                compare_binding(original, kind, params, record, case_profile, pooled, plan)
                assert typed[:8] == b"PJOPR001" and projected[:8] == b"PJRCR001" and profile[:8] == b"PJBOP001"
                if label == "system-read":
                    assert word(typed, 48) == 16384 and word(typed, 96) == (1 << 64) - 1
                if native:
                    assert pins == admission.profile(admission.fixture("installed"))
                else:
                    assert not pins
                assert arrivals == list(range(1, 13 if native else 12))
                results.append(dict(case=label, output_sha256=sha(result), actions=actions, growth=growth,
                                    directory_syscalls=children.directory_syscalls))
            original.stdin.close()
            assert original.wait(timeout=10) == 0

        common = {"rog": config_row(binding.PROFILE)}
        for label, raw, error, stop in (
                ("invalid-id", encode(binding.PARAMS | {"job_id": "../bad"}), b"invalid job id `../bad`", 3),
                ("typed-status", b'{"host":"rog","job_id":"job-01","limit":0}',
                 b"unknown field `limit`, expected `host` or `job_id`", 2),
                ("directory-refusal", encode(binding.PARAMS), b"Not a directory (os error 20)", 5),
                ("missing", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 6),
                ("symlink", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 6),
                ("multiply-linked-record", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 6),
                ("oversized-record", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 6),
                ("wrong-record-id", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 7),
                ("malformed-record", encode(binding.PARAMS), b"unknown or invalid durable job `job-01`", 7),
                ("stored-host-absent", encode(binding.PARAMS | {"host": "rog-ts"}),
                 b"unknown host `rog`; call host_list for configured names", 11),
                ("configured-target-drift", encode(binding.PARAMS | {"host": "rog-ts"}),
                 b"durable job host binding changed; remote operation requires independent reconciliation", 11),
                ("request-host-mismatch", encode(binding.PARAMS | {"host": "rog-ts"}),
                 b"job `job-01` belongs to host `rog`, not `rog-ts`", 11),
                ("configuration-refusal", encode(binding.PARAMS), b"retained configuration diagnostic", 9)):
            root = args.output / label
            path = root / "jobs/job-01.json"
            if label == "directory-refusal":
                root.touch()
            elif label in ("invalid-id", "typed-status", "missing"):
                root.mkdir()
            else:
                path.parent.mkdir(parents=True)
            if label == "symlink":
                kept = root / "fixture"
                kept.write_bytes(encode(binding.RECORD))
                path.symlink_to(kept)
            elif label == "oversized-record":
                with path.open("xb") as large:
                    large.truncate(MAX_RECORD + 1)
            elif label == "malformed-record":
                path.write_bytes(b"{")
            elif label not in ("invalid-id", "typed-status", "missing", "directory-refusal"):
                record = binding.RECORD | ({"id": "other"} if label == "wrong-record-id" else {})
                path.write_bytes(encode(record))
                if label == "multiply-linked-record":
                    os.link(path, root / "other-link")
            hosts = common
            if label == "stored-host-absent":
                hosts = {"rog-ts": config_row(binding.PROFILE)}
            if label == "configured-target-drift":
                hosts = {"rog": config_row(binding.PROFILE | {"ssh_target": "changed"})}
            children = FixtureChildren(carrier, images, directory, io, root, hosts,
                                       config_error=label == "configuration-refusal")
            code, result, arrivals, actions, growth = drive(
                carrier, images["preflight"], children, 2, raw)
            assert code == 64 and word(result, 8) == (2 if label == "typed-status" else 1), (label, code, result, actions)
            assert split(result) == [error, b"", b"", b"", b""], (label, split(result)[0])
            assert arrivals == list(range(1, stop + 1)), (label, arrivals)
            if label in ("invalid-id", "typed-status", "directory-refusal"):
                assert not path.parent.exists()
            if label == "missing":
                assert path.parent.is_dir() and not path.exists()
            results.append(dict(case=label, output_sha256=sha(result), actions=actions, growth=growth,
                                directory_syscalls=children.directory_syscalls))

        root = args.output / "continuations"
        (root / "jobs").mkdir(parents=True)
        (root / "jobs/job-01.json").write_bytes(encode(binding.RECORD))
        children = FixtureChildren(carrier, images, directory, io, root, common)
        raw = b'{"job_id":"prior","job_id":"job-01","host":"rog"}'
        code, result, arrivals, actions, growth = drive(carrier, images["preflight"], children, 2, raw)
        assert code == 64 and word(result, 8) == 0 and len(actions) == 12
        assert split(result)[1].endswith(b"rogjob-01") and any(which == 2 for which, _ in growth)
        results.append(dict(case="real-canonical-duplicate", output_sha256=sha(result), actions=actions, growth=growth))
        for phase in range(1, 13):
            code, _, arrivals, actions, growth = drive(carrier, images["preflight"], children, 2, raw, cancel=phase)
            assert code == CANCELLED and arrivals[-1] == phase and len(actions) == phase - 1, (phase, code, actions)
            results.append(dict(case=f"cancel-before-child-{phase}", returncode=code, actions=actions, growth=growth))
        for phase, offset, mismatch in ((2, 16, 4), (6, 40, 0), (10, 8, 1), (11, 56, 1)):
            code, _, arrivals, actions, growth = drive(carrier, images["preflight"], children, 2, raw,
                                                      corrupt=(phase, offset, mismatch))
            assert code == INVALID and arrivals[-1] == phase, (phase, code, actions)
            results.append(dict(case=f"stale-or-mismatched-ack-{phase}-{offset}", returncode=code, growth=growth))
    finally:
        for image in images.values():
            image.close()
    report = dict(status="PASS", cases=results, rust_binding_source_sha256=rust_source,
                  original_record_bridge_sha256=io.source_sha256, actual_native_record_io=True,
                  actual_native_config_arena=True, installed_configuration_query_qualified=False,
                  actual_native_registry_directory=True, installed_process_cache_qualified=False,
                  public_route_qualified=False)
    (args.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(f"PASS: {len(results)} private native read/status preflight cases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("runtime", "native", "carrier", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    os.umask(0o077)
    qualify(parser.parse_args())
