#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private controls for the actual public capture adapter and scheduler.

The enclosing frontend handoff is the declared assembly fixture. The capture
owner, child process, request borrow, allocations, detach/restore, polling,
handler drop and retirement execute the generated native adapter.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import time

WAIT, DROP, INVALID, RESOURCE = 0xFFFFFFDF, 0xFFFFFFF7, 0xFFFFFFFF, 0xFFFFFFFC
U64 = (1 << 64) - 1
LOADER_SHA = "5f94ccbc2c6074922565e842da6d33799ca52f96975e6422bcaa93126e55e1a1"
GATEWAY = dict(bytes=230364, sha256="54b0bf3420b8ce7d20900ce2a0bf93c5a92304363a0fa35c682dfa1be9c2e90c")
FX = dict(wake=1280, wake_node=1288, wake_mode=1296, handled=1304,
          auto_retire=1312, front_result=1320, eof=1328)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def q(address, offset=0):
    return ctypes.c_uint64.from_address(address + offset).value


def put(address, offset, value):
    ctypes.c_uint64.from_address(address + offset).value = value & U64


def words(address, values):
    ctypes.memmove(address, struct.pack("<" + "Q" * len(values), *values), 8 * len(values))


def load_exact(path, expected):
    raw = path.read_bytes()
    assert identity(raw)["sha256"] == expected
    spec = importlib.util.spec_from_file_location("qualified_transport_control", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, raw


def wait_until(predicate, label, seconds=5):
    end = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < end, label
        time.sleep(.002)


class Scheduler:
    def __init__(self, module, build, gateway, environment):
        self.module, self.build = module, build
        self.transport = module.Transport(build["transport_report"])
        self.call_native = self.transport.elf.function("fixture_call", 6)
        self.allocate_native = self.transport.elf.function("fixture_allocate", 1)
        self.unmap_native = self.transport.elf.function("fixture_unmap", 2)
        self.proof = json.loads(Path(build["composition_path"]).read_bytes())
        assert identity(Path(build["composition_path"]).read_bytes()) == build["composition"]
        self.layout, self.fields = self.proof["layout"], self.proof["memory"]["original_constants"]
        self.fields.update(self.proof["constants"])
        self.allocations, self.nodes = {}, []
        self.engine = self.allocate(32768)
        self.pm = self.allocate(4096)
        self.environ = [ctypes.create_string_buffer(value) for value in environment]
        self.envp = (ctypes.c_void_p * (len(environment) + 1))(
            *[ctypes.addressof(value) for value in self.environ], 0)
        self.images = (ctypes.c_void_p * self.layout["slot_count"])()
        self.images[self.layout["gateway_slot"]] = gateway.address
        self.images[self.layout["capture_slot"]] = ctypes.addressof(self.transport.actor)
        self.images[self.layout["bootstrap_slot"]] = self.transport.bootstrap.address
        self.images[self.layout["wire_slot"]] = self.transport.wire.address
        self.images[self.layout["helper_slot"]] = ctypes.addressof(self.transport.helpers)
        put(self.engine, 0, ctypes.addressof(self.images))
        put(self.engine, 8, self.engine + self.layout["descriptor_table"])
        put(self.engine, 480, ctypes.addressof(self.envp))
        put(self.engine, self.layout["process_cell"], self.pm + 1256)
        self.gd = self.engine + self.layout["descriptor_table"] + self.layout["gateway_slot"] * 64
        self.cd = self.gd + 64
        self.gc = self.engine + 512 + self.layout["gateway_slot"] * 64
        self.cc = self.gc + 64
        put(self.gd, 0, gateway.address)
        put(self.cd, 0, ctypes.addressof(self.transport.actor))
        self.gateway = gateway
        self.sequence = 0
        self.closed = False
        self.cross_guards = []
        for slot in (127, 137):
            for base in (self.engine + self.layout["descriptor_table"], self.engine + 512):
                pointer = base + slot * 64
                data = bytes([slot]) * 64
                ctypes.memmove(pointer, data, 64)
                self.cross_guards.append((pointer, data))
        put(self.engine, self.layout["work_high"], 1 << 63)
        put(self.engine, self.layout["output_high"], 1 << 63)
        self.other_word = 1 << 9
        put(self.engine, self.fields["HP_WORK_WORD"], self.other_word)
        put(self.engine, self.fields["HP_OUTPUT_WORD"], self.other_word)
        self.module.LIBC.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        self.module.LIBC.mincore.restype = ctypes.c_int

    def allocate(self, capacity):
        value = self.allocate_native(capacity)
        assert 0 < value < (1 << 63), value
        self.allocations[value] = capacity
        return value

    def mapped(self, pointer):
        vector = ctypes.c_ubyte()
        ctypes.set_errno(0)
        result = self.module.LIBC.mincore(pointer, 4096, ctypes.byref(vector))
        assert result == 0 or ctypes.get_errno() == 12
        return result == 0

    def call(self, operation, node=0, a=0, b=0):
        value = self.call_native(self.engine, self.pm, node, operation, a, b)
        self.check_cross_guards()
        return value

    def check_cross_guards(self):
        for pointer, data in self.cross_guards:
            assert ctypes.string_at(pointer, len(data)) == data
        assert q(self.engine, self.layout["work_high"]) == 1 << 63
        assert q(self.engine, self.layout["output_high"]) == 1 << 63
        assert q(self.engine, self.fields["HP_WORK_WORD"]) & ~3 == self.other_word
        assert q(self.engine, self.fields["HP_OUTPUT_WORD"]) & ~3 == self.other_word

    def counts(self):
        hub = q(self.pm, 1256)
        if not hub:
            return dict(allocated=0, freed=0, spawned=0, reaped=0)
        actor = q(hub, 24)
        return dict(zip(("allocated", "freed", "spawned", "reaped"),
                        (q(actor, at) for at in (200, 208, 216, 224))))

    def settled(self, expected):
        wait_until(lambda: self.counts() == dict(allocated=expected, freed=expected,
            spawned=expected, reaped=expected), ("owner did not settle", expected))
        return self.counts()

    def top_node(self, raw, work, out):
        self.sequence += 1
        node = self.allocate(4096)
        entry = dict(node=node, work=work, out=out, request=work + 256, raw=raw,
                     context=0, retired=False, pending=False)
        f = self.fields
        for name, value in (("PN_GENERATION", self.sequence), ("PN_OWNERSHIP", 3),
                ("PN_ENGINE", self.engine), ("PN_INPUT", work + 256), ("PN_INPUT_LENGTH", len(raw))):
            put(node, f[name], value)
        words(node + f["PN_DESCRIPTOR"], [0, 0, 0, self.sequence, 0, 0, WAIT, 0])
        words(node + f["PN_CONTINUATION"], [1, 2, self.sequence,
              self.layout["gateway_slot"], 0, len(raw), WAIT, 0])
        self.nodes.append(entry)
        return entry

    def start(self, raw, pending=True):
        assert ctypes.string_at(self.gd + 8, 56) == bytes(56)
        assert ctypes.string_at(self.cd + 8, 56) == bytes(56)
        assert ctypes.string_at(self.gc, 128) == bytes(128)
        work, out = self.allocate(4096), self.allocate(4096)
        ctypes.memmove(work + 256, raw, len(raw))
        entry = self.top_node(raw, work, out)
        words(self.gd, [self.gateway.address, work, 4096, self.sequence, out, 4096, WAIT, 0])
        words(self.gc, [1, 2, self.sequence, self.layout["capture_slot"], 256, len(raw), WAIT, 0])
        put(self.engine, self.fields["HP_WORK_WORD"], self.other_word | 1)
        put(self.engine, self.fields["HP_OUTPUT_WORD"], self.other_word | 1)
        result = self.call(0, entry["node"], entry["request"], len(raw))
        entry["context"] = q(self.cd, 8)
        entry["first_result"] = result
        assert result in (WAIT, 64), result
        assert q(entry["context"], 456) == self.engine
        assert q(entry["context"], 48) == entry["request"]
        assert q(entry["context"], 56) == len(raw)
        assert ctypes.string_at(entry["request"], len(raw)) == raw
        if pending:
            assert result == WAIT
            self.detach_pending(entry)
        return entry

    def detach_pending(self, entry):
        node, f = entry["node"], self.fields
        put(node, f["PN_HP_ACTIVE"], 1)
        assert self.call(3, node) == 0
        assert q(node, f["PN_HP_CONTEXT"]) == entry["context"]
        assert q(entry["context"], 432) == node
        assert self.call(5, node) == 0
        before = q(self.pm, f["PM_PENDING"])
        assert self.call(5, node) == 0 and q(self.pm, f["PM_PENDING"]) == before
        assert q(node, f["PN_KIND"]) == 11
        put(node, f["PN_NEXT"], q(self.pm, f["PM_ALL"]))
        put(self.pm, f["PM_ALL"], node)
        entry["pending"] = True
        assert ctypes.string_at(self.gd + 8, 56) == bytes(56)
        assert ctypes.string_at(self.cd + 8, 56) == bytes(56)
        assert ctypes.string_at(self.gc, 128) == bytes(128)

    def result(self, entry):
        context = entry["context"]
        assert q(context, 8) == 2
        raw = ctypes.string_at(q(context, 224), q(context, 448))
        magic, kind, reason, error, status, stdoutlen, stderrlen, reserved = struct.unpack("<8Q", raw[:64])
        assert magic == int.from_bytes(b"HPCPR001", "little") and reserved == 0
        assert len(raw) == 64 + stdoutlen + stderrlen
        assert ctypes.string_at(entry["request"], len(entry["raw"])) == entry["raw"]
        return dict(kind=kind, reason=reason, errno=error, raw_wait_status=status), raw[64:64 + stdoutlen], raw[64 + stdoutlen:]

    def wait_wake(self, expected):
        before = q(self.pm, FX["wake"])
        wait_until(lambda: self._poll_changed(before), "native future did not wake", 5)
        assert q(self.pm, FX["wake_node"]) == expected["node"]
        assert q(self.pm, FX["wake_mode"]) == 2
        assert q(expected["context"], 8) == 2

    def _poll_changed(self, previous):
        self.call(9)
        return q(self.pm, FX["wake"]) != previous

    def resume(self, entry):
        assert self.call(10, entry["node"]) == 0
        assert q(entry["node"], self.fields["PN_HP_ACTIVE"]) == 0
        assert q(self.pm, FX["front_result"]) == 64
        assert q(entry["node"], self.fields["PN_HP_CONTEXT"]) == entry["context"]
        assert ctypes.string_at(entry["request"], len(entry["raw"])) == entry["raw"]

    def unlink(self, node):
        f = self.fields
        cursor, parent = q(self.pm, f["PM_ALL"]), None
        while cursor:
            if cursor == node:
                if parent is None:
                    put(self.pm, f["PM_ALL"], q(cursor, f["PN_NEXT"]))
                else:
                    put(parent, f["PN_NEXT"], q(cursor, f["PN_NEXT"]))
                return
            parent, cursor = cursor, q(cursor, f["PN_NEXT"])

    def confirm_retired(self, entry):
        for pointer in (entry["work"], entry["out"], entry["context"]):
            assert not self.mapped(pointer), ("retained request mapping", pointer)
            self.allocations.pop(pointer, None)
        assert q(entry["node"], self.fields["PN_HP_CONTEXT"]) == 0
        assert q(entry["node"], self.fields["PN_HP_WORKMAP"]) == 0
        assert q(entry["node"], self.fields["PN_HP_OUTMAP"]) == 0
        entry["retired"] = True

    def retire(self, entry):
        assert self.call(6, entry["node"]) == 0
        self.confirm_retired(entry)
        assert self.call(6, entry["node"]) == 0
        self.unlink(entry["node"])

    def clear_completed_attached(self, entry):
        ctypes.memset(self.gc, 0, 64)
        put(entry["node"], self.fields["PN_HP_ACTIVE"], 0)
        assert self.call(3, entry["node"]) == 0
        self.retire(entry)

    def close(self):
        if self.closed:
            return
        assert all(entry["retired"] for entry in self.nodes)
        assert self.call(8) == 0
        assert self.call(12) == 0
        self.closed = True
        for pointer, capacity in list(self.allocations.items()):
            assert self.unmap_native(pointer, capacity) == 0
            del self.allocations[pointer]


def gate_environment(module, output):
    gates, markers = output / "gates", output / "markers"
    gates.mkdir(); markers.mkdir()
    body = """last=
target=
for value do target=$last; last=$value; done
/bin/cat >/dev/null
printf '%s\n' "$$" > "$HIA_MARKERS/$target"
while [ ! -f "$HIA_GATES/$target" ]; do /bin/sleep 0.01; done
printf '%s' "$target"
printf 'err-%s' "$target" >&2
exit 7"""
    environment = module.script_environment(output / "ssh-fixture", body)
    environment += [b"HIA_GATES=" + os.fsencode(gates), b"HIA_MARKERS=" + os.fsencode(markers)]
    return environment, gates, markers


def concurrency_control(module, build, gateway, output):
    output.mkdir()
    environment, gates, markers = gate_environment(module, output)
    s = Scheduler(module, build, gateway, environment)
    assert s.counts() == dict(allocated=0, freed=0, spawned=0, reaped=0)
    a = s.start(module.request(b"first", after=1, limit=7))
    b = s.start(module.request(b"second", after=7, limit=3))
    assert a["context"] != b["context"] and a["work"] != b["work"]
    wait_until(lambda: (markers / "first").is_file() and (markers / "second").is_file(), "SSH fixture did not start")
    assert q(s.pm, s.fields["PM_PENDING"]) == 2
    assert s.counts() == dict(allocated=2, freed=0, spawned=2, reaped=0)
    # Idle preflight allocations occupy only gateway ownership. Restore must
    # free these unrelated settled rows before installing a detached request.
    idle_work, idle_out = s.allocate(4096), s.allocate(4096)
    words(s.gd, [gateway.address, idle_work, 4096, 77, idle_out, 4096, 64, 64])
    put(s.engine, s.fields["HP_WORK_WORD"], s.other_word | 1)
    put(s.engine, s.fields["HP_OUTPUT_WORD"], s.other_word | 1)
    (gates / "first").write_bytes(b"release\n")
    s.wait_wake(a)
    s.resume(a)
    assert not s.mapped(idle_work) and not s.mapped(idle_out)
    s.allocations.pop(idle_work); s.allocations.pop(idle_out)
    fields, out, err = s.result(a)
    assert fields == dict(kind=0, reason=0, errno=0, raw_wait_status=7 << 8)
    assert out == b"first" and err == b"err-first"
    assert q(s.pm, s.fields["PM_PENDING"]) == 1 and q(b["context"], 8) == 1
    s.retire(a)
    (gates / "second").write_bytes(b"release\n")
    s.wait_wake(b); s.resume(b)
    fields2, out2, err2 = s.result(b)
    assert fields2 == fields and out2 == b"second" and err2 == b"err-second"
    s.retire(b)
    assert q(s.pm, s.fields["PM_PENDING"]) == 0 and q(s.engine, 128) == 2
    counts = s.settled(2)
    s.close()
    return dict(case="two_detached_requests_restore_in_original_owner", owner=counts,
        native_pending_incremented_once=True, saved_borrows_immutable=True,
        idle_gateway_mappings_released=True, other_high_word_and_rows_preserved=True,
        all_three_mappings_per_request_retired=True)


def eof_control(module, build, gateway, output):
    output.mkdir()
    environment, gates, markers = gate_environment(module, output)
    s = Scheduler(module, build, gateway, environment)
    nodes = [s.start(module.request(name)) for name in (b"cancel-first", b"cancel-second")]
    wait_until(lambda: all((markers / name).is_file() for name in ("cancel-first", "cancel-second")), "cancel fixtures did not start")
    pids = [int((markers / name).read_text()) for name in ("cancel-first", "cancel-second")]
    handles = [q(entry["context"], 24) for entry in nodes]
    for entry in nodes:
        put(entry["node"], s.fields["PN_TOKEN_CANCELLED"], 1)
    for _ in range(3):
        s.call(9); time.sleep(.003)
    assert all(q(entry["context"], 8) == 1 and q(entry["context"], 24) == handle
               for entry, handle in zip(nodes, handles))
    assert q(s.pm, FX["wake"]) == 0 and q(s.pm, s.fields["PM_PENDING"]) == 2
    reader, writer = os.pipe()
    try:
        os.write(writer, b"x")
        assert s.call(13, a=reader) == U64 - 10
        assert q(s.pm, s.fields["PM_PHASE"]) == 0 and q(s.pm, FX["eof"]) == 0
        os.close(writer); writer = -1
        assert s.call(13, a=reader) == 0
    finally:
        os.close(reader)
        if writer >= 0: os.close(writer)
    assert q(s.pm, FX["eof"]) == 1 and q(s.pm, s.fields["PM_PHASE"]) == 3
    assert q(s.pm, s.fields["PM_PENDING"]) == q(s.pm, s.fields["PM_ALL"]) == 0
    assert q(s.pm, FX["handled"]) == 2 and q(s.pm, FX["front_result"]) == DROP
    for entry in nodes:
        s.confirm_retired(entry)
        assert q(entry["node"], s.fields["PN_FUTURE_DROPPED"]) == 1
    counts = s.settled(2)
    assert all(module.process_birth(pid) is None for pid in pids)
    nullfd = os.open("/dev/null", os.O_RDONLY)
    try:
        assert s.call(13, a=nullfd) == 0
    finally:
        os.close(nullfd)
    assert s.counts() == counts and q(s.engine, 128) == 2
    s.close()
    return dict(case="actual_pipe_eof_destroys_two_owned_handlers", context_token_alone_did_not_drop=True,
        non_eof_byte_did_not_close_scope=True, repeated_eof_did_not_release_twice=True,
        original_children_absent=True, owner=counts, all_request_mappings_retired=True,
        enclosing_service_send_drain_policy_exercised=False)


def borrow_control(module, build, gateway, output):
    output.mkdir()
    marker = output / "started-pid"
    env = module.script_environment(output / "ssh-fixture", "/bin/cat >/dev/null\n"
        + "printf '%s\\n' \"$\" > " + shlex.quote(str(marker)) + "\nexec /bin/sleep 5")
    s = Scheduler(module, build, gateway, env)
    entry = s.start(module.request(), pending=False)
    assert entry["first_result"] == WAIT
    context, request = entry["context"], entry["request"]
    handle = q(context, 24)
    assert handle
    wait_until(lambda: marker.is_file() and q(handle, 80) > 0, "actual borrowed request child did not start")
    assert s.counts() == dict(allocated=1, freed=0, spawned=1, reaped=0)
    other = ctypes.create_string_buffer(entry["raw"])
    assert s.call(1, a=ctypes.addressof(other), b=len(entry["raw"])) == INVALID
    assert s.call(2, a=request, b=len(entry["raw"]) - 1) == INVALID
    assert s.call(0, a=request, b=len(entry["raw"])) == INVALID
    assert s.call(8) == U64 - 21
    assert q(context, 8) == 1 and q(context, 24) == handle and q(s.engine, 128) == 1
    assert s.call(2, a=request, b=len(entry["raw"])) == DROP
    assert q(context, 8) == 3 and q(context, 24) == 0
    assert s.call(2, a=request, b=len(entry["raw"])) == INVALID
    s.clear_completed_attached(entry)
    counts = s.settled(1); s.close()
    return dict(case="borrow_identity_and_single_drop", wrong_pointer_refused=True,
        wrong_extent_refused=True, duplicate_submit_refused=True, active_destroy_refused=True,
        duplicate_drop_refused=True, owner=counts)


def loopback_control(module, build, gateway, original, output):
    output.mkdir()
    Remote, fixture_pin = module.loopback_class(original)
    remote = Remote(output)
    s = None
    try:
        probe = subprocess.run(remote.argv("/bin/true"), input=b"", stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=5)
        assert probe.returncode == 0 and not probe.stdout and not probe.stderr, probe.stderr
        client = remote.root / "adapter-ssh-config"
        client.write_text("Host hia-process-fixture\n  HostName 127.0.0.1\n  Port " + str(remote.port)
            + "\n  User " + remote.user + "\n  IdentityFile " + str(remote.root / "client")
            + "\n  IdentitiesOnly yes\n  UserKnownHostsFile " + str(remote.known_hosts)
            + "\n  GlobalKnownHostsFile /dev/null\n")
        environment = module.script_environment(output / "ssh-client",
            "exec " + shlex.quote(remote.ssh) + " -F " + shlex.quote(str(client)) + " \"$@\"")
        s = Scheduler(module, build, gateway, environment)
        entry = s.start(module.request(after=0, limit=1), pending=False)
        if entry["first_result"] == WAIT:
            s.detach_pending(entry); s.wait_wake(entry); s.resume(entry)
        else:
            ctypes.memset(s.gc, 0, 64)
        fields, out, err = s.result(entry)
        assert fields == dict(kind=0, reason=0, errno=0, raw_wait_status=0) and not err, (fields, err)
        result = json.loads(out)
        assert len(result["processes"]) == 1 and result["snapshot_atomic"] is False
        copied = ctypes.string_at(q(entry["context"], 120), q(entry["context"], 136))
        assert copied == s.transport.helper_bytes[64:] + entry["raw"][-32:]
        if entry["pending"]: s.retire(entry)
        else: s.clear_completed_attached(entry)
        counts = s.settled(1); s.close()
        return dict(case="real_ssh_native_helper_through_public_capture", fixture=fixture_pin,
            actual_helper_plus_32_bytes=identity(copied), stdout=identity(out), owner=counts,
            scheduler_wait=entry["first_result"] == WAIT)
    finally:
        if s is not None and not s.closed and all(row["retired"] for row in s.nodes):
            s.close()
        remote.close()


def release_failure_control(module, build, gateway, output):
    output.mkdir()
    env = module.script_environment(output / "ssh-fixture", "/bin/cat >/dev/null\nexec /bin/sleep 0.1")
    s = Scheduler(module, build, gateway, env)
    entry = s.start(module.request(), pending=False)
    assert entry["first_result"] == WAIT
    context, request = entry["context"], entry["request"]
    handle = q(context, 24)
    wait_until(lambda: q(handle, 240) == 1 and q(handle, 24) == 1,
               "completed unpolled request not available")
    assert s.counts() == dict(allocated=1, freed=0, spawned=1, reaped=1)
    module.fail_one_request_munmap(handle)
    first = s.call(2, a=request, b=len(entry["raw"]))
    assert first == RESOURCE and q(context, 8) == 3 and q(context, 24) == 0
    error = q(context, 464)
    assert error == U64 - 4 and q(handle, 24) == 0
    assert q(s.cd, 48) == RESOURCE and q(s.cd, 56) == 0
    second = s.call(2, a=request, b=len(entry["raw"]))
    assert second == INVALID and q(handle, 24) == 0 and q(context, 464) == error
    s.clear_completed_attached(entry)
    assert q(handle, 24) == 0
    counts = s.settled(1); s.close()
    return dict(case="completed_unpolled_release_munmap_eio", actual_kernel_errno=5,
        public_return=first, retained_context_errno=error, caller_handle_cleared=True,
        duplicate_public_drop=second, final_reference_count=q(handle, 24),
        reset_and_retire_did_not_release_twice=True, owner=counts,
        injected_request_mapping_reclaimed_at_driver_exit=True)


def ownership_refusals(module, build, gateway):
    cases = ("detach_wrong_engine", "detach_wrong_node", "detach_missing_work",
             "detach_capture_output_owned", "restore_wrong_entry",
             "restore_wrong_engine", "pending_sequence", "retire_active")
    results = []
    # Fork before any native owner is started. The child constructs malformed
    # scheduler state in real guarded mappings and must hit the actual fatal
    # ownership boundary; no fake request is submitted to the native actor.
    for case in cases:
        child = os.fork()
        if child == 0:
            try:
                s = Scheduler(module, build, gateway, [b"PATH=/usr/bin:/bin"])
                raw = module.request()
                work, out, context = s.allocate(4096), s.allocate(4096), s.allocate(4096)
                ctypes.memmove(work + 256, raw, len(raw))
                entry = s.top_node(raw, work, out)
                node, f = entry["node"], s.fields
                words(s.gd, [gateway.address, work, 4096, 1, out, 4096, WAIT, 0])
                words(s.cd, [ctypes.addressof(s.transport.actor), context, 4096, 1, 0, 0, WAIT, 0])
                words(s.gc, [1, 2, 1, s.layout["capture_slot"], 256, len(raw), WAIT, 0])
                words(s.cc, [1, 0, 1, 0, 0, 0, WAIT, 0])
                put(context, 8, 1); put(context, 456, s.engine)
                put(context, 48, work + 256); put(context, 56, len(raw))
                put(node, f["PN_HP_ACTIVE"], 1)
                put(s.engine, f["HP_WORK_WORD"], s.other_word | 3)
                put(s.engine, f["HP_OUTPUT_WORD"], s.other_word | 1)
                assert s.counts() == dict(allocated=0, freed=0, spawned=0, reaped=0)
                if case == "retire_active":
                    s.call(6, node)
                elif case.startswith("detach_"):
                    if case == "detach_wrong_engine": put(context, 456, s.engine + 8)
                    if case == "detach_wrong_node": put(context, 432, node + 8)
                    if case == "detach_missing_work": put(s.engine, f["HP_WORK_WORD"], s.other_word | 1)
                    if case == "detach_capture_output_owned": put(s.engine, f["HP_OUTPUT_WORD"], s.other_word | 3)
                    s.call(3, node)
                else:
                    assert s.call(3, node) == 0
                    if case == "restore_wrong_entry": put(s.gd, 0, gateway.address + 8)
                    if case == "restore_wrong_engine": put(context, 456, s.engine + 8)
                    if case == "pending_sequence":
                        put(node, f["PN_CONTINUATION"] + 16, 2)
                        s.call(5, node)
                    else:
                        s.call(4, node)
                os._exit(124)
            except BaseException:
                os._exit(125)
        observed, status = os.waitpid(child, 0)
        assert observed == child and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 126, (case, status)
        results.append(dict(case=case, native_ownership_refusal_exit=126, actor_started=False))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "loader", "gateway-image", "original-runtime", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    paths = [args.build.resolve(strict=True), args.loader.resolve(strict=True),
             args.gateway_image.resolve(strict=True), Path(__file__).resolve()]
    captures = {path: path.read_bytes() for path in paths}
    build = json.loads(captures[paths[0]])
    assert build["status"] == "PASS_BUILD" and build["actual_native_capture_unchanged"]
    assert build["outer_frontend_qualification_fixture"] and not build["full_public_service_qualified"]
    module, loaded = load_exact(paths[1], LOADER_SHA)
    assert loaded == captures[paths[1]]
    gateway = module.Flat(paths[2], GATEWAY)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    print(json.dumps(dict(stage="ownership_refusals", status="START")), flush=True)
    results = ownership_refusals(module, build, gateway)
    print(json.dumps(dict(stage="ownership_refusals", status="PASS", cases=len(results))), flush=True)
    controls = (("concurrency", concurrency_control), ("borrow", borrow_control), ("eof", eof_control))
    for label, function in controls:
        print(json.dumps(dict(stage=label, status="START")), flush=True)
        row = function(module, build, gateway, output / label)
        results.append(row)
        print(json.dumps(row), flush=True)
    print(json.dumps(dict(stage="loopback", status="START")), flush=True)
    row = loopback_control(module, build, gateway, args.original_runtime, output / "loopback")
    results.append(row); print(json.dumps(row), flush=True)
    # Install the deliberately pointer-specific syscall fault only after every
    # ordinary test. It is local to this short-lived qualification thread.
    print(json.dumps(dict(stage="release_fault", status="START")), flush=True)
    row = release_failure_control(module, build, gateway, output / "release-fault")
    results.append(row); print(json.dumps(row), flush=True)
    assert all(path.read_bytes() == raw for path, raw in captures.items())
    report = dict(schema="hepta.runtime.host-processes-public-transport.qualification.v1",
        status="PASS", source_inputs={str(path): identity(raw) for path, raw in captures.items()},
        captured_loader_source_executed=True, results=results, actual_native_controls=True,
        private_enclosing_frontend_fixture=True, original_capture_owner_unchanged=True,
        full_public_service_qualified=False, public_registered=False)
    (output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], cases=len(results),
                         full_public_service_qualified=False)), flush=True)


if __name__ == "__main__":
    main()
