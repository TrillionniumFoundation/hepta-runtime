#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify real retained native work against unchanged original worker tests."""
import argparse
import ctypes
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import threading
import time

from qualify_controller_startup import Guarded, load_images
from qualify_pool_profile_policy import full_u64_entry, pin, stamp
from qualify_pool_profile_file import NativeFiles, Images, Result, request as file_request, decode as file_decode

Q = lambda *words: struct.pack("<" + "Q" * len(words), *words)
MAX = (1 << 64) - 1
INVALID, SHORT, GROW = 0xffffffff, 0xfffffffe, 0xffffffd0
CANCEL = b"observation validation cancelled or expired before authority acceptance"
STOPPED = b"observation validation stopped before authority acceptance"
DEADLINE = b"observation validation deadline; no result accepted"
WRONG_OWNER = b"observation file acceptance attempted outside its lifetime owner thread"
CORE_LATE = b"observation file validation cancelled or expired before acceptance"
ENTRY = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64,
    ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)


class Handle(ctypes.Structure):
    _fields_ = [("generation", ctypes.c_uint64), ("ticket", ctypes.c_uint64)]


class Call(ctypes.Structure):
    _fields_ = [("stop", ctypes.POINTER(ctypes.c_uint64)), ("low", ctypes.c_uint64),
                ("high", ctypes.c_uint64), ("handle", Handle)]


class ChildError(ctypes.Structure):
    _fields_ = [("status", ctypes.c_uint64), ("bytes", ctypes.c_void_p), ("extent", ctypes.c_uint64)]


CHECK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(Call), ctypes.POINTER(ChildError))
RELEASE = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class Work(ctypes.Structure):
    _fields_ = [("context", ctypes.c_void_p), ("worker", CHECK), ("owner", CHECK),
                ("boundary", CHECK), ("release", RELEASE)]


class Event(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_void_p), ("extent", ctypes.c_uint64)]


def decode(raw):
    assert len(raw) >= 96 and raw[:8] == b"HPOVR001"
    words = struct.unpack("<12Q", raw[:96])
    assert words[6] == len(raw)-96 and words[3] <= 31
    return dict(op=words[1], status=words[2], effects=words[3], ticket=words[4],
                code=words[5], active=words[7], phase=words[8],
                deadline=words[9] + (words[10] << 64), generation=words[11], body=raw[96:])


def frame(op, *, generation=7, ticket=0, now=0, stop=0, tid=31, deadline=0, child=0, body=b"", stop_identity=91):
    return b"HPOVQ001" + Q(op, generation, ticket, now & MAX, now >> 64, stop,
        tid, deadline & MAX, deadline >> 64, child, 0, len(body), 0, stop_identity, 0) + body


class RawKernel:
    def __init__(self, image):
        self.image = image
        self.observations = []
        self.cases = {}

    def call(self, wire, state=bytes(512), output=512):
        with Guarded(len(wire)) as source, Guarded(len(state)) as work, Guarded(output) as out:
            if wire:
                ctypes.memmove(source.address, wire, len(wire))
            if state:
                ctypes.memmove(work.address, state, len(state))
            ctypes.memset(out.address, 0xa7, output)
            code = int(self.image._entry(source.address, len(wire), out.address, output, work.address, len(state)))
            assert source.read(len(wire)) == wire
            result, new_state = out.read(output), work.read(len(state))
            if code in (INVALID, SHORT):
                assert result == b"\xa7" * output and new_state == state
            elif code == GROW:
                assert output >= 32 and result[:8] == b"HGRWS002"
                assert result[24:32] == bytes(8) and result[32:] == b"\xa7" * (output-32)
                assert new_state == state
            else:
                assert 96 <= code <= output and result[code:] == b"\xa7" * (output-code)
                decode(result[:code])
            self.observations.append({"request": pin(wire), "before": pin(state), "after": pin(new_state),
                                      "output_capacity": output, "return_u64": code,
                                      "output": pin(result)})
            return code, result, new_state

    def invoke(self, wire, state):
        capacity = 512
        for _ in range(4):
            code, out, next_state = self.call(wire, state, capacity)
            if code != GROW:
                assert code not in (INVALID, SHORT)
                return decode(out[:code]), next_state
            kind, need = struct.unpack_from("<2Q", out, 8)
            if kind == 1:
                assert need > len(state)
                state += bytes(need-len(state))
            else:
                assert kind == 2 and need > capacity
                capacity = need
        raise AssertionError("unbounded raw growth")

    def initialized(self):
        answer, state = self.invoke(frame(0), bytes(512))
        assert answer["status"] == answer["active"] == answer["effects"] == 0
        return state

    def run(self):
        valid = frame(0)
        for n in range(128):
            assert self.call(valid[:n])[0] == INVALID
        for offset, value in [(0, 0), (8, 19), (16, 0), (24, 1), (48, 2), (56, 0),
                               (64, 1), (72, 1), (80, 3), (88, 1), (96, 1),
                               (104, 1), (112, 0), (120, 1)]:
            raw = bytearray(valid); struct.pack_into("<Q", raw, offset, value)
            assert self.call(bytes(raw))[0] == INVALID
        for n in range(32):
            assert self.call(valid, output=n)[0] == SHORT
        for n in [0, 1, 63, 64, 255, 256, 511]:
            code, out, _ = self.call(valid, bytes(n))
            assert code == GROW and struct.unpack_from("<2Q", out, 8) == (1, 512)
        for n in [32, 95, 96, 255, 351]:
            code, out, _ = self.call(valid, bytes(512), n)
            assert code == GROW and struct.unpack_from("<2Q", out, 8) == (2, 352)
        self.cases["malformed_header_short_output_and_workspace"] = len(self.observations)
        start = len(self.observations)
        base = self.initialized()
        for offset, value in [(0, 0), (8, 8), (16, 0), (32, 0), (40, 2), (48, 1), (56, 92), (64, 1)]:
            state = bytearray(base); struct.pack_into("<Q", state, offset, value)
            assert self.call(frame(1, deadline=100), bytes(state))[0] == INVALID
        admission, state = self.invoke(frame(1, deadline=100), base)
        assert (admission["status"], admission["active"], admission["phase"], admission["effects"]) == (2, 1, 1, 8)
        for change in (dict(generation=8), dict(ticket=2), dict(stop_identity=92)):
            args = dict(ticket=1); args.update(change)
            assert self.call(frame(2, **args), state)[0] == INVALID
        for offset, value in [(64, 0), (72, 8), (80, 0), (88, 0), (112, 0), (120, 2),
                               (128, 0), (136, 1), (144, 257), (152, 1), (248, 1)]:
            bad = bytearray(state); struct.pack_into("<Q", bad, offset, value)
            assert self.call(frame(2, ticket=1), bytes(bad))[0] == INVALID
        for op in [3, 6, 7, 14, 15, 16, 17, 18]:
            assert self.call(frame(op, ticket=1), state)[0] == INVALID
        stale = bytearray(base); struct.pack_into("<Q", stale, 32, MAX)
        assert self.call(frame(1, deadline=100, stop=1), bytes(stale))[0] == INVALID
        overflow = bytearray(base); struct.pack_into("<Q", overflow, 24, MAX)
        answer, result = self.invoke(frame(1, deadline=100), bytes(overflow))
        assert answer["body"] == b"observation activity counter overflow" and answer["active"] == MAX
        assert answer["effects"] == 4 and result[:64] == overflow[:64]
        self.cases["owner_ticket_identity_state_phase_and_nonwrapping_ids"] = len(self.observations)-start
        u128 = 0
        for deadline in [1, 100, MAX, MAX+1, MAX+2, (1 << 96)+7, (1 << 128)-1]:
            for now in [deadline-1, deadline, min(deadline+1, (1 << 128)-1)]:
                answer, _ = self.invoke(frame(1, deadline=deadline, now=now), base)
                if now < deadline:
                    assert answer["status"] == 2 and answer["effects"] == 8
                else:
                    assert answer["status"] == 1 and answer["body"] == CANCEL
                    assert answer["effects"] & 1 and answer["active"] == 0
                assert answer["deadline"] == deadline
                u128 += 1
        self.cases["original_u128_deadline_boundary"] = u128
        start = len(self.observations)
        # A queued/running caller drop never releases its original work.
        for was_started in [False, True]:
            _, state = self.invoke(frame(1, deadline=100), base)
            if was_started:
                _, state = self.invoke(frame(2, ticket=1), state)
            answer, state = self.invoke(frame(4, ticket=1), state)
            assert answer["active"] == 1 and answer["effects"] == 0
            if not was_started:
                answer, state = self.invoke(frame(2, ticket=1, now=100), state)
            else:
                answer, state = self.invoke(frame(3, ticket=1), state)
            assert answer["active"] == 0 and answer["phase"] == 10 and answer["effects"] & 1
        # Worker result is selected before simultaneous cancellation/deadline.
        for body in [b"", b"original late file error", bytes(range(256))*32]:
            _, state = self.invoke(frame(1, deadline=100), base)
            _, state = self.invoke(frame(2, ticket=1), state)
            answer, state = self.invoke(frame(3, ticket=1, child=1, body=body, now=101, stop=1), state)
            assert answer["active"] == 0 and answer["phase"] == 9
            answer, state = self.invoke(frame(5, ticket=1, now=102, stop=1), state)
            assert answer["body"] == body and answer["code"] == 100 and answer["phase"] == 10
        # Successful completed work is still refused when its caller accepts late.
        _, ready = self.invoke(frame(1, deadline=100), base)
        _, ready = self.invoke(frame(2, ticket=1), ready)
        _, ready = self.invoke(frame(3, ticket=1), ready)
        answer, _ = self.invoke(frame(5, ticket=1, now=100), ready)
        assert answer["body"] == CANCEL and answer["active"] == 0
        answer, _ = self.invoke(frame(4, ticket=1), ready)
        assert answer["effects"] & 1 and answer["active"] == 0
        # Owner callback and Core boundary are separate checks with one deadline.
        _, ticket = self.invoke(frame(5, ticket=1), ready)
        answer, _ = self.invoke(frame(14, ticket=1, tid=32), ticket)
        assert answer["body"] == WRONG_OWNER and answer["active"] == 0
        _, generic = self.invoke(frame(6, ticket=1, tid=32), ticket)
        answer, _ = self.invoke(frame(7, ticket=1, now=100, tid=32), generic)
        assert answer["body"] == CANCEL and answer["active"] == 0
        _, core = self.invoke(frame(14, ticket=1), ticket)
        _, core = self.invoke(frame(15, ticket=1), core)
        answer, _ = self.invoke(frame(16, ticket=1, now=100), core)
        assert answer["body"] == CORE_LATE and answer["active"] == 0
        _, core = self.invoke(frame(16, ticket=1), core)
        answer, _ = self.invoke(frame(17, ticket=1, now=100), core)
        assert answer["body"] == CANCEL and answer["active"] == 0
        answer, ended = self.invoke(frame(17, ticket=1), core)
        assert answer["status"] == 0 and answer["effects"] == 6 and answer["active"] == 0
        assert self.call(frame(4, ticket=1), ended)[0] == INVALID
        self.cases["cancel_completion_error_custody_and_owner_check_order"] = len(self.observations)-start
        return self.cases


class Native:
    def __init__(self, runtime, build):
        self.construction = json.loads((build / "CONSTRUCTION.json").read_bytes())
        for name, expected in self.construction["source_inputs"].items():
            assert pin((runtime / name).read_bytes()) == expected, name
        self.images = load_images(runtime, build)
        self.image = self.images["pool_validation"]
        full_u64_entry(self.image)
        self.calls, self.errors, self.events, self.references = [], [], [], []
        self.completed_methods = []
        self.lock = threading.Lock()
        def observe(source, extent, out, capacity, work, work_capacity):
            before = ctypes.string_at(out, capacity)
            old_state = ctypes.string_at(work, work_capacity)
            wire = ctypes.string_at(source, extent)
            try:
                result = int(self.image._entry(source, extent, out, capacity, work, work_capacity))
                assert ctypes.string_at(source, extent) == wire
                if result in (INVALID, SHORT):
                    assert ctypes.string_at(out, capacity) == before
                    assert ctypes.string_at(work, work_capacity) == old_state
                    row = {"return_u64": result, "op": struct.unpack_from("<Q", wire, 8)[0]}
                elif result == GROW:
                    assert ctypes.string_at(out, 8) == b"HGRWS002"
                    assert ctypes.string_at(out+32, capacity-32) == before[32:]
                    assert ctypes.string_at(work, work_capacity) == old_state
                    row = {"return_u64": result, "growth": list(struct.unpack("<3Q", ctypes.string_at(out+8, 24)))}
                else:
                    assert 96 <= result <= capacity
                    assert ctypes.string_at(out+result, capacity-result) == before[result:]
                    raw = ctypes.string_at(out, result)
                    row = decode(raw)
                    row["body"] = row["body"].hex()
                    row.update(return_u64=result, input=pin(wire), output=pin(raw))
                with self.lock:
                    row["stop_identity"] = struct.unpack_from("<Q", wire, 112)[0]
                    self.calls.append(row)
                return result
            except BaseException as error:
                with self.lock:
                    self.errors.append(repr(error))
                return INVALID
        self.observer = ENTRY(observe)
        self.address = ctypes.cast(self.observer, ctypes.c_void_p).value
        self.libraries = {}
        for label, item in self.construction["carrier_libraries"].items():
            path = build / item["path"]
            assert pin(path.read_bytes()) == {key:item[key] for key in ("bytes", "sha256")}
            lib = ctypes.CDLL(str(path), use_errno=True)
            lib.hia_pool_validation_create.argtypes = [ctypes.c_void_p]
            lib.hia_pool_validation_create.restype = ctypes.c_void_p
            lib.hia_pool_validation_destroy.argtypes = [ctypes.c_void_p]
            lib.hia_pool_validation_destroy.restype = ctypes.c_int
            lib.hia_pool_validation_submit.argtypes = [ctypes.c_void_p, ctypes.POINTER(Work),
                ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(Handle), ctypes.POINTER(Event)]
            lib.hia_pool_validation_submit.restype = ctypes.c_int
            for method in ("poll", "wait", "drop", "check_current"):
                fn = getattr(lib, "hia_pool_validation_" + method)
                fn.argtypes = [ctypes.c_void_p, Handle, ctypes.POINTER(Event)]
                fn.restype = ctypes.c_int
            lib.hia_pool_validation_finish.argtypes = [ctypes.c_void_p, Handle, ctypes.POINTER(Event)]
            lib.hia_pool_validation_finish.restype = ctypes.c_int
            for method in ("snapshot", "freeze", "drain"):
                fn = getattr(lib, "hia_pool_validation_" + method)
                fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(Event)]
                fn.restype = ctypes.c_int
            lib.hia_pool_validation_event_free.argtypes = [ctypes.POINTER(Event)]
            lib.hia_pool_validation_event_free.restype = None
            if label == "observed":
                lib.hia_pool_validation_create_with_threads.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
                lib.hia_pool_validation_create_with_threads.restype = ctypes.c_void_p
                lib.hia_pool_validation_test_finish_generic.argtypes = [ctypes.c_void_p, Handle, ctypes.POINTER(Event)]
                lib.hia_pool_validation_test_finish_generic.restype = ctypes.c_int
                lib.hia_pool_validation_test_finish_in_thread.argtypes = [ctypes.c_void_p, Handle, ctypes.POINTER(ctypes.c_uint64)]
                lib.hia_pool_validation_test_finish_in_thread.restype = ctypes.c_int
            else:
                assert not hasattr(lib, "hia_pool_validation_create_with_threads")
                assert not hasattr(lib, "hia_pool_validation_test_exit_check")
                assert not hasattr(lib, "hia_pool_validation_test_finish_generic")
            self.libraries[label] = lib
        self.libc = ctypes.CDLL(None)
        self.libc.malloc.argtypes = [ctypes.c_size_t]
        self.libc.malloc.restype = ctypes.c_void_p

    def owner(self, threads=None, *, production=False):
        return Owner(self, threads, production)

    def await_call(self, predicate, seconds=2, start=0):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            with self.lock:
                rows = list(self.calls[start:])
            if any(predicate(row) for row in rows):
                return
            time.sleep(0.001)
        raise AssertionError("original native transition did not complete")


class Context:
    def __init__(self, native, worker=None, owner=None, boundary=None, *, panic_worker=False, panic_owner=False):
        self.native = native
        self.counts = {"worker": 0, "owner": 0, "boundary": 0, "release": 0}
        self.calls = []
        self.errors = []
        self.callbacks = []
        for label, operation, panic in [("worker", worker, panic_worker), ("owner", owner, panic_owner), ("boundary", boundary, False)]:
            if panic:
                callback = CHECK(("hia_pool_validation_test_exit_check", native.libraries["observed"]))
            else:
                def invoke(_, call, result, label=label, operation=operation):
                    try:
                        self.counts[label] += 1
                        value = call.contents
                        self.calls.append({"kind": label, "tid": threading.get_native_id(),
                                           "deadline": value.low + (value.high << 64),
                                           "generation": value.handle.generation, "ticket": value.handle.ticket})
                        body = operation(value) if operation is not None else None
                        if body is not None:
                            assert isinstance(body, bytes)
                            result.contents.status = 1
                            result.contents.extent = len(body)
                            if body:
                                address = native.libc.malloc(len(body))
                                assert address
                                ctypes.memmove(address, body, len(body))
                                result.contents.bytes = address
                        return 0
                    except BaseException as error:
                        self.errors.append(repr(error))
                        return errno.EPROTO
                callback = CHECK(invoke)
            self.callbacks.append(callback)
        def release(_):
            self.counts["release"] += 1
        self.release = RELEASE(release)
        self.work = Work(None, *self.callbacks, self.release)
        native.references.append(self)


class Owner:
    def __init__(self, native, threads, production):
        self.native = native
        self.start_index = len(native.calls)
        assert not production or threads is None
        self.lib = native.libraries["production" if production else "observed"]
        self.pointer = (self.lib.hia_pool_validation_create(native.address) if production else
                        self.lib.hia_pool_validation_create_with_threads(native.address, threads or 512))
        assert self.pointer, ctypes.get_errno()
        self.stop_identity = native.calls[-1]["stop_identity"]
        self.contexts = []

    def take(self, rc, event, *, expected=0):
        try:
            assert rc == expected, (rc, expected, self.native.errors)
            if rc:
                assert not event.bytes and event.extent == 0
                return None
            raw = ctypes.string_at(event.bytes, event.extent)
            answer = decode(raw)
            recorded = dict(answer, body=answer["body"].hex())
            self.native.events.append(recorded)
            assert not self.native.errors, self.native.errors
            assert all(not item.errors for item in self.contexts), [item.errors for item in self.contexts]
            return answer
        finally:
            self.lib.hia_pool_validation_event_free(ctypes.byref(event))

    def submit(self, context=None, *, deadline=None):
        context = context or Context(self.native)
        self.contexts.append(context)
        deadline = deadline if deadline is not None else time.monotonic_ns() + 4_000_000_000
        event, handle = Event(), Handle()
        rc = self.lib.hia_pool_validation_submit(self.pointer, ctypes.byref(context.work),
            deadline & MAX, deadline >> 64, ctypes.byref(handle), ctypes.byref(event))
        return handle, self.take(rc, event), context

    def call(self, name, handle=None, *, core=False, expected=0):
        event = Event()
        args = [self.pointer]
        if handle is not None:
            args.append(handle)
        if name == "finish" and not core:
            name = "test_finish_generic"
        args.append(ctypes.byref(event))
        return self.take(getattr(self.lib, "hia_pool_validation_" + name)(*args), event, expected=expected)

    def returned(self, context=None, *, deadline=None):
        handle, answer, context = self.submit(context, deadline=deadline)
        assert answer["status"] == 2 and answer["effects"] & 8
        answer = self.call("wait", handle)
        assert answer["status"] == 0 and answer["phase"] == 4
        return handle, context

    def snapshot(self, active, stopped):
        answer = self.call("snapshot")
        assert answer["active"] == active and bool(answer["effects"] & 1) == stopped, answer
        return answer

    def close(self):
        self.snapshot(0, bool(self.call("snapshot")["effects"] & 1))
        assert self.lib.hia_pool_validation_destroy(self.pointer) == 0
        assert all(item.counts["release"] == 1 for item in self.contexts), [item.counts for item in self.contexts]
        assert all(not item.errors for item in self.contexts)
        self.pointer = None


def until(predicate, seconds=2):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.001)
    raise AssertionError("original asynchronous boundary did not complete")


def held(native, body=None):
    entered, release = threading.Event(), threading.Event()
    def check(_):
        entered.set()
        assert release.wait(5), "test worker was not released"
        return body
    return Context(native, worker=check), entered, release


def background(function):
    answer = {}
    def run():
        try:
            answer["value"] = function()
        except BaseException as error:
            answer["error"] = repr(error)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, answer


def join(thread, answer, seconds=2):
    thread.join(seconds)
    assert not thread.is_alive() and "error" not in answer, answer
    return answer["value"]


def validation_cases(native):
    passed = native.completed_methods
    owner = native.owner()
    context, entered, release = held(native)
    handle, _, _ = owner.submit(context)
    assert entered.wait(2)
    started = time.monotonic()
    time.sleep(0.01)
    assert time.monotonic()-started < 0.5
    assert owner.call("poll", handle)["status"] == 2
    release.set()
    assert owner.call("wait", handle)["status"] == 0
    assert owner.call("finish", handle)["status"] == 0
    for _ in range(8):
        handle, context = owner.returned()
        assert owner.call("finish", handle)["status"] == 0
        assert context.counts["worker"] == context.counts["owner"] == 1
    owner.snapshot(0, False); owner.close()
    passed.append("workers_leave_owner_responsive_and_hash_each_call")

    owner = native.owner(); releases = []
    for index in range(8):
        context, entered, release = held(native)
        handle, _, _ = owner.submit(context)
        assert entered.wait(2)
        assert owner.call("drop", handle)["status"] == 7
        owner.snapshot(index+1, False)
        releases.append(release)
    handle, _ = owner.returned()
    assert owner.call("finish", handle)["status"] == 0
    owner.snapshot(8, False); owner.call("freeze")
    drain, result = background(lambda: owner.call("drain"))
    time.sleep(0.025); assert drain.is_alive()
    for release in releases:
        release.set()
    assert join(drain, result)["active"] == 0
    owner.snapshot(0, True); owner.close()
    passed.append("dropped_callers_retain_original_work_without_blocking_new_validation")

    owner = native.owner(); context, entered, release = held(native, b"late file identity mismatch")
    handle, _, _ = owner.submit(context)
    assert entered.wait(2)
    owner.call("drop", handle); owner.snapshot(1, False)
    release.set(); until(lambda: owner.call("snapshot")["active"] == 0)
    owner.snapshot(0, True); owner.close()
    passed.append("late_authority_failure_freezes_even_after_caller_cancellation")

    owner = native.owner(); context, entered, release = held(native)
    handle, _, _ = owner.submit(context, deadline=time.monotonic_ns()+500_000_000)
    assert entered.wait(2)
    answer = owner.call("wait", handle)
    assert answer["body"] == DEADLINE
    owner.snapshot(1, True)
    drain, result = background(lambda: owner.call("drain"))
    time.sleep(0.025); assert drain.is_alive()
    release.set(); assert join(drain, result)["active"] == 0
    owner.snapshot(0, True); owner.close()
    passed.append("deadline_discards_late_success_but_does_not_release_running_worker")

    owner = native.owner(1)
    handle, _, _ = owner.submit(Context(native, panic_worker=True))
    answer = owner.call("wait", handle)
    assert answer["status"] == 1 and answer["body"].startswith(b"observation validation worker unavailable: "), answer
    owner.snapshot(0, True)
    _, answer, context = owner.submit()
    assert answer["body"] == CANCEL and context.counts["worker"] == 0
    owner.close(); passed.append("worker_panic_freezes_before_new_work_starts")

    for cause in ["deadline", "stop"]:
        owner = native.owner(1)
        occupant, entered, release = held(native)
        first, _, _ = owner.submit(occupant)
        assert entered.wait(2)
        deadline = time.monotonic_ns()+500_000_000
        second, _, context = owner.submit(deadline=deadline)
        owner.call("drop", second)
        owner.snapshot(2, False)
        if cause == "deadline":
            while time.monotonic_ns() < deadline:
                time.sleep(0.001)
            owner.snapshot(2, False)
        else:
            owner.call("freeze")
        release.set()
        native.await_call(lambda row: row.get("stop_identity") == owner.stop_identity
                          and row.get("generation") == second.generation and row.get("ticket") == second.ticket
                          and row.get("op") == 2 and row.get("phase") == 10, start=owner.start_index)
        assert context.counts["worker"] == 0
        # This native occupier is itself a retained validation ticket. The
        # unchanged Rust fixture's raw Tokio occupier owns no Activity lease.
        owner.snapshot(1 if cause == "deadline" else 0, True)
        answer = owner.call("wait", first)
        assert answer["status"] == 1 and answer["body"] == CANCEL
        owner.snapshot(0, True); owner.close()
    passed.append("queued_worker_rechecks_original_deadline_and_stop_before_full_read")

    owner = native.owner(); tickets = []
    deadline = time.monotonic_ns()+4_000_000_000
    for _ in range(16):
        handle, context = owner.returned(deadline=deadline)
        assert all(row["deadline"] == deadline for row in context.calls)
        tickets.append(handle)
    owner.snapshot(16, False)
    handle, _ = owner.returned(deadline=deadline)
    assert owner.call("finish", handle)["status"] == 0
    owner.snapshot(16, False)
    for index, handle in enumerate(tickets):
        owner.snapshot(16-index, False)
        assert owner.call("finish", handle)["status"] == 0
        owner.snapshot(15-index, False)
    owner.close(); passed.append("retained_owner_tickets_do_not_limit_new_validation")

    owner = native.owner(); tickets = [owner.returned()[0] for _ in range(2)]
    owner.call("freeze")
    drain, result = background(lambda: owner.call("drain"))
    time.sleep(0.025); assert drain.is_alive()
    owner.call("drop", tickets.pop()); owner.snapshot(1, True)
    time.sleep(0.025); assert drain.is_alive()
    owner.call("drop", tickets.pop())
    assert join(drain, result)["active"] == 0
    owner.close(); passed.append("shutdown_waits_for_every_returned_owner_ticket")

    for panic in [False, True]:
        owner = native.owner(1 if panic else None)
        def owner_error(_):
            owner.snapshot(1, False)
            return b"original owner content mismatch"
        context = Context(native, owner=owner_error, panic_owner=panic)
        handle, _ = owner.returned(context)
        if panic:
            completed = ctypes.c_uint64(99)
            assert owner.lib.hia_pool_validation_test_finish_in_thread(owner.pointer, handle, ctypes.byref(completed)) == 0
            assert completed.value == 0
        else:
            assert owner.call("finish", handle)["body"] == b"original owner content mismatch"
        owner.snapshot(0, True); owner.close()
    passed.append("owner_error_and_panic_freeze_before_new_work_starts")

    for before in [False, True]:
        owner = native.owner()
        def cancel(_):
            owner.call("freeze")
        context = Context(native, owner=cancel)
        handle, _ = owner.returned(context)
        if before:
            owner.call("freeze")
        assert owner.call("finish", handle)["body"] == CANCEL
        assert context.counts["owner"] == int(not before)
        owner.snapshot(0, True); owner.close()
    passed.append("owner_finish_checks_stop_before_and_after_its_fresh_read")

    for before in [False, True]:
        owner = native.owner()
        deadline = time.monotonic_ns() + (50_000_000 if before else 1_000_000_000)
        def expire(call):
            original = call.low + (call.high << 64)
            assert original == deadline
            while time.monotonic_ns() < original:
                time.sleep(0)
        context = Context(native, owner=expire)
        handle, _ = owner.returned(context, deadline=deadline)
        if before:
            while time.monotonic_ns() < deadline:
                time.sleep(0.001)
        assert owner.call("finish", handle)["body"] == CANCEL
        assert context.counts["owner"] == int(not before)
        owner.snapshot(0, True); owner.close()
    passed.append("expired_owner_ticket_cannot_begin_or_accept_a_late_success")

    owner = native.owner(1); context, entered, release = held(native)
    handle, _, _ = owner.submit(context, deadline=time.monotonic_ns()+8_000_000_000)
    assert entered.wait(2)
    release.set()
    native.await_call(lambda row: row.get("stop_identity") == owner.stop_identity
                      and row.get("op") == 3 and row.get("generation") == handle.generation
                      and row.get("ticket") == handle.ticket and row.get("phase") == 3, seconds=4, start=owner.start_index)
    owner.snapshot(1, False)
    owner.call("drop", handle); owner.snapshot(0, True); owner.close()
    passed.append("dropping_an_unpolled_completed_worker_result_freezes_and_releases_its_ticket")
    return passed


def core_controls(native):
    results = []
    owner = native.owner(production=True)
    handle, context = owner.returned()
    thread, data = background(lambda: owner.call("finish", handle, core=True))
    answer = join(thread, data)
    assert answer["body"] == WRONG_OWNER and context.counts["owner"] == 0
    owner.snapshot(0, True)
    for method in ("poll", "drop", "finish"):
        owner.call(method, handle, core=(method == "finish"), expected=errno.ENOENT)
    owner.close(); results.append("actual_foreign_owner_tid_and_retired_ticket_rejection")
    owner = native.owner(production=True)
    def stop_in_boundary(_):
        owner.call("freeze")
    context = Context(native, boundary=stop_in_boundary)
    handle, _ = owner.returned(context)
    answer = owner.call("finish", handle, core=True)
    assert answer["body"] == CORE_LATE
    assert context.counts["worker"] == context.counts["owner"] == context.counts["boundary"] == 1
    owner.snapshot(0, True); owner.close()
    results.append("core_boundary_stop_precedes_generic_finish_acceptance")
    lib = native.libraries["production"]
    for high in [1 << 32, 1 << 63]:
        def invalid_wide(source, extent, output, capacity, work, work_capacity):
            return int(native.image._entry(source, extent, output, capacity, work, work_capacity)) | high
        callback = ENTRY(invalid_wide)
        pointer = lib.hia_pool_validation_create(ctypes.cast(callback, ctypes.c_void_p).value)
        assert not pointer and ctypes.get_errno() == errno.EPROTO
    results.append("carrier_rejects_nonzero_upper_u64_return_bits")
    return results


class PinnedFile:
    def __init__(self, native_files, path, maximum, owner):
        self.native = native_files
        self.path = path
        self.maximum = maximum
        self.owner = owner
        answer, _ = native_files.call(file_request(path, maximum=maximum), trace=True)
        assert answer["ok"]
        self.expected_stamp = answer["stamp"]
        self.digest = bytes.fromhex(answer["digest"])
        self.observations = []
        self.addresses = Images(*(native_files.images[name]._address for name in
            ("pool_profile_file", "pool_profile_policy", "pool_profile_sha_stream", "pool_profile_error_text")))

    def verify(self, call, identity=False):
        deadline = call.low + (call.high << 64)
        if identity:
            before = self.owner.call("check_current", call.handle)
            if before["status"]:
                return before["body"]
        wire = file_request(self.path, mode=2 if identity else 1, maximum=self.maximum,
                            expected_stamp=self.expected_stamp, digest=self.digest,
                            checked=not identity, deadline=0 if identity else deadline)
        source = ctypes.create_string_buffer(wire, len(wire))
        result = Result()
        lib = self.native.libraries["production"]
        rc = lib.hia_pool_profile_file_run(ctypes.byref(self.addresses), ctypes.addressof(source), len(wire),
                                          call.stop, ctypes.byref(result))
        try:
            assert rc == 0 and source.raw == wire and result.live_handles_at_terminal == 0
            raw = ctypes.string_at(result.bytes, result.extent)
            answer = file_decode(raw)
            stats = {name: getattr(result, name) for name, _ in Result._fields_[1:]}
            self.observations.append({"identity": identity, "result": pin(raw), "stats": stats,
                                      "tid": threading.get_native_id(), "ok": answer["ok"],
                                      "error": answer.get("error"), "deadline": deadline,
                                      "active": self.owner.call("snapshot")["active"]})
            if not answer["ok"]:
                return answer["error"].encode()
        finally:
            lib.hia_pool_profile_file_result_free(ctypes.byref(result))
        if identity:
            after = self.owner.call("check_current", call.handle)
            if after["status"]:
                return after["body"]
        return None

    def context(self, native):
        return Context(native, worker=lambda call: self.verify(call), owner=lambda call: self.verify(call),
                       boundary=lambda call: self.verify(call, True))


def file_cases(native, files, folder):
    records = []
    for mutation in ["unchanged", "bytes", "replacement", "permissions", "hardlink", "mapped_tail", "worker_tail"]:
        owner = native.owner(production=True)
        path = folder / mutation
        body = b"original" if mutation not in ("mapped_tail", "worker_tail") else bytes([31])* (3*16384+7)
        path.write_bytes(body); path.chmod(0o600)
        pinfile = PinnedFile(files, path, max(1024, len(body)), owner)
        mapping, opened = None, None
        if mutation == "mapped_tail":
            opened = path.open("r+b")
            mapping = mmap.mmap(opened.fileno(), len(body), flags=mmap.MAP_SHARED, prot=mmap.PROT_READ|mmap.PROT_WRITE)
        if mutation == "worker_tail":
            changed = bytearray(body); changed[-1] ^= 1
            path.write_bytes(changed)
            pinfile.expected_stamp = stamp(path)  # Test-only isolation, as in the original unchanged test.
        context = pinfile.context(native)
        handle, admission, _ = owner.submit(context, deadline=time.monotonic_ns()+8_000_000_000)
        assert admission["status"] == 2
        answer = owner.call("wait", handle)
        if mutation == "worker_tail":
            assert answer["body"] == b"observation profile changed"
            owner.snapshot(0, True)
            assert context.counts["owner"] == context.counts["boundary"] == 0
        else:
            assert answer["status"] == 0
            assert len(pinfile.observations) == 1 and pinfile.observations[0]["stats"]["bytes_read"] == len(body)
            if mutation == "bytes":
                path.write_bytes(b"modified")
            elif mutation == "replacement":
                path.rename(path.with_suffix(".old")); path.write_bytes(body); path.chmod(0o600)
            elif mutation == "permissions":
                path.chmod(0o644)
            elif mutation == "hardlink":
                os.link(path, path.with_suffix(".alias"))
            elif mutation == "mapped_tail":
                mapping[-1] ^= 1
                mapping.flush()
                pinfile.expected_stamp = stamp(path)  # No production metadata pin is ever rebased.
                unchanged, _ = files.call(file_request(path, mode=2, maximum=max(1024,len(body)),
                    expected_stamp=pinfile.expected_stamp, digest=pinfile.digest))
                assert unchanged["ok"]
            answer = owner.call("finish", handle, core=True)
            if mutation == "unchanged":
                assert answer["status"] == 0
                owner.snapshot(0, False)
                assert [row["identity"] for row in pinfile.observations] == [False, False, True]
                assert [row["stats"]["bytes_read"] for row in pinfile.observations] == [len(body), len(body), 0]
                assert pinfile.observations[0]["tid"] != threading.get_native_id()
                assert all(row["tid"] == threading.get_native_id() for row in pinfile.observations[1:])
            else:
                assert answer["status"] == 1
                owner.snapshot(0, True)
                assert context.counts["owner"] == 1 and context.counts["boundary"] == 0
                if mutation == "mapped_tail":
                    assert answer["body"] == b"observation profile changed"
                    assert pinfile.observations[-1]["stats"]["bytes_read"] == len(body)
            assert all(row["active"] == 1 for row in pinfile.observations)
        records.append({"mutation": mutation, "calls": context.calls, "counts": dict(context.counts),
                        "files": pinfile.observations, "answer": dict(answer, body=answer["body"].hex())})
        owner.close()
        if mapping is not None:
            mapping.close(); opened.close()
    return records


def original_receipt(runtime, path):
    report = json.loads(path.read_bytes())
    assert report["status"] == "PASS" and report["original_methods_unchanged"]
    assert report["test_count"] == len(report["test_ids"]) == 26
    assert report["tests"]["exit_code"] == 0 and report["listing"]["exit_code"] == 0
    for name, expected in report["source_inputs"].items():
        assert pin((runtime / "src/mcp/runtime" / name).read_bytes()) == expected, name
    for name, expected in report["fixture_inputs"].items():
        assert pin((Path(__file__).parent / ("pool_validation_original_" + name)).read_bytes()) == expected
    executable = Path(report["executable"]["path"])
    assert pin(executable.read_bytes()) == {key:report["executable"][key] for key in ("bytes", "sha256")}
    for method in ("tests", "list"):
        row = report["tests" if method == "tests" else "listing"]
        assert pin((path.parent / (method + ".stdout")).read_bytes()) == row["stdout"]
        assert pin((path.parent / (method + ".stderr")).read_bytes()) == row["stderr"]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "file-build", "original-report", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    assert not args.report.exists()
    area = args.report.with_suffix("")
    area.mkdir(mode=0o700)
    fixtures = area / "files"; fixtures.mkdir(mode=0o700)
    source_inputs = {name: (runtime / name).read_bytes() for name in
        ("src/mcp/runtime/ssh_observation_validation.rs", "src/mcp/runtime/ssh_observation_validation_tests.rs",
         "src/mcp/runtime/ssh_observation_activity.rs", "src/mcp/runtime/ssh_observation_profile.rs",
         "src/mcp/runtime/ssh_observation_profile_tests.rs", "src/mcp/runtime/ssh_observation_pool.rs")}
    reference = original_receipt(runtime, args.original_report)
    native = Native(runtime, args.build)
    raw = RawKernel(native.image)
    files = NativeFiles(runtime, args.file_build)
    descriptors_before = sorted(os.listdir("/proc/self/fd"))
    try:
        raw_cases = raw.run()
        methods = validation_cases(native)
        expected = {name.rsplit("::", 1)[1] for name in reference["test_ids"] if "::validation::tests::" in name}
        assert set(methods) == expected and len(methods) == len(expected) == 12
        controls = core_controls(native)
        file_results = file_cases(native, files, fixtures)
        assert sorted(os.listdir("/proc/self/fd")) == descriptors_before, "Native owner/file descriptors leaked"
    except BaseException as error:
        partial = {"status": "FAIL", "error": repr(error), "completed_native_methods": native.completed_methods,
                   "raw_calls": raw.observations, "retained_native_calls": native.calls, "returned_events": native.events}
        (area / "failure.json").write_text(json.dumps(partial, sort_keys=True, indent=2)+"\n")
        raise
    assert not native.errors and all(not context.errors for context in native.references)
    assert all((runtime / name).read_bytes() == blob for name, blob in source_inputs.items())
    observations = {"raw_calls": raw.observations, "retained_native_calls": native.calls,
                    "returned_events": native.events, "file_cases": file_results}
    observation_path = area / "observations.json"
    observation_path.write_text(json.dumps(observations, sort_keys=True, indent=2)+"\n")
    report = {"schema": "hepta.runtime.pool-validation-qualification.v1", "status": "PASS",
              "public_route_qualified": False, "full_profile_load_startup_qualified": False,
              "original_reference": {"path": str(args.original_report), **pin(args.original_report.read_bytes())},
              "original_reference_test_count": reference["test_count"], "original_reference_test_ids": reference["test_ids"],
              "native_worker_test_ids": methods, "native_file_cases": [row["mutation"] for row in file_results],
              "native_core_controls": controls, "all_actual_descriptors_released": True,
              "test_source": pin(Path(__file__).read_bytes()),
              "raw_categories": raw_cases, "raw_native_calls": len(raw.observations),
              "retained_native_calls": len(native.calls), "returned_events": len(native.events),
              "all_child_contexts_released_once": all(context.counts["release"] == 1 for context in native.references),
              "source_inputs": {name: pin(blob) for name, blob in source_inputs.items()},
              "validation_construction": pin((args.build / "CONSTRUCTION.json").read_bytes()),
              "file_construction": pin((args.file_build / "CONSTRUCTION.json").read_bytes()),
              "observations": {"path": str(observation_path), **pin(observation_path.read_bytes())},
              "scope": "actual retained native worker/owner lifecycle plus separate full worker and owner PinnedFile reads",
              "limits": ["Reference original 26 methods execute unchanged; native counterparts cover 12 worker methods and three file/worker boundaries.",
                         "The native queue occupier is counted as a validation lease; the original Tokio raw occupier is not.",
                         "Panic comparisons bind actual thread termination, freeze and lease lifetime, not runtime-specific task-id text.",
                         "Full Profile configuration/agent/system-program resolution, startup custody and public pool routing remain separate."]}
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
