#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind each accepted worker ticket to actual native root observations."""
import gzip
import json
import re
import struct
U = lambda b, at=0: struct.unpack_from("<Q", b, at)[0]
S = lambda b, at=0: struct.unpack_from("<q", b, at)[0]


def api_records(raw):
    events, at = [], 0
    while at < len(raw):
        assert len(raw) - at >= 64
        header = raw[at:at + 64]; at += 64
        assert header[:8] == b"HRWJ0001"
        kind, index, worker, root, ticket, command, length = [U(header, n) for n in range(8, 64, 8)]
        assert kind in (0, 1) and 0 <= index < 32 and worker and root and 0 < ticket < 1 << 63
        assert command in (0, 1, 2) and length <= len(raw) - at
        if kind == 1: assert length == 4352
        elif command == 1: assert length == 0
        else: assert 128 <= length <= 4224
        payload = raw[at:at + length]; at += length
        events.append(dict(kind=kind, index=index, worker=worker, root=root,
                           ticket=ticket, command=command, payload=payload))
    assert at == len(raw) and events
    return events


def bind(events, journals, tids):
    pending, counts, prior, positions, identities = {}, {}, {}, {i: 0 for i in range(32)}, {}
    finished, applied, invalid, no_effect = 0, 0, 0, 0
    for event in events:
        i, ticket, command, payload = (event[n] for n in ("index", "ticket", "command", "payload"))
        identities.setdefault(i, (event["worker"], event["root"]))
        assert identities[i] == (event["worker"], event["root"])
        if event["kind"] == 0:
            assert i not in pending and ticket == counts.get(i, 0) + 1
            if command != 1: assert payload[:8] == b"HSMRQ001" and U(payload, 8) == (1 if command == 2 else 0)
            pending[i] = event; counts[i] = ticket
            continue
        original = pending.pop(i)
        assert original["ticket"] == ticket and original["command"] == command
        assert payload[:8] == b"HRWKRP01" and U(payload, 8) == event["worker"]
        assert U(payload, 16) == ticket and U(payload, 24) == command
        assert U(payload, 48) == tids[i] and U(payload, 56) == 0
        result, view_result, snapshot = S(payload, 32), S(payload, 40), payload[64:]
        earlier = prior.get(i)
        if command == 1 and earlier is not None and S(earlier, 40) == 0:
            assert result == 0 and view_result == 0 and snapshot == earlier[64:]
            no_effect += 1
        else:
            native = journals[i][positions[i]]; positions[i] += 1
            assert native["state"] == event["root"] and native["kind"] == {0: 0, 1: 2, 2: 1}[command]
            if command != 1: assert original["payload"] == native["input"]
            if native["result"] == 0xFFFFFFFF:
                assert command == 0 and result == view_result == -22
                assert snapshot == bytes(4288) and native["sequence"] == 1 and native["syscalls"] == 0
                assert not any(native["work"] + native["output"] + native["after_work"] + native["after_output"])
                invalid += 1
            else:
                assert result == view_result == (2 if native["result"] == 0xFFFFFFDF else 0)
                assert snapshot[:8] == b"HRAVP001" and U(snapshot, 8) == event["root"]
                assert U(snapshot, 16) == view_result and U(snapshot, 24) == native["result"]
                assert U(snapshot, 40) == native["sequence"] and U(snapshot, 48) == native["syscalls"]
                assert snapshot[64:] == native["after_output"]
            applied += command == 1
        prior[i] = payload; finished += 1
    assert not pending and len(counts) == 32 and len(set(identities.values())) == 32
    assert all(positions[i] == len(journals[i]) for i in range(32))
    assert all(U(prior[i], 128 + 64) == 3 for i in range(32))
    assert invalid == no_effect == 1
    return dict(accepted=sum(counts.values()), delivered=finished, one_effect_steps=applied,
                invalid_initial_replies=invalid, no_effect_terminal_steps=no_effect,
                per_worker_tickets={str(i): n for i, n in sorted(counts.items())},
                accepted_tickets_discarded=0, duplicate_completions=0)


def inspect(context, area, driver, reader, trace_reader, physical):
    read, put, pin, require = driver.read, driver.put, driver.pin, driver.require
    journals, observations, controls = {}, [], []
    with context.compiler.open_module(context.manifests["root"]) as image:
        for i in range(32):
            path = area / ("root-" + str(i) + ".bin")
            raw = read(path); events = reader.records(raw, False); journals[i] = events
            selected = events
            invalid = []
            if events[0]["result"] == 0xFFFFFFFF:
                assert i == 31 and len(events) > 1
                first = events[0]; reader.replay(image, first)
                assert first["kind"] == 0 and first["sequence"] == 1 and first["syscalls"] == 0
                assert not any(first["work"] + first["output"] + first["after_work"] + first["after_output"])
                assert events[1]["sequence"] == 1 and events[1]["kind"] == 0
                invalid.append(dict(actual_native_rejection=True, no_effect=True, complete_zero_buffers=True))
                selected = events[1:]
            replay, terminal = reader.validate(image, selected, count=1)
            assert len(terminal[0]) == 2 and U(terminal[0][0], 64) == 2 and U(terminal[0][1], 64) == 3
            zipped = gzip.compress(raw, compresslevel=9, mtime=0); put(path.with_name(path.name + ".gz"), zipped)
            observations.append(dict(index=i, native_calls=len(events), journal=pin(raw),
                gzip=pin(zipped), replay=replay, rejected_initial=invalid))
        events = api_records(read(area / "api.bin")); tids = physical["original_tids"]
        assert len(tids) == len(set(tids)) == 32
        binding = bind(events, journals, tids)
        assert binding["accepted"] == physical["accepted_tickets"] == physical["delivered_tickets"] == binding["delivered"]
        assert binding["one_effect_steps"] == physical["one_effect_steps"]
        assert sum(len(v) for v in journals.values()) == physical["native_calls"]
        first = next(i for i, e in enumerate(events) if e["kind"] == 1 and e["index"] == 0)
        for label, field, offset in (
            ("replace-completion-ticket", "payload", 16),
            ("replace-original-worker-thread", "payload", 48),
            ("replace-original-root-identity", "payload", 72),
            ("fabricate-original-root-workspace-call", "payload", 104),
            ("fabricate-selected-root-effect", "payload", 128 + 8),
        ):
            changed = [dict(e) for e in events]; raw = bytearray(changed[first][field])
            struct.pack_into("<Q", raw, offset, U(raw, offset) + 1); changed[first][field] = bytes(raw)
            try: bind(changed, journals, tids)
            except (AssertionError, KeyError, IndexError): controls.append(dict(name=label, rejected=True, synthetic_mutation=True))
            else: raise AssertionError("altered worker delivery accepted: " + label)
        for label, changed in (
            ("lose-an-accepted-completion", events[:first] + events[first + 1:]),
            ("deliver-an-original-ticket-twice", events[:first + 1] + [events[first]] + events[first + 1:]),
            ("erase-original-accepted-ticket", events[1:]),
        ):
            try: bind(changed, journals, tids)
            except (AssertionError, KeyError, IndexError): controls.append(dict(name=label, rejected=True, synthetic_mutation=True))
            else: raise AssertionError("incomplete original worker custody accepted: " + label)
    rows = trace_reader.events(read(area / "native.trace").decode())
    clones = [r for r in rows if r[2].startswith("clone(")]
    assert len(clones) == 96
    all_threads = set()
    for _, pid, body in clones:
        assert all(flag in body for flag in ("CLONE_VM", "CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND",
            "CLONE_THREAD", "CLONE_SYSVSEM", "CLONE_PARENT_SETTID", "CLONE_CHILD_CLEARTID"))
        match = re.search(r" = (\d+)$", body); assert match
        all_threads.add(int(match[1]))
    assert len(all_threads) == 96 and set(tids) <= all_threads
    mask_checks = []
    for _, parent, clone in clones:
        start = next(r[0] for r in clones if r[1] == parent and r[2] == clone)
        before = [r for r in rows if r[1] == parent and r[0] < start
                  and r[2].startswith("rt_sigprocmask(")]
        after = [r for r in rows if r[1] == parent and r[0] > start
                 and r[2].startswith("rt_sigprocmask(")]
        assert before and after
        selected = re.fullmatch(r"rt_sigprocmask\(SIG_SETMASK, ~\[\], ([^,]+), 8\) = 0", before[-1][2])
        assert selected
        assert after[0][2] == "rt_sigprocmask(SIG_SETMASK, " + selected[1] + ", NULL, 8) = 0"
        child = int(re.search(r" = (\d+)$", clone)[1])
        observed = [r for r in rows if r[1] == child and r[2].startswith("rt_sigprocmask(")]
        assert len(observed) == 2
        assert observed[0][2] == "rt_sigprocmask(SIG_SETMASK, NULL, ~[KILL STOP], 8) = 0"
        assert observed[1][2] == "rt_sigprocmask(SIG_SETMASK, ~[], NULL, 8) = 0"
        mask_checks.append(dict(original_tid=child, inherited_before_modification=True,
                                original_caller_mask_restored=True))
    created = [r for r in rows if r[2].startswith("mkdirat(AT_FDCWD,")]
    retired = [r for r in rows if r[2].startswith("unlinkat(AT_FDCWD,") and ", AT_REMOVEDIR)" in r[2]]
    assert len(created) == len(retired) == 32 and {r[1] for r in created} == {r[1] for r in retired} == set(tids)
    assert all(r[2].endswith(" = 0") for r in created + retired)
    assert len([r for r in rows if r[1] in all_threads and r[2].startswith("exit(0)")]) == 96
    assert len([r for r in rows if r[2].startswith("execve(")]) == 1
    return dict(schema="hepta.runtime.root-owned-worker-read.v1", status="ROOT_OWNED_WORKER_READ_PASS",
        physical=physical, observations=observations, ticket_binding=binding, mutations=controls,
        actual_root_effects_on_original_worker_threads=True, actual_clear_tid_threads=96,
        actual_preclone_and_inherited_mask_checks=mask_checks,
        kernel_trace=pin(read(area / "native.trace")), native_calls=physical["native_calls"],
        complete_native_bytes_replayed=True, kernel_effects_replayed=0,
        public_hub_integrated=False, master_public_async_integrated=False, production_activated=False)
