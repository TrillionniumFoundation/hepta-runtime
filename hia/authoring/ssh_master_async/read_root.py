#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read complete root continuation observations without repeating effects."""
import ctypes
import hashlib
import struct

U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
WAIT, INVALID = 0xFFFFFFDF, 0xFFFFFFFF


def records(raw, indexed):
    at, events = 0, []
    while at < len(raw):
        assert len(raw) - at >= (16 if indexed else 8)
        index = U(raw, at) if indexed else 0
        size = U(raw, at + 8) if indexed else U(raw, at)
        at += 16 if indexed else 8
        assert 25216 <= size <= 33408 and size <= len(raw) - at
        item = raw[at:at + size]; at += size
        assert item[:8] == b"HRAJ0001" and U(item, 8) == size
        extent, work, output = U(item, 32), U(item, 40), U(item, 48)
        assert 128 <= extent <= 4224 and work == 8192 and output == 4224
        assert size == 128 + 2 * (extent + work + output)
        assert U(item, 56) == 0 and item[88:128] == bytes(40)
        before, after = item[128:128 + extent + work + output], item[128 + extent + work + output:]
        events.append(dict(index=index, sequence=U(item, 16), result=U(item, 24),
            state=U(item, 64), syscalls=U(item, 72), kind=U(item, 80),
            input=before[:extent], work=before[extent:extent + work], output=before[extent + work:],
            after_input=after[:extent], after_work=after[extent:extent + work], after_output=after[extent + work:]))
    assert at == len(raw) and events
    return events


def replay(module, event):
    assert event["input"] == event["after_input"]
    with module.session(output_capacity=4224, workspace_capacity=8192) as session:
        ctypes.memmove(session._workspace, event["work"], 8192)
        ctypes.memmove(session._output, event["output"], 4224)
        returned, output, work = session.invoke_raw(event["input"])
    assert returned == event["result"] and output == event["after_output"] and work == event["after_work"]


def validate(module, events, *, count):
    chains, identities, calls, effects, terminals = {}, {}, 0, 0, {}
    for event in events:
        index, state, serial, kind = (event[n] for n in ("index", "state", "sequence", "kind"))
        assert 0 <= index < count and state and kind in (0, 1, 2)
        assert len(event["work"]) == len(event["after_work"]) == 8192
        assert len(event["output"]) == len(event["after_output"]) == 4224
        request, before, output = event["input"], event["output"], event["after_output"]
        previous = chains.get(index)
        if previous is None:
            assert serial == 1 and kind == 0 and event["syscalls"] == 0
            assert request[:8] == b"HSMRQ001" and U(request, 8) == 0
            assert not any(event["work"]) and not any(before)
            assert state not in identities.values()
            identities[index] = state
        else:
            assert state == identities[index] and serial == previous["sequence"] + 1
            assert previous["after_work"] == event["work"] and previous["after_output"] == before
            assert kind != 0
            if kind == 1:
                assert request[:8] == b"HSMRQ001" and U(request, 8) == 1
                assert before[:8] == b"HSMRR001" and event["syscalls"] == previous["syscalls"]
            else:
                assert previous["result"] == WAIT and before[:8] == b"HSMRE001"
                assert request[:8] == b"HSMRA001" and len(request) == 128 + U(request, 40)
                assert U(request, 8) == U(event["work"], 8)
                assert U(request, 16) == U(before, 16) and U(request, 24) == U(before, 8)
                assert event["syscalls"] == previous["syscalls"] + 1
                effects += 1
        replay(module, event)
        if event["result"] == WAIT:
            assert output[:8] == b"HSMRE001" and 1 <= U(output, 8) <= 9
        elif event["result"] == INVALID:
            assert kind in (0, 1) and event["work"] == event["after_work"] and before == output
        else:
            assert output[:8] == b"HSMRR001" and event["result"] == 128 + U(output, 88) + U(output, 96)
            assert U(output, 120) == 0
            terminals.setdefault(index, []).append(output[:event["result"]])
        chains[index] = event; calls += 1
    assert len(chains) == count and len(terminals) == count
    assert sum(e["syscalls"] for e in chains.values()) == effects
    return dict(native_calls=calls, actual_effect_acknowledgements=effects, independent_states=count,
        complete_input_workspace_output_replayed=True, kernel_effects_replayed=0,
        states={str(i): dict(address=identities[i], calls=e["sequence"], syscall_attempts=e["syscalls"],
                            terminal_outputs=[PIN(raw) for raw in terminals[i]]) for i, e in chains.items()}), terminals


def negative_controls(module, events, count):
    controls = []
    receipt = next(i for i, e in enumerate(events) if e["kind"] == 2)
    complete = next(i for i, e in enumerate(events) if e["after_output"][:8] == b"HSMRR001" and U(e["after_output"], 64) == 3)
    for name, at, field, offset in (
        ("replace-receipt-generation", receipt, "input", 8),
        ("replace-receipt-sequence", receipt, "input", 16),
        ("replace-selected-effect", receipt, "input", 24),
        ("replace-owned-workspace-generation", receipt, "work", 8),
        ("erase-retired-root-custody", complete, "after_output", 64),
        ("replace-retained-parent-descriptor", receipt, "after_work", 64),
    ):
        changed = [dict(e) for e in events]
        raw = bytearray(changed[at][field]); old = U(raw, offset)
        struct.pack_into("<Q", raw, offset, (old + 1) & ((1 << 64) - 1))
        changed[at][field] = bytes(raw)
        if field == "input": changed[at]["after_input"] = bytes(raw)
        try: validate(module, changed, count=count)
        except AssertionError: controls.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else: raise AssertionError("root continuation mutation admitted: " + name)
    changed = [dict(e) for e in events]
    changed[receipt]["syscalls"] -= 1
    for name, selected in (("hide-physical-effect-counter", changed),
                           ("drop-an-original-continuation", events[:receipt] + events[receipt + 1:])):
        try: validate(module, selected, count=count)
        except AssertionError: controls.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else: raise AssertionError("incomplete root continuation admitted: " + name)
    assert len(controls) == 8
    return controls
