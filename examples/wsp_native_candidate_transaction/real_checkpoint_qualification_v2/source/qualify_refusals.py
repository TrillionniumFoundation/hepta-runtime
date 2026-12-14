"""Fourteen native refusals derived only from the three real transaction traces."""
import ctypes
import struct
import contract as c
from api import Event, sha, state_view
from fixture_io import need

def altered(raw, offset, value):
    b = bytearray(raw)
    b[offset:offset+8] = struct.pack("<Q", value)
    return bytes(b)

def flipped(raw, offset):
    b = bytearray(raw); b[offset] ^= 1
    return bytes(b)

def trace_for(records, op, gate=None):
    rows = []
    for r in records:
        packet = bytes.fromhex(r["event_hex"])
        header = struct.unpack_from("<8Q", packet)
        if header[2] == int(op) and (gate is None or header[6] == gate):
            rows.append(r)
    need(len(rows) == 1, "unique real trace fixture required")
    return bytes.fromhex(rows[0]["state_before_hex"]), bytes.fromhex(rows[0]["event_hex"])

def run(kernel, accepted_trace, rolled_back_state):
    ledger = kernel.ledger
    ledger.case = "abi_refusals"
    state, event = trace_for(accepted_trace, c.Op.VERIFY_GATE, 1)
    edit_state, edit_event = trace_for(accepted_trace, c.Op.EDIT_RESULT)
    cases = []
    def add(name, s, e, expected, lengths=(800, 768, 800), alias=None):
        cases.append((name, s, e, expected, lengths, alias))
    add("state_extent_799", state, event, c.INVALID_EXTENT, (799,768,800))
    add("event_extent_767", state, event, c.INVALID_EXTENT, (800,767,800))
    add("output_extent_799", state, event, c.INVALID_EXTENT, (800,768,799))
    add("output_aliases_state", state, event, c.ABI_ALIAS, alias="state")
    add("output_aliases_event", state, event, c.ABI_ALIAS, alias="event")
    seq = struct.unpack_from("<Q", event, 32)[0]
    add("stale_sequence", state, altered(event,32,seq+1), c.INVALID_SEQUENCE)
    add("changed_goal_binding", state, flipped(event,64+32*c.BINDINGS.index("goal_recipe")), c.INVALID_BINDING)
    add("changed_candidate_payload_binding", state, flipped(event,64+32*c.BINDINGS.index("candidate_payload")), c.INVALID_BINDING)
    add("changed_previous_receipt", state, flipped(event,c.EVENT_PREVIOUS), c.INVALID_RECEIPT)
    add("skip_first_gate", state, altered(event,48,2), c.INVALID_TRANSITION)
    early = altered(altered(event,16,int(c.Op.ACCEPT_LOCAL)),48,0)
    add("accept_before_all_gates", state, early, c.INVALID_TRANSITION)
    add("edit_PASS_wrong_observed_payload", edit_state, flipped(edit_event,c.EVENT_OBSERVED+64), c.INVALID_OBSERVATION)
    v = state_view(rolled_back_state)
    late = Event(c.Op.ACCEPT_LOCAL, v["phase"], v["sequence"], c.Outcome.PASS, 0,
        v["bindings"], v["last_receipt"], sha(b"qualification: accept after actual rollback"),
        tuple(v["bindings"][k] for k in ("candidate_artifact","candidate_canonical","candidate_payload"))).packet()
    add("accept_after_rolled_back", rolled_back_state, late, c.INVALID_TRANSITION)
    zero = event[:c.EVENT_RECEIPT] + bytes(32) + event[c.EVENT_RECEIPT+32:]
    add("zero_receipt", state, zero, c.INVALID_RECEIPT)
    need(len(cases) == 14, "fixed refusal budget")
    reports = []
    for name, s, e, expected, lengths, alias in cases:
        # All extents name live allocations; alias cases never supply dangling
        # pointers or ranges extending outside their real allocated objects.
        sb = ctypes.create_string_buffer(s,800)
        eb = ctypes.create_string_buffer(e + b"\x5a"*32,800)
        ob = ctypes.create_string_buffer(b"\xa5"*800,800)
        out = sb if alias == "state" else eb if alias == "event" else ob
        before = (sb.raw, eb.raw, ob.raw, out.raw)
        identity = ledger.reserve("controller", "native_refusal_" + name)
        kernel.attempted_calls += 1
        status = int(kernel.fn(sb,lengths[0],eb,lengths[1],out,lengths[2]))
        after = (sb.raw, eb.raw, ob.raw, out.raw)
        record = {"name": name, "status": status, "expected": expected, "lengths": list(lengths),
            "alias": alias, "state_before_hex": before[0].hex(), "event_allocation_before_hex": before[1].hex(),
            "output_before_hex": before[3].hex(), "state_after_hex": after[0].hex(),
            "event_allocation_after_hex": after[1].hex(), "output_after_hex": after[3].hex(),
            "all_live_allocations_unchanged": before == after}
        ledger.record_return("controller", identity, record)
        reports.append({k:v for k,v in record.items() if not k.endswith("_hex")})
        need(status == expected and before == after, "native refusal contract: " + name)
    return reports
