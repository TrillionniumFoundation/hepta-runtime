"""Host framing for an HIA state machine, not an evidence-truth oracle."""
from dataclasses import dataclass
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import contract as c

ZERO = "0" * 64

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()

def digest(value, allow_zero=False):
    if (not isinstance(value, str) or len(value) != 64
            or any(x not in "0123456789abcdef" for x in value)):
        raise ValueError("lowercase 32-byte hexadecimal digest required")
    if not allow_zero and value == ZERO:
        raise ValueError("zero digest is reserved")
    return bytes.fromhex(value)

def bindings_packet(bindings):
    if set(bindings) != set(c.BINDINGS):
        raise ValueError("exact identity-binding keys required")
    return b"".join(digest(bindings[k], allow_zero=True) for k in c.BINDINGS)

def state_view(raw):
    if not isinstance(raw, bytes) or len(raw) != c.STATE_BYTES:
        raise ValueError("exact state bytes required")
    header = struct.unpack_from("<8Q", raw)
    return {
        "phase": c.Phase(header[2]), "sequence": header[3],
        "passed_gate_mask": header[4], "failure": header[5],
        "scope": header[6], "failed_gate": header[7]&7, "state_sha256": sha(raw),
        "gate_status": {str(g): ("PASS" if header[4]&g else
            ("ERROR" if header[7]&16 else "FAIL") if (header[7]&7)==g else
            "UNVERIFIED") for g in (1,2,4)},
        "bindings": {k: raw[64+32*i:96+32*i].hex()
                     for i,k in enumerate(c.BINDINGS)},
        "last_receipt": raw[c.LAST_RECEIPT:c.LAST_RECEIPT+32].hex(),
    }

@dataclass(frozen=True)
class Event:
    op: c.Op
    expected_phase: c.Phase
    expected_sequence: int
    outcome: c.Outcome
    gate: int
    bindings: dict
    previous_receipt: str
    receipt_sha256: str
    observed: tuple[str, str, str] = (ZERO, ZERO, ZERO)

    def packet(self):
        if not isinstance(self.op, c.Op) or not isinstance(self.expected_phase, c.Phase):
            raise TypeError("typed operation and phase required")
        if not isinstance(self.outcome, c.Outcome):
            raise TypeError("typed outcome required")
        if type(self.expected_sequence) is not int or not 0 <= self.expected_sequence <= c.MAX_SEQUENCE:
            raise ValueError("invalid sequence")
        if type(self.gate) is not int or self.gate not in (0,1,2,4):
            raise ValueError("invalid gate")
        if not isinstance(self.observed, tuple) or len(self.observed) != 3:
            raise TypeError("artifact/canonical/payload observed triplet required")
        packet = struct.pack("<8Q", c.EVENT_MAGIC, c.VERSION, int(self.op),
            int(self.expected_phase), self.expected_sequence, int(self.outcome),
            self.gate, c.SCOPE_OFFLINE_FROZEN_FINITE)
        packet += bindings_packet(self.bindings)
        packet += digest(self.previous_receipt, allow_zero=True)
        packet += digest(self.receipt_sha256)
        packet += b"".join(digest(x, allow_zero=True) for x in self.observed)
        if len(packet) != c.EVENT_BYTES:
            raise AssertionError("event framing extent differs")
        return packet

class NativeController:
    """Use only after an independently pinned build binding has been verified.

    The kernel compares opaque 256-bit words. It does not hash files, authenticate
    a producer, enforce durable single-writer ownership, or evaluate a model.
    """
    def __init__(self, target, binding):
        target = Path(target).resolve(strict=True)
        image = target / "transaction.so"
        if sha(image.read_bytes()) != binding["native_image_sha256"]:
            raise ValueError("bound native image changed")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, binding["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64
        self.attempted_calls = 0
        self.transcripts = []

    def transition(self, state, event):
        if not isinstance(state, bytes) or len(state) != c.STATE_BYTES:
            raise ValueError("exact immutable state packet required")
        packet = event.packet()
        source = ctypes.create_string_buffer(state, len(state))
        incoming = ctypes.create_string_buffer(packet, len(packet))
        output = ctypes.create_string_buffer(b"\xa5"*c.STATE_BYTES, c.STATE_BYTES)
        old_source, old_event, sentinel = source.raw, incoming.raw, output.raw
        self.attempted_calls += 1
        status = int(self.fn(source, len(state), incoming, len(packet), output, c.STATE_BYTES))
        result = output.raw
        record = {
            "call": self.attempted_calls, "state_before_hex": state.hex(),
            "event_hex": packet.hex(), "status": status, "state_after_hex": result.hex(),
            "read_only_inputs_unchanged": source.raw == old_source and incoming.raw == old_event,
            "refusal_output_unchanged": result == sentinel if status != c.STATE_BYTES else None,
        }
        self.transcripts.append(record)
        if not record["read_only_inputs_unchanged"]:
            raise ArithmeticError("native modified a read-only packet")
        if status != c.STATE_BYTES:
            if result != sentinel:
                raise ArithmeticError("native refusal partially wrote state")
            raise ValueError("native transition refused: " + hex(status))
        return result
