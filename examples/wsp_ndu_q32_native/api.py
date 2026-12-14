"""Bounded host framing for the numeric kernel; no objective or event authentication."""
from dataclasses import dataclass
import ctypes
import hashlib
from pathlib import Path
import struct
import contract as c


@dataclass(frozen=True)
class NumericPath:
    terminal: int
    lower: int
    upper: int
    events: tuple[tuple[int, int], ...]


def i64(value):
    if type(value) is not int or not c.I64_MIN <= value <= c.I64_MAX:
        raise ValueError("explicit signed i64 raw word required")
    return value


def validate_path(path):
    if not isinstance(path, NumericPath) or not isinstance(path.events, tuple):
        raise TypeError("NumericPath with immutable event tuple required")
    if not 1 <= len(path.events) <= c.MAX_EVENTS:
        raise ValueError("event horizon must be 1..512")
    lo, hi, terminal = i64(path.lower), i64(path.upper), i64(path.terminal)
    if not lo < hi or not lo <= terminal <= hi:
        raise ValueError("bounds or terminal outside registered domain")
    for event in path.events:
        if not isinstance(event, tuple) or len(event) != 2:
            raise TypeError("immutable instant/discount pair required")
        instant, discount = event
        if not lo <= i64(instant) <= hi:
            raise ValueError("instant outside bounds")
        if type(discount) is not int or not 0 <= discount <= c.SCALE:
            raise ValueError("discount raw word must be 0..2^32")


def encode_path(path):
    validate_path(path)
    header = struct.pack("<QQqqqQ", c.MAGIC, len(path.events),
                         path.terminal, path.lower, path.upper, 0)
    return header + b"".join(struct.pack("<qQ", *event) for event in path.events)


def output_bytes(n):
    if type(n) is not int or not 1 <= n <= c.MAX_EVENTS:
        raise ValueError("invalid horizon")
    return 24 + 8*n


def decode_output(data, path):
    if len(data) != output_bytes(len(path.events)):
        raise ValueError("output extent differs")
    n, projections = struct.unpack_from("<QQ", data)
    if n != len(path.events) or projections > n:
        raise ValueError("output metadata outside contract")
    values = list(struct.unpack_from("<" + "q"*(n+1), data, 16))
    if values[-1] != path.terminal or any(not path.lower <= v <= path.upper for v in values):
        raise ValueError("output values outside contract")
    return {"events": n, "projection_count": projections, "values_raw": values}


class NativeQ32Path:
    """Call only a target already verified against its immutable build binding."""
    def __init__(self, target, binding):
        target = Path(target).resolve(strict=True)
        image = target / "q32_path.so"
        if hashlib.sha256(image.read_bytes()).hexdigest() != binding["native_image_sha256"]:
            raise ValueError("bound image changed")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, binding["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 2
        self.fn.restype = ctypes.c_uint64
        self.attempted_calls = 0

    def _call(self, source, size, output, output_size):
        self.attempted_calls += 1
        return int(self.fn(source, size, output, output_size))

    def raw(self, packet, output_size):
        if not isinstance(packet, bytes) or len(packet) > c.FOREIGN_MAX_EXTENT + 1:
            raise ValueError("bounded bytes packet required")
        if type(output_size) is not int or not 0 <= output_size <= c.FOREIGN_MAX_EXTENT + 1:
            raise ValueError("bounded output extent required")
        source = ctypes.create_string_buffer(packet, max(1, len(packet)))
        before = source.raw
        extent = max(1, output_size)
        output = ctypes.create_string_buffer(b"\xa5" * extent, extent)
        sentinel = output.raw
        status = self._call(source, len(packet), output, output_size)
        if source.raw != before:
            raise AssertionError("native changed read-only input")
        return status, output.raw[:output_size], output.raw == sentinel

    def evaluate(self, path):
        packet = encode_path(path)
        extent = output_bytes(len(path.events))
        status, raw, _unchanged = self.raw(packet, extent)
        if status != extent:
            raise ValueError("native refused valid numeric path: " + hex(status))
        return decode_output(raw, path), packet, raw

    def aliased(self, packet, output_offset, output_size):
        """Qualification-only alias check; every pointer stays in a live allocation."""
        if not isinstance(packet, bytes) or len(packet) > c.MAX_INPUT_BYTES:
            raise ValueError("bounded packet required")
        if type(output_offset) is not int or type(output_size) is not int:
            raise TypeError("integer extents required")
        if not 0 <= output_offset <= len(packet) or not 1 <= output_size <= len(packet)-output_offset:
            raise ValueError("overlap must stay inside allocated input")
        buffer = ctypes.create_string_buffer(packet, len(packet))
        before = buffer.raw
        output = ctypes.c_void_p(ctypes.addressof(buffer) + output_offset)
        status = self._call(buffer, len(packet), output, output_size)
        if buffer.raw != before:
            raise AssertionError("rejected alias changed buffer")
        return status
