"""SOURCE_ONLY: full buffers and saved-interval acceptance for a real H26 call.

No native function is loaded or called here. A caller must retain the actual
bytes before applying semantic acceptance, and must bind the qualified ELF,
complete upstream originals and this module at the frozen entry point.
"""
import hashlib
import struct

PAGE_BYTES = 4096
OFFSET = 32
INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES = 480, 64, 1040
MAGIC = 0x0031523632504648
MAX_RANK = 0xFEFFFFFE
FRAME_BYTES = 1648
FRAME_MAGIC = b"H26R1471"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _page(raw, active_bytes):
    need(type(raw) is bytes and len(raw) == PAGE_BYTES, "complete actual page")
    need(raw[:OFFSET] == b"\xcc" * OFFSET and
         raw[OFFSET + active_bytes:] == b"\xcc" * (PAGE_BYTES - OFFSET - active_bytes),
         "unchanged complete page canaries")
    return raw[OFFSET:OFFSET + active_bytes]


def compact_actual_frame(ordinal, request, returned_u64, input_page, output_page, workspace_page):
    """Lossless only after all outside-active bytes match the fixed pattern.

    If a guard check fails, the future runner must retain all three original
    pages in its one bounded full-failure slot and stop; it must not discard a
    changed canary or turn this exception into a compact success record.
    """
    need(type(ordinal) is int and 0 <= ordinal < 9093 and
         type(returned_u64) is int and 0 <= returned_u64 < 1 << 64,
         "fixed actual call ordinal and complete native return")
    input_active = _page(input_page, INPUT_BYTES)
    output_active = _page(output_page, OUTPUT_BYTES)
    workspace_active = _page(workspace_page, WORK_BYTES)
    header = struct.pack("<8sQHHBBHQ32s", FRAME_MAGIC, ordinal,
                         request.state, request.coordinate, request.kind,
                         request.control, 0, returned_u64,
                         bytes.fromhex(request.source_state_sha256))
    frame = header + input_active + output_active + workspace_active
    need(len(header) == 64 and len(frame) == FRAME_BYTES, "complete fixed-size frame")
    # The real input active bytes, even if unexpectedly changed, are retained.
    # Semantic acceptance is deliberately separate and happens after retention.
    return frame


def decode_actual_frame(frame):
    need(type(frame) is bytes and len(frame) == FRAME_BYTES, "complete stored frame")
    magic, ordinal, state, coordinate, kind, control, reserved, returned, source_sha = struct.unpack_from(
        "<8sQHHBBHQ32s", frame, 0)
    need(magic == FRAME_MAGIC and 0 <= ordinal < 9093 and state < 319 and coordinate < 147 and
         kind in (1, 3) and control <= 7 and reserved == 0, "canonical frame identity")
    pages = []
    position = 64
    for length in (INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES):
        page = b"\xcc" * OFFSET + frame[position:position + length] + b"\xcc" * (PAGE_BYTES - OFFSET - length)
        pages.append(page)
        position += length
    need(position == len(frame), "no truncated or trailing active bytes")
    return {"ordinal": ordinal, "state": state, "coordinate": coordinate, "kind": kind,
            "control": control, "returned_u64": returned, "source_state_sha256": source_sha.hex(),
            "pages": tuple(pages)}


def inspect_saved_interval(request, returned_u64, input_page, output_page, workspace_page):
    input_active = _page(input_page, INPUT_BYTES)
    output_active = _page(output_page, OUTPUT_BYTES)
    workspace_active = _page(workspace_page, WORK_BYTES)
    need(type(returned_u64) is int and returned_u64 == 0, "wrapper high32 and Core low32 both zero")
    need(input_active == request.wire, "entire immutable input unchanged")
    words = struct.unpack("<8Q", output_active)
    magic, version, done, packed, boundary, numerator_bits, denominator_bits, reserved = words
    need((magic, version, done, reserved) == (MAGIC, 1, 1, 0), "complete native output header")
    need(packed == request.expected_packed_interval, "native interval equals the producer's saved interval")
    need(0 <= boundary <= MAX_RANK + 1 and numerator_bits == request.numerator_bits and
         denominator_bits == request.denominator_bits, "full boundary range and original bit lengths")
    lower, upper = request.domain
    if request.control & 4:
        upper = min(upper, MAX_RANK - boundary)
    else:
        lower = max(lower, boundary)
    from_boundary = 1 if lower > upper else (upper << 32) | lower
    need(packed == from_boundary, "native boundary and native projected interval are internally consistent")
    need(workspace_active[:208] == request.wire[64:272] and
         workspace_active[208:416] == request.wire[272:480], "whole retained N/D workspace copies")
    return {"state": request.state, "coordinate": request.coordinate, "kind": request.kind,
            "returned_u64": returned_u64, "saved_interval_equal": True,
            "native_boundary": boundary, "expected_interval": request.expected_interval,
            "input_sha256": _hash(input_active), "output_sha256": _hash(output_active),
            "workspace_sha256": _hash(workspace_active),
            "all_three_pages_sha256": tuple(_hash(p) for p in (input_page, output_page, workspace_page)),
            "workspace_arithmetic_reference_recomputed": False}
