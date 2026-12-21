"""SOURCE_ONLY lossless full-page codec; no numerical inverse or native call.

An encoded frame omits only fixed bytes that have first been compared against
the actual pages. The full output64 and work832 are always kept. Metadata and
raw native bytes are separate from the functional success decision.
"""
import hashlib
import struct

PAGE = 4096
OFFSET = 32
INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES = 64, 64, 832
FRAME_BYTES = 64 + 3 * PAGE
COMPACT_BYTES = 1024
FRAME_MAGIC = 0x0031463436414948
COMPACT_MAGIC = b"I64CMP01"


class FrameNotCanonical(ValueError):
    """Caller must preserve the supplied original frame pair and stop."""


def need(condition, message):
    if not condition:
        raise FrameNotCanonical(message)


def _u64(value):
    need(type(value) is int and 0 <= value < 1 << 64, "complete u64")
    return value


def _header(call):
    return struct.pack("<8Q", FRAME_MAGIC, _u64(call.ordinal),
                       INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES, PAGE, OFFSET, 0)


def _pages(call, output, work):
    wire = call.wire()
    need(type(wire) is bytes and len(wire) == INPUT_BYTES and
         type(output) is bytes and len(output) == OUTPUT_BYTES and
         type(work) is bytes and len(work) == WORK_BYTES, "exact payload widths")
    pages = [bytearray(b"\xcc" * PAGE) for _ in range(3)]
    for page, body in zip(pages, (wire, output, work)):
        page[OFFSET:OFFSET + len(body)] = body
    return _header(call) + b"".join(pages)


def initial_frame(call):
    return _pages(call, b"\xa5" * OUTPUT_BYTES, b"\x5a" * WORK_BYTES)


def frame_from_actual_pages(call, input_page, output_page, work_page):
    """Store actual pages unchanged; validation belongs to encode below."""
    need(all(type(p) is bytes and len(p) == PAGE for p in
             (input_page, output_page, work_page)), "three actual whole pages")
    return _header(call) + input_page + output_page + work_page


def decode(record, call):
    need(type(record) is bytes and len(record) == COMPACT_BYTES, "exact1024 compact record")
    fields = struct.unpack_from("<8s11Q", record)
    magic, version, ordinal, state, row, phase, feature, t, c, expected, returned, width = fields
    need((magic, version, ordinal, state, row, phase, feature, t, c, expected, width) ==
         (COMPACT_MAGIC, 1, call.ordinal, call.state, call.row, call.phase,
          call.feature, call.threshold_word, call.addend_word, call.expected_word, FRAME_BYTES),
         "same immutable saved call and full-frame format")
    output, work = record[128:192], record[192:1024]
    native = _pages(call, output, work)
    need(hashlib.sha256(native).digest() == record[96:128],
         "full actual three-page hash after lossless reconstruction")
    return initial_frame(call), native, returned


def encode(call, actual_return_u64, before, after):
    _u64(actual_return_u64)
    need(type(before) is bytes and type(after) is bytes and
         len(before) == len(after) == FRAME_BYTES, "complete original frame pair")
    need(before == initial_frame(call), "complete before pages match real input and original sentinels")
    output_start = 64 + PAGE + OFFSET
    work_start = 64 + 2 * PAGE + OFFSET
    output = after[output_start:output_start + OUTPUT_BYTES]
    work = after[work_start:work_start + WORK_BYTES]
    need(after == _pages(call, output, work),
         "input unchanged and every byte outside output/work payload is unchanged")
    head = struct.pack("<8s11Q", COMPACT_MAGIC, 1, call.ordinal, call.state,
                       call.row, call.phase, call.feature, call.threshold_word,
                       call.addend_word, call.expected_word, actual_return_u64, FRAME_BYTES)
    record = head + hashlib.sha256(after).digest() + output + work
    need(len(record) == COMPACT_BYTES, "fixed compact width without compression")
    # Whole original-byte roundtrip, no reference recomputation or target call.
    old_before, old_after, old_return = decode(record, call)
    need(old_before == before and old_after == after and old_return == actual_return_u64,
         "lossless full-page roundtrip, including input/guards/workspace")
    return record


def functional_receipt(record, call):
    """Byte-level result comparison only; never a workspace numerical oracle."""
    _, native, returned = decode(record, call)
    start = 64 + PAGE + OFFSET
    fields = struct.unpack_from("<8Q", native, start)
    magic, version, done, actual_word, predecessor, flags, bits, quotient = fields
    passed = (returned == 0 and magic == 0x0031523436414948 and
              version == 1 and done == 1 and actual_word == call.expected_word)
    return {"ordinal": call.ordinal, "returned_u64": returned,
            "wrapper_status": returned >> 32, "core_status": returned & 0xFFFFFFFF,
            "actual_word": actual_word, "expected_word": call.expected_word,
            "threshold_word_match": actual_word == call.expected_word,
            "complete_native_frame_sha256": hashlib.sha256(native).hexdigest(),
            "output_and_workspace_retained": True,
            "full_workspace_independent_reference": False, "passed": passed}

