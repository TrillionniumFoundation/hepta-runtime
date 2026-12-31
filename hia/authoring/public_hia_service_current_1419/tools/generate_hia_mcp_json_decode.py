"""MCP private wire-span author profile over the current Core JSON decoder.

The ordinary decoder's 56-byte arena remains unchanged. This explicit profile
retains the reviewed MCP 72-byte record/raw-number transformations from
f66983d12272b84e296554135e2b40dc64bba64c over the current complete Core decoder
and preflight. Source authoring alone grants no native qualification.
"""
from tools.generate_hia_json_decode import DECODER_SOURCE, source_program as core_source_program

_WIRE_SPAN_EDITS = (
    ("count * 56", "count * 72"),
    ("node * 56", "node * 72"),
    ("parent * 56", "parent * 72"),
    ("previous * 56", "previous * 72"),
    (
        "node = new_node(o, w, kind, 18446744073709551615, 0)",
        "node = new_node(o, w, kind, 18446744073709551615, 0)\n"
        "                        put(o, 64 + node * 72 + 56, index)",
    ),
    (
        "put(w, 96, get(w, 96) - 1)",
        "depth = get(w, 96) - 1\n"
        "                    node = get(w, 128 + depth * 48)\n"
        "                    record = 64 + node * 72\n"
        "                    put(o, record + 64, index + 1 - get(o, record + 56))\n"
        "                    put(w, 96, depth)",
    ),
    (
        "new_node(o, w, 4, get(w, 80), get(w, 88))",
        "string_node = new_node(o, w, 4, get(w, 80), get(w, 88))\n"
        "                                record = 64 + string_node * 72\n"
        "                                put(o, record + 56, index)\n"
        "                                put(o, record + 64, get(w, 0) - index)",
    ),
)

_WIRE_NUMBER_SOURCE = r'''
def wire_atom(s:readbuf, index:u64) -> u64:
    end = atom(s, index)
    size = length(s)
    if end >= size or byte(s, index) >= 97:
        return end
    if byte(s, end) == 46:
        fraction = end + 1
        end = digit_end(s, fraction)
        if end == fraction:
            return 4294967295
    if end < size and (byte(s, end) == 101 or byte(s, end) == 69):
        exponent = end + 1
        if exponent < size and (byte(s, exponent) == 43 or byte(s, exponent) == 45):
            exponent = exponent + 1
        end = digit_end(s, exponent)
        if end == exponent:
            return 4294967295
    return end

def digit_end(s:readbuf, index:u64) -> u64:
    while index < length(s):
        point = byte(s, index)
        if point < 48 or point > 57:
            return index
        index = index + 1
    return index
'''

def source_program(*, wire_spans=False):
    if type(wire_spans) is not bool:
        raise ValueError('the MCP wire-span author selection must be explicit bool')
    original = core_source_program()
    if not wire_spans:
        return original
    if not original.startswith(DECODER_SOURCE):
        raise ValueError('current Core decoder prefix changed')
    decoder = DECODER_SOURCE
    for before, after in _WIRE_SPAN_EDITS:
        if decoder.count(before) != 1:
            raise ValueError('JSON wire-span export point changed')
        decoder = decoder.replace(before, after)
    source = decoder + original[len(DECODER_SOURCE):]
    atom_call = 'atom(s, index)'
    if source.count(atom_call) != 2:
        raise ValueError('JSON wire-number export point changed')
    return source.replace(atom_call, 'wire_atom(s, index)') + _WIRE_NUMBER_SOURCE
