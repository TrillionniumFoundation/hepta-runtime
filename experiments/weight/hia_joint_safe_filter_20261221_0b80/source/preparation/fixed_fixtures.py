"""Fixed ABI fixtures, independent of model data and generated HIA text."""
import struct

MAGIC = int.from_bytes(b'HWSPSAF1', 'little')
MAX_N = 131072


def wire(rows):
    return struct.pack('<8Q', MAGIC, 1, len(rows), len(rows), 4, 64, 0, 0) + b''.join(bytes(r) for r in rows)


def fixed_cases():
    base = wire([(0, 0, 63, 1)] * 3)
    result = []

    def add(name, raw, out_n, status):
        result.append(dict(name=name, wire=raw, output_bytes=out_n, declared_status=status))

    def header(name, word, value, status, other=None):
        raw = bytearray(base)
        struct.pack_into('<Q', raw, word * 8, value)
        if other is not None:
            struct.pack_into('<Q', raw, other[0] * 8, other[1])
        add(name, bytes(raw), 67, status)

    def row(name, ordinal, values, status, later=None):
        rows = [(0, 0, 63, 1)] * 3
        rows[ordinal] = values
        if later is not None:
            rows[later[0]] = later[1]
        add(name, wire(rows), 67, status)

    add('all_six_actions_kept', wire([(a, a, 63, 1 << a) for a in range(6)]), 70, 0)
    add('all_six_actions_fallback', wire([((a + 1) % 6, a, 63, 1 << a) for a in range(6)]), 70, 0)
    add('mixed_first_fallback_two', wire([(a, 0, 63, 1) for a in (0, 0, 1, 0, 2)]), 69, 0)
    add('maximum_allowed_count', wire([(0, 0, 1, 1)] * MAX_N), 64 + MAX_N, 0)
    add('header_short', base[:63], 67, 1)
    add('input_trailing_byte', base + b'\x00', 67, 1)
    add('input_missing_byte', base[:-1], 67, 1)
    add('output_short', base, 66, 1)
    add('output_long', base, 68, 1)
    header('bad_magic', 0, MAGIC ^ 1, 2)
    header('bad_version', 1, 2, 2)
    header('bad_stride', 4, 5, 2)
    header('bad_header_size', 5, 65, 2)
    header('reserved_zero_nonzero', 6, 1, 2)
    header('reserved_one_nonzero', 7, 1, 2)
    header('count_zero', 2, 0, 3, (3, 0))
    header('count_above_maximum', 2, MAX_N + 1, 3, (3, MAX_N + 1))
    header('expected_count_mismatch', 3, 4, 3)
    row('legal_zero', 0, (0, 0, 0, 0), 20)
    row('legal_above_sixty_three', 0, (0, 0, 64, 0), 20)
    row('safe_above_sixty_three', 0, (0, 0, 63, 64), 21)
    row('safe_not_subset', 0, (0, 0, 1, 3), 21)
    row('old_out_of_range', 0, (6, 0, 63, 63), 22)
    row('parent_out_of_range', 0, (0, 6, 63, 63), 22)
    row('old_not_legal', 0, (1, 0, 1, 1), 23)
    row('parent_not_legal', 0, (0, 1, 1, 1), 24)
    row('parent_not_safe', 0, (0, 1, 3, 1), 25)
    row('empty_safe_set', 0, (0, 0, 63, 0), 25)
    row('first_failure_last_row', 2, (0, 0, 0, 0), 52)
    row('same_row_error_precedence', 1, (255, 255, 0, 64), 36)
    row('earlier_row_before_later_code', 1, (1, 0, 1, 1), 39, (2, (0, 0, 0, 0)))
    header('header_before_count_precedence', 0, MAGIC ^ 1, 2, (2, 0))
    assert len(result) == 32 and len({x['name'] for x in result}) == 32
    return result
