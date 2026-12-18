"""Serialize predeclared graph fixtures; never import/execute HIA or a model."""
from pathlib import Path
import hashlib
import json
import struct
from reach_format import bitmap, f64_word, pack_graph

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'fixtures'
OUT.mkdir(exist_ok=False)
cases = []

def add(name, data, status, out_len, expected=None, abi_override=None):
    path = OUT / (name + '.bin')
    path.write_bytes(data)
    cases.append({'name': name, 'path': str(path.relative_to(ROOT)),
                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                  'expected_status': status, 'output_bytes': out_len,
                  'expected_output_hex': None if expected is None else expected.hex(),
                  'abi_override': abi_override,
                  'negative_output_preservation_required': status != 0})

def word(data, offset, value):
    result = bytearray(data)
    struct.pack_into('<Q', result, offset, value)
    return bytes(result)

def valid(name, nodes, rows, expected, root=0):
    add(name, pack_graph(nodes, rows, root), 0, (len(nodes)+7)//8, bitmap(len(nodes), expected))

P = f64_word(1.0)
H = f64_word(0.5)
nodes = [(1, 2, 0), (1, 2, 1), (1, 2, 1), (0, 1, 2)]
rows = [[(1, 1, H), (1, 2, H)], [(1, 3, P)], [(1, 3, P)], []]
base = pack_graph(nodes, rows)

valid('valid_terminal_root', [(0, 1, 6)], [[]], [0])
valid('valid_diamond', nodes, rows, [0, 1, 2, 3])
valid('valid_signed_zeros_and_positive_subnormal',
      [(1, 2, 0)] + [(0, 1, 1)] * 3,
      [[(1, 1, 0), (1, 2, 1 << 63), (1, 3, 1)], [], [], []], [0, 3])
valid('valid_selected_terminal_with_legal_unselected_row',
      [(0, 3, 0), (0, 1, 1)], [[(1, 1, P)], []], [0])
valid('valid_root8_tail_padding', [(0, 1, 6)] * 9, [[] for _ in range(9)], [8], root=8)
valid('valid_max_finite_no_normalization_claim',
      [(1, 2, 0), (0, 1, 1)], [[(1, 1, 0x7fefffffffffffff)], []], [0, 1])
valid('valid_zero_mass_graph_not_environment_law',
      [(1, 2, 0), (0, 1, 1)], [[(1, 1, 0)], []], [0])
valid('valid_max_nodes_last_root', [(0, 1, 6)] * 4096,
      [[] for _ in range(4096)], [4095], root=4095)
valid('valid_max_nodes_and_max_edges',
      [(1, 2, 0)] * 2048 + [(0, 1, 1)] * 2048,
      [[(1, j, P) for j in range(2048, 2056)] for _ in range(2048)]
      + [[] for _ in range(2048)], [0] + list(range(2048, 2056)))

for name, offset, value in [
    ('magic', 0, 0), ('version', 8, 2), ('horizon', 40, 7),
    ('node_width', 48, 32), ('edge_width', 56, 32)]:
    add('reject_header_' + name, word(base, offset, value), 1, 1)
for name, offset, value in [
    ('N_zero', 16, 0), ('N_over', 16, 4097), ('N_u64max', 16, (1 << 64)-1),
    ('E_over', 24, 16385), ('E_u64max', 24, (1 << 64)-1), ('root_oob', 32, 4)]:
    add('reject_domain_' + name, word(base, offset, value), 2, 1)
add('reject_short_header', base[:63], 2, 1)
add('reject_short_body', base[:-1], 2, 1)
add('reject_extra_body', base + b'\x00', 2, 1)
add('reject_short_output', base, 2, 0)
add('reject_long_output', base, 2, 2)
for name, offset, value in [
    ('action6', 64, 6), ('action_u64max', 64, (1 << 64)-1),
    ('mask_zero', 72, 0), ('mask_highbit', 72, 64),
    ('selected_illegal', 64, 0), ('tick7', 96, 7)]:
    add('reject_node_' + name, word(base, offset, value), 3, 1)
for name, offset, value in [
    ('nonzero_start', 80, 1), ('gap', 120, 3), ('overlap', 120, 1),
    ('reversed', 128, 1), ('end_over_edges', 88, 5)]:
    add('reject_csr_' + name, word(base, offset, value), 4, 1)
uncovered = word(word(word(base, 168, 3), 200, 3), 208, 3)
add('reject_csr_uncovered_final_edge', uncovered, 4, 1)
for value in (0, 4, 5, 6, (1 << 64)-1):
    add('reject_edge_action_' + str(value), word(base, 224, value), 5, 1)
add('reject_edge_illegal_action', word(base, 224, 2), 5, 1)
for name, offset, value in [
    ('self', 232, 0), ('backward', 304, 1), ('outside', 232, 4),
    ('u64max', 232, (1 << 64)-1), ('wrong_tick', 232, 3)]:
    add('reject_child_' + name, word(base, offset, value), 6, 1)
for name, value in [('quiet_nan', 0x7ff8000000000000),
                    ('signaling_nan', 0x7ff0000000000001),
                    ('negative_nan', 0xfff8000000000001),
                    ('positive_inf', 0x7ff0000000000000),
                    ('negative_inf', 0xfff0000000000000)]:
    add('reject_' + name, word(base, 240, value), 7, 1)
for name, value in [('negative_one', f64_word(-1.0)),
                    ('negative_subnormal', 0x8000000000000001)]:
    add('reject_' + name, word(base, 240, value), 8, 1)
add('reject_duplicate_edge', word(base, 256, 1), 9, 1)
add('reject_decreasing_child', word(word(base, 232, 2), 256, 1), 9, 1)
add('reject_decreasing_action',
    pack_graph([(1, 6, 0), (0, 1, 1), (0, 1, 1)],
               [[(2, 1, P), (1, 2, P)], [], []]), 9, 1)
add('reject_missing_unselected_legal_row', word(base, 72, 6), 10, 1)
add('reject_unselected_invalid_probability',
    pack_graph([(0, 3, 0), (0, 1, 1)], [[(1, 1, 0x7ff8000000000000)], []]), 7, 1)
add('reject_unreachable_invalid_probability',
    pack_graph([(0, 1, 0), (1, 2, 0), (0, 1, 1)],
               [[], [(1, 2, 0x7ff8000000000000)], []]), 7, 1)
for name, code in [('alias', 4), ('null_input', 2), ('null_output', 2),
                    ('address_overflow', 3), ('extent_limit', 1)]:
    add('reject_abi_' + name, base, code << 32, 1, abi_override=name)

assert len(cases) + 322 <= 400
result = {'schema': 'hepta.weight.hia-positive-reachability-fixtures.v1',
          'status': 'serialized_before_any_HIA_compile_or_execution',
          'cases': cases, 'fixture_calls': len(cases),
          'real_graph_calls': 322, 'total_calls': len(cases)+322,
          'expected_positive_fixtures': sum(x['expected_status']==0 for x in cases),
          'expected_refusal_fixtures': sum(x['expected_status']!=0 for x in cases),
          'new_actor_or_quality_calls': 0,
          'output_preservation_preconditions': [
              'valid accessible borrowed ranges for ordinary calls',
              'no concurrent external graph or output writes during borrow',
              'intentional null/overflow/alias faults must be rejected by original ABI before Core']}
(ROOT / 'FIXTURES_FROZEN.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
print(json.dumps({k: v for k, v in result.items() if k != 'cases'}, sort_keys=True))
