"""Fixed public synthetic DAG matrix. Construction is deferred until qualification."""
import struct
import contract as c
from api import Edge as E, Action as A, State as S, Graph as G
from api import encode_graph, output_bytes

VALID_CASES = 33
INVALID_NATIVE_CASES = 43
ALIAS_NATIVE_CASES = 2
HOST_REFUSALS = 10
MAX_NATIVE_CALLS = VALID_CASES + INVALID_NATIVE_CASES + ALIAS_NATIVE_CASES


def terminal(value):
    return S(1, value, ())


def node(*actions):
    return S(0, 0, tuple(actions))


def action(reward=0, edges=(), legal=1):
    return A(legal, reward, tuple(E(*edge) for edge in edges))


def one_edge(value, weight):
    return G((node(action(0, ((1, weight),))), terminal(value)))


def valid_cases():
    rows = [
        ("terminal_zero", G((terminal(0),))),
        ("terminal_positive_limit", G((terminal(c.REWARD_LIMIT),))),
        ("terminal_negative_limit", G((terminal(-c.REWARD_LIMIT),))),
        ("nonterminal_no_edges", G((node(action(3)),))),
        ("all_negative_actions", G((node(action(-3), action(-2)),))),
        ("first_row_zero_tie", G((node(action(0), action(0)),))),
        ("first_row_negative_tie", G((node(action(-7), action(-7)),))),
        ("masked_first_larger", G((node(action(11, legal=0), action(-2)),))),
        ("masked_middle_tie", G((node(action(1), action(100, legal=0), action(1)),))),
        ("two_successor_branch", G((node(action(2, ((1, c.HALF), (2, c.HALF)))),
                                   terminal(3), terminal(-3)))),
        ("substochastic_branch", G((node(action(-1, ((1, c.SCALE//4), (2, c.SCALE//4)))),
                                    terminal(7), terminal(-3)))),
        ("zero_weight_edge", one_edge(c.REWARD_LIMIT, 0)),
        ("unit_positive_limit", one_edge(c.REWARD_LIMIT, c.SCALE)),
        ("unit_negative_limit", one_edge(-c.REWARD_LIMIT, c.SCALE)),
        ("last_state_nonterminal", G((node(action(-5, ((1, c.SCALE),))), node(action(4))))),
        ("shared_successor_multistage", G((
            node(action(1, ((1, c.HALF), (2, c.HALF))), action(-1, ((3, c.SCALE),))),
            node(action(-2, ((3, c.SCALE),)), action(0)),
            node(action(3, ((3, c.SCALE//4),))),
            terminal(5)))),
        ("duplicate_edges_round_separately", G((
            node(action(0, ((1, c.HALF), (1, c.HALF)))), terminal(1)))),
        ("half_positive_even_down", one_edge(1, c.HALF)),
        ("half_positive_odd_up", one_edge(3, c.HALF)),
        ("half_negative_even_up", one_edge(-1, c.HALF)),
        ("half_negative_odd_down", one_edge(-3, c.HALF)),
        ("below_half_positive", one_edge(1, c.HALF-1)),
        ("above_half_positive", one_edge(1, c.HALF+1)),
        ("below_half_negative", one_edge(-1, c.HALF-1)),
        ("above_half_negative", one_edge(-1, c.HALF+1)),
        ("integer_and_ideal_argmax_differ", G((
            node(action(0), action(0, ((1, 1),))), terminal(1)))),
        ("sixty_four_positive_terms", G((
            node(action(0, ((1, c.SCALE//64),)*64)), terminal(c.REWARD_LIMIT)))),
        ("sixty_four_signed_cancellation", G((
            node(action(0, tuple((1+(i % 2), c.SCALE//64) for i in range(64)))),
            terminal(c.REWARD_LIMIT), terminal(-c.REWARD_LIMIT)))),
        ("sixteen_actions_first_legal_tie", G((
            node(*(action(7, legal=int(i >= 8)) for i in range(16))),))),
        ("terminal_between_nonterminals", G((
            node(action(1, ((1, c.HALF), (2, c.HALF)))),
            terminal(-7), node(action(9))))),
    ]
    for sign, name in ((1, "depth1024_positive_unit"), (-1, "depth1024_negative_unit")):
        rows.append((name, G(tuple(
            node(action(sign*c.REWARD_LIMIT, ((i+1, c.SCALE),))) for i in range(1023))
            + (terminal(sign*c.REWARD_LIMIT),))))
    rows.append(("all_global_extents_maximum", G(tuple(
        node(*(action((j % 3)-1, ((1023, c.HALF), (1023, c.HALF)))
               for j in range(16))) for _ in range(256))
        + tuple(terminal(3) for _ in range(768)))))
    if len(rows) != VALID_CASES or len({name for name, _ in rows}) != VALID_CASES:
        raise AssertionError("fixed valid matrix cardinality differs")
    return rows


def base_graph():
    return G((
        node(action(0, ((2, c.HALF), (1, c.HALF))),
             action(1, ((2, 0),), legal=0)),
        node(action(-1, ((2, c.SCALE),))),
        terminal(2)))


def invalid_native_cases():
    packet = encode_graph(base_graph())
    size = output_bytes(3)
    s0, s1, s2 = 48, 80, 112
    a0, a1, a2 = 144, 176, 208
    e0, e1, e2, e3 = 240, 256, 272, 288

    def words(*changes):
        raw = bytearray(packet)
        for offset, value in changes:
            struct.pack_into("<Q", raw, offset, value & c.MASK64)
        return bytes(raw)

    extra_action = bytearray(packet[:240] + b"\0"*32 + packet[240:])
    struct.pack_into("<Q", extra_action, 16, 4)
    extra_edge = bytearray(packet + b"\0"*16)
    struct.pack_into("<Q", extra_edge, 24, 5)
    rows = [
        ("empty_input", b"", size, c.INVALID_INPUT_EXTENT),
        ("short_header", packet[:47], size, c.INVALID_INPUT_EXTENT),
        ("truncated_final_edge", packet[:-1], size, c.INVALID_INPUT_EXTENT),
        ("extra_byte", packet+b"\0", size, c.INVALID_INPUT_EXTENT),
        ("wrong_magic", words((0, c.MAGIC ^ 1)), size, c.INVALID_MAGIC),
        ("zero_states", words((8, 0)), size, c.INVALID_COUNTS),
        ("states1025", words((8, 1025)), size, c.INVALID_COUNTS),
        ("actions4097", words((16, 4097)), size, c.INVALID_COUNTS),
        ("edges8193", words((24, 8193)), size, c.INVALID_COUNTS),
        ("reserved_word0", words((32, 1)), size, c.INVALID_RESERVED),
        ("reserved_word1", words((40, 1)), size, c.INVALID_RESERVED),
        ("last_state_flag", words((s2, 2)), size, c.INVALID_STATE_FLAG),
        ("first_state_action_gap", words((s0+8, 1)), size, c.INVALID_STATE_ACTION_RANGE),
        ("later_state_action_overlap", words((s1+8, 1)), size, c.INVALID_STATE_ACTION_RANGE),
        ("seventeen_actions", words((s1+16, 17)), size, c.INVALID_STATE_ACTION_RANGE),
        ("terminal_has_action", words((s1, 1)), size, c.INVALID_TERMINAL),
        ("terminal_reward_above", words((s2+24, c.REWARD_LIMIT+1)), size, c.INVALID_TERMINAL),
        ("terminal_reward_below", words((s2+24, -c.REWARD_LIMIT-1)), size, c.INVALID_TERMINAL),
        ("nonterminal_reserved_reward", words((s0+24, 1)), size, c.INVALID_NONTERMINAL),
        ("nonterminal_empty", words((s0+16, 0)), size, c.INVALID_NONTERMINAL),
        ("last_action_mask", words((a2, 2)), size, c.INVALID_ACTION_MASK),
        ("no_legal_action", words((a0, 0)), size, c.INVALID_NO_LEGAL_ACTION),
        ("last_instant_above", words((a2+24, c.REWARD_LIMIT+1)), size, c.INVALID_REWARD),
        ("masked_instant_below", words((a1+24, -c.REWARD_LIMIT-1)), size, c.INVALID_REWARD),
        ("first_edge_gap", words((a0+8, 1)), size, c.INVALID_ACTION_EDGE_RANGE),
        ("later_edge_overlap", words((a2+8, 2)), size, c.INVALID_ACTION_EDGE_RANGE),
        ("sixty_five_edges", words((a2+16, 65)), size, c.INVALID_ACTION_EDGE_RANGE),
        ("edge_extent_exceeds_total", words((a2+16, 2)), size, c.INVALID_ACTION_EDGE_RANGE),
        ("self_successor", words((e3, 1)), size, c.INVALID_SUCCESSOR),
        ("backward_successor", words((e3, 0)), size, c.INVALID_SUCCESSOR),
        ("out_of_range_successor", words((e3, 3)), size, c.INVALID_SUCCESSOR),
        ("masked_bad_successor", words((e2, 0)), size, c.INVALID_SUCCESSOR),
        ("weight_above_one", words((e3+8, c.SCALE+1)), size, c.INVALID_WEIGHT),
        ("negative_weight_word", words((e3+8, -1)), size, c.INVALID_WEIGHT),
        ("row_sum_exceeds_one", words((e1+8, c.HALF+1)), size, c.INVALID_WEIGHT_SUM),
        ("unassigned_action_tail", bytes(extra_action), size, c.INVALID_TOTAL_ACTIONS),
        ("unassigned_edge_tail", bytes(extra_edge), size, c.INVALID_TOTAL_EDGES),
        ("output_one_short", packet, size-1, c.INVALID_OUTPUT),
        ("output_one_long", packet, size+1, c.INVALID_OUTPUT),
        ("output_zero", packet, 0, c.INVALID_OUTPUT),
        ("foreign_input_extent", packet+b"\0"*(c.FOREIGN_MAX_EXTENT+1-len(packet)),
         size, c.ABI_EXTENT),
        ("foreign_output_extent", packet, c.FOREIGN_MAX_EXTENT+1, c.ABI_EXTENT),
        ("kernel_output_extent", packet, c.MAX_OUTPUT_BYTES+1, c.INVALID_OUTPUT),
    ]
    if len(rows) != INVALID_NATIVE_CASES:
        raise AssertionError("fixed invalid matrix cardinality differs")
    return rows


def host_refusals():
    rows = [
        ("empty_states", G(())),
        ("states1025", G((terminal(0),)*1025)),
        ("mutable_states", G([terminal(0)])),
        ("bool_terminal_flag", G((S(True, 0, ()),))),
        ("bool_terminal_reward", G((terminal(True),))),
        ("float_weight", G((node(action(0, ((1, 0.5),))), terminal(0)))),
        ("mutable_actions", G((S(0, 0, [action(0)]),))),
        ("mutable_edges", G((node(A(1, 0, [E(1, 0)])), terminal(0)))),
        ("back_edge", G((node(action(0, ((0, 0),))),))),
        ("nonterminal_without_action", G((node(),))),
    ]
    if len(rows) != HOST_REFUSALS:
        raise AssertionError("fixed host matrix cardinality differs")
    return rows
