"""SOURCE_ONLY byte connection to the already-qualified original18117 chain.

This module does not call inverse/projection/reference/native, construct a new
candidate, or certify provenance. The future host must separately bind original
563a Q147, original H48/fixed6Q/masks/axis, saved STATE pages, prior completion,
and the newly produced constructor bytes. Call this only with those immutable
originals. It returns the same calls tuple for the unchanged ChainProgress.
"""
from row_codec import decode_complete_output, need
from row_layout import *


def connect_saved_inverse(raw_output, trusted_header, saved_states, calls):
    """saved_states supplies already-bound complete original cache fields.

    Mapping per state:
      index, legal_mask, scores[6], rows[3]
    Mapping per saved row:
      row, target, competitor(None allowed), target_legal, threshold(None allowed),
      products[48], prefixes[49], bias.
    All values must be the original saved bytes' interpretation, not a new oracle.
    The old ChainProgress alone consumes later actual native suffix returns.
    """
    actual = decode_complete_output(raw_output, trusted_header)
    need(len(actual) == MAX_STATES and tuple(s.index for s in actual) == tuple(range(MAX_STATES)),
         "complete original319 state axis, not only states with inverse calls")
    need(type(saved_states) is tuple and len(saved_states) == len(actual),
         "full same saved state axis")
    need(type(calls) is tuple and len(calls) == 18117, "original complete18117 axis only")
    by_state = {}
    for state, saved in zip(actual, saved_states):
        need(state.index == saved["index"] and state.legal_mask == saved["legal_mask"] and
             state.scores == tuple(saved["scores"]), "complete same6Q/mask/state")
        need(len(saved["rows"]) == 3, "all three original fixed rows")
        for row, old in zip(state.rows, saved["rows"]):
            need((row.row, row.target, row.competitor, row.target_legal, row.threshold,
                  row.products, row.prefixes, row.bias) ==
                 (old["row"], old["target"], old["competitor"], old["target_legal"],
                  old["threshold"], tuple(old["products"]), tuple(old["prefixes"]), old["bias"]),
                 "complete original products/prefixes/threshold/bias bytes")
        need(state.index not in by_state, "unique state identity")
        by_state[state.index] = state
    suffix_bias = suffix_product = prefix = 0
    for ordinal, call in enumerate(calls):
        need(call.ordinal == ordinal and call.state in by_state and 0 <= call.row < 3,
             "complete original call ordering")
        row = by_state[call.state].rows[call.row]
        need(row.target_legal and row.threshold is not None, "original nonconstant branch")
        if call.phase == 0:
            need(call.threshold_word == row.threshold and call.addend_word == row.bias,
                 "first suffix uses actual constructor threshold and original bias")
            suffix_bias += 1
        elif call.phase == 1:
            need(1 <= call.feature <= 47 and call.addend_word == row.products[call.feature],
                 "later suffix uses actual constructor product")
            suffix_product += 1
        else:
            need(call.phase == 2 and 0 <= call.feature < 48 and
                 call.addend_word == row.prefixes[call.feature],
                 "prefix inverse uses actual constructor prefix")
            prefix += 1
    need((suffix_bias, suffix_product, prefix) == (192, 9024, 8901),
         "all original18117 branches; no new bias inverse or family")
    return calls, {
        "same_calls_tuple_returned": True,
        "suffix_bias": suffix_bias, "suffix_product": suffix_product, "prefix": prefix,
        "later_thresholds_source": "unchanged ChainProgress actual prior native return",
        "new_inverse_or_projection_calls": 0,
        "source_provenance_is_authenticated_by_this_module": False,
        "all147_planner_fully_native": False,
    }
