"""Source-only typed readout adapter. No model/graph/training calls."""
import math
import struct

ARMS = ("BANK7_ALL", "BANK7_T6")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def fword(value):
    need(type(value) is float and math.isfinite(value), "original finite Python F64")
    return struct.pack("<d", value)

def first_legal_max(scores, mask):
    need(len(scores) == len(mask) == 6 and
         all(type(v) is bool for v in mask) and any(mask), "six-action legal mask")
    for value in scores:
        fword(value)
    winner = next(i for i, legal in enumerate(mask) if legal)
    for i in range(winner + 1, 6):
        if mask[i] and scores[i] > scores[winner]:
            winner = i
    return winner

def route_original_return(original, tick, mask, arm):
    """Call only after the complete A machine-word admission across all states."""
    need(arm in ARMS and type(tick) is int and 0 <= tick <= 6, "fixed arm/tick")
    q = original["q"]
    need(type(q) is list and len(q) == 6, "original score list")
    old_words = [fword(v) for v in q]
    need(type(original["bank"]) is list and len(original["bank"]) == 9, "original bank extent")
    for value in original["bank"]:
        fword(value)
    need(type(original["belief"]) is float and 0 <= original["belief"] <= 1,
         "original belief domain")
    fword(original["logit"])
    active = arm == "BANK7_ALL" or tick == 6
    out = list(q)
    p = original["belief"]
    if active:
        p = original["bank"][7]
        need(0 <= p <= 1, "raw bank7 probability domain; no clipping or normalization")
        out[4] = 1 - 2*p
        out[5] = 2*p - 1
    need([fword(v) for v in out[:4]] == old_words[:4], "Q/STOP words preserved")
    if tick == 6:
        need(mask == [True, False, False, False, True, True], "original deadline legal mask")
    if not active:
        need([fword(v) for v in out] == old_words, "T6 arm earlier scores unchanged")
    return {"schema":"analytic-bank7-readout-v1", "arm":arm, "scores":out,
            "action":first_legal_max(out, mask), "routed_belief":p,
            "belief_source":"original_non_gru_bank7" if active else "original_neural",
            "neural_logit":original["logit"],
            "terminal_recomputed":active,
            "new_neural_logit_claim":False,
            "physical_network_parameter_edits":0}
