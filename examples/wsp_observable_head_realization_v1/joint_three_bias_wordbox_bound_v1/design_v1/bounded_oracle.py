"""Source-only exact relaxed Bellman producer; never called by importing this module."""
from fractions import Fraction as F
from wordbox import need
CAPS = {"DP_intents": 1984, "state_intents": 934092,
        "action_intents": 3514594, "edge_intents": 1007066}
def charge(ledger, name, amount=1):
    need(name in CAPS and type(amount) is int and amount > 0, "fixed positive counter")
    previous = ledger.get(name, 0)
    need(type(previous) is int and previous >= 0, "integer ledger")
    proposed = previous + amount
    need(proposed <= CAPS[name], "predeclared operation cap")
    ledger[name] = proposed
def upper(rows, allowed, ledger, check, persist_intent):
    """rows are source-validated normalized rows; allowed comes from this exact box.
    persist_intent must retain the owner/case identity before the first value operation.
    This is a new oracle DP; it is not a candidate or a model forward."""
    need(1 <= len(rows) <= 1024 and len(rows) == len(allowed), "fixed graph extents")
    check()
    charge(ledger, "DP_intents")
    persist_intent(dict(ledger))
    vals = [F(0)] * len(rows)
    chosen = [None] * len(rows)
    for s in range(len(rows) - 1, -1, -1):
        if s % 32 == 0:
            check()
        charge(ledger, "state_intents")
        need(allowed[s] and len(set(allowed[s])) == len(allowed[s])
             and set(allowed[s]).issubset(rows[s]), "complete possible action set")
        best, action = None, None
        for a in sorted(allowed[s]):
            charge(ledger, "action_intents")
            reward, edges = rows[s][a]
            q = F(reward)
            for ch, p in edges:
                need(type(ch) is int and s < ch < len(rows) and p >= 0,
                     "already admitted DAG edge")
                charge(ledger, "edge_intents")
                q += p * vals[ch]
            if best is None or q > best:
                best, action = q, a
        vals[s], chosen[s] = best, action
    check()
    ledger["DP_completed"] = ledger.get("DP_completed", 0) + 1
    return {"values_exact": list(map(str, vals)), "relaxed_witness_actions": chosen,
            "root_exact": str(vals[0]), "counts": dict(ledger),
            "witness_actions_are_deployable_weights": False}
