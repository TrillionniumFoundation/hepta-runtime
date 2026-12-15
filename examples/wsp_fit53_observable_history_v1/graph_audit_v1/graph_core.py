"""Frozen retained-graph observable-policy audit; no model/value/oracle imports."""
from collections import Counter
from dataclasses import asdict
from fractions import Fraction as F
import copy
import hashlib
import json
import math
from observation_contract import project_current_state, allowed_actions

LAWS = ("learned", "independent")
CONTINUATIONS = (1, 2, 3)
TERMINALS = (0, 4, 5)

def need(ok, why):
    if not ok:
        raise ValueError(why)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def fraction(text):
    need(type(text) is str and len(text) <= 2048, "Bounded rational string")
    value = F(text)
    need(max(value.numerator.bit_length(), value.denominator.bit_length()) <= 4096,
         "Rational word bound")
    return value

def binary64(text):
    need(type(text) is str and len(text) <= 32, "Bounded binary64 hex")
    value = float.fromhex(text)
    need(math.isfinite(value) and value.hex() == text, "Canonical finite binary64")
    return value

def outcome_tags(public, state, action):
    """All stored syntactic branches; this does not compute observation probabilities."""
    need(action in CONTINUATIONS, "Continuation required")
    pending = state["pending"]
    if action == 2:
        pending = {"source_tick": state["tick"],
                   "due_tick": state["tick"] + public["read_delay"][state["tick"]]}
    due = pending["due_tick"] if pending and pending["due_tick"] == state["tick"] + 1 else None
    if due is None:
        return (("none",), ("none",), None)
    f = public["failure_probability"]
    all_tags = ("failure", "0", "1")
    possible = all_tags if 0 < f < 1 else (("0", "1") if f == 0 else ("failure",))
    return all_tags, possible, due

def successor_record(public, state, action, tag):
    """Pure copy of the bound causal state transition, without Owner or acquisition."""
    tags, _, due = outcome_tags(public, state, action)
    need(tag in tags, "Transition tag is structurally admitted")
    out = copy.deepcopy(state)
    t = out["tick"]
    if action == 2:
        out["budget"] -= 1
        out["charges"] += public["read_price"][t]
        out["pending"] = {"source_tick": t, "due_tick": t + public["read_delay"][t]}
    elif action == 3:
        out["broken"] = False
        out["charges"] += public["repair_price"]
    out["tick"] += 1
    out["elapsed"] += public["duration"][t]
    out["charges"] += public["latency_price"] * public["duration"][t]
    if due is not None:
        request = out["pending"]
        out["pending"] = None
        if tag == "failure":
            out["broken"] = True
        else:
            y, reliability = int(tag), public["reliability"][due - 1]
            out["history"].append({"source_tick": request["source_tick"],
                "observation_tick": due, "observation": y, "reliability": reliability})
            out["last_symbol"] = 2 * y - 1
            out["last_reliability"] = reliability
    return out

def audit_world(graph, expected, wi, counters):
    """Project each original state once; bind all legal point/raw edges exactly."""
    need(type(graph) is dict and set(graph) ==
         {"schema", "world_id", "public", "states", "action_map", "graphs"}, "Graph schema fields")
    need(graph["schema"] == "wsp30-private-world-graph-observations-v1", "Original graph schema")
    public, states, amap = graph["public"], graph["states"], graph["action_map"]
    n = expected["states"]
    need(graph["world_id"] == public["id"] == expected["world_id"], "World identity")
    need(type(states) is list and len(states) == n and type(amap) is list and len(amap) == n,
         "Fixed population")
    need(digest([canonical(s) for s in states]) == expected["state_order_sha256"], "State order SHA")
    need(digest(amap) == expected["action_map_sha256"], "Action-map SHA")
    need(set(graph["graphs"]) == set(LAWS), "Exactly two original laws")
    keys = [canonical(s) for s in states]
    need(len(keys) == len(set(keys)), "Original full states unique")
    index = {s: i for i, s in enumerate(keys)}
    views, viewkeys, masks = [], [], []
    for si, state in enumerate(states):
        counters["state_projection_started"] += 1
        view = project_current_state(public, state)
        row = asdict(view)
        views.append(row)
        viewkeys.append(canonical(row))
        mask = allowed_actions(view, public)
        need(amap[si] == [a for a, good in enumerate(mask) if good], "Original legal actions")
        need(mask[4] and mask[5], "Both submit actions legal in fixed snapshot")
        masks.append(mask)
        counters["state_projection_completed"] += 1
    for law in LAWS:
        obj = graph["graphs"][law]
        need(type(obj) is dict and set(obj) == {"normalized_point_graph", "raw_edges"},
             "Law graph fields")
        need(len(obj["normalized_point_graph"]) == n and len(obj["raw_edges"]) == n, "Law row count")
    nodes, conflicts = [], []
    stats = dict(states=n, strict_labels={law: 0 for law in LAWS},
        label_pairs={str(a)+","+str(b): 0 for a in (-1,0,1) for b in (-1,0,1)},
        opposite=0, opposite_with_continuation=0, opposite_without_continuation=0,
        all_structural_supports_positive_in_both_laws=True, ambiguous_action_rows=0,
        raw_probability_sum_deviation_max_exact="0")
    max_row_deviation = F(0)
    for si, state in enumerate(states):
        actions = amap[si]
        rewards = {}
        law_edges = {law: {} for law in LAWS}
        for law in LAWS:
            obj = graph["graphs"][law]
            pointrow, rawrow = obj["normalized_point_graph"][si], obj["raw_edges"][si]
            need(type(pointrow) is list and len(pointrow) == len(actions), "Point action extent")
            need(type(rawrow) is list and len(rawrow) == 3, "Raw continuation extent")
            rewards[law] = {}
            for action in CONTINUATIONS:
                if action not in actions:
                    need(rawrow[action-1] == [], "Illegal raw action must have no edges")
            for local, action in enumerate(actions):
                entry = pointrow[local]
                need(type(entry) is dict and set(entry) == {"reward_lower","reward_upper","edges"},
                     "Point action fields")
                lo, hi = fraction(entry["reward_lower"]), fraction(entry["reward_upper"])
                need(lo == hi, "Frozen point reward equality")
                edges = entry["edges"]
                need(type(edges) is list, "Point edges list")
                if action in TERMINALS:
                    need(not edges and -1 <= lo <= 1, "Terminal point action")
                    need(F(float(lo)) == lo, "Terminal reward is exact stored binary64")
                    if action == 0:
                        need(lo == 0, "STOP reward zero")
                    rewards[law][action] = lo
                    counters["terminal_point_rewards_checked"] += 1
                    continue
                need(lo == 0, "Continuation point immediate reward")
                raw = rawrow[action-1]
                need(type(raw) is list and len(raw) == len(edges) and 1 <= len(raw) <= 3,
                     "Bounded original raw/point edge extents")
                parsed = []
                for item in raw:
                    need(type(item) is list and len(item) == 3, "Raw edge tuple")
                    pv, child, fv = binary64(item[0]), item[1], binary64(item[2])
                    need(type(child) is int and 0 <= child < n and pv >= 0 and fv >= 0,
                         "Raw probability, fee, child")
                    parsed.append((F(pv), child, F(fv)))
                total = sum((p for p,_,_ in parsed), F(0))
                need(total > 0, "Positive normalization sum")
                max_row_deviation = max(max_row_deviation, abs(total-1))
                all_tags, possible_tags, _ = outcome_tags(public, state, action)
                need(len(raw) == len(all_tags), "Source-defined outcome count including zero branches")
                by_child = {}
                for tag, (p, child, fee), edge in zip(all_tags, parsed, edges, strict=True):
                    counters["law_labeled_edge_records_checked"] += 1
                    need(counters["law_labeled_edge_records_checked"] <= 36144, "Global edge cap")
                    need(type(edge) is dict and set(edge) == {"child","lower","upper","fee"},
                         "Normalized edge fields")
                    need(type(edge["child"]) is int and edge["child"] == child, "Point/raw child")
                    ep, eup, ef = fraction(edge["lower"]), fraction(edge["upper"]), fraction(edge["fee"])
                    need(ep == eup == p/total and ef == fee, "Original exact normalization and fee")
                    expected_after = successor_record(public, state, action, tag)
                    ck = canonical(expected_after)
                    need(ck in index and index[ck] == child, "Original causal successor identity")
                    need(states[child]["tick"] == state["tick"]+1, "Strict causal topology")
                    need(fee == F(float(states[child]["charges"])-float(state["charges"])),
                         "Original binary64 charge difference")
                    need(child not in by_child, "Distinct observable outcomes")
                    if tag not in possible_tags:
                        need(p == 0, "Public impossible branch must have zero retained probability")
                    by_child[child] = dict(tag=tag, probability=str(ep), raw_probability=str(p))
                need(sum((fraction(e["lower"]) for e in edges), F(0)) == 1, "Normalized row mass one")
                law_edges[law][action] = by_child
        gaps = {law: rewards[law][5]-rewards[law][4] for law in LAWS}
        labels = {law: int(gaps[law] > 0)-int(gaps[law] < 0) for law in LAWS}
        for law in LAWS:
            stats["strict_labels"][law] += int(labels[law] != 0)
        stats["label_pairs"][str(labels[LAWS[0]])+","+str(labels[LAWS[1]])] += 1
        terminal = (5 if labels[LAWS[0]] > 0 else 4) if labels[LAWS[0]] == labels[LAWS[1]] != 0 else None
        arcs = {}
        for action in CONTINUATIONS:
            if action not in actions:
                continue
            counters["unique_continuation_rows_checked"] += 1
            all_tags, possible_tags, _ = outcome_tags(public, state, action)
            base = law_edges[LAWS[0]][action]
            other = law_edges[LAWS[1]][action]
            need(set(base) == set(other), "Both raw graphs retain the same structural children")
            all_children = tuple(sorted(child for child in base if base[child]["tag"] in possible_tags))
            need(all_children, "Nonempty structurally possible continuation")
            shared = tuple(child for child in all_children if
                fraction(base[child]["probability"]) > 0 and fraction(other[child]["probability"]) > 0)
            if set(shared) != set(all_children):
                stats["all_structural_supports_positive_in_both_laws"] = False
                stats["ambiguous_action_rows"] += 1
            arcs[action] = dict(all=tuple(viewkeys[x] for x in all_children),
                shared=tuple(viewkeys[x] for x in shared),
                witness=[{"state_index": x, "observation_key": digest(views[x]),
                    "probability_exact": {law: law_edges[law][action][x]["probability"] for law in LAWS}}
                    for x in all_children])
        node = dict(key=viewkeys[si], tick=state["tick"], terminal=terminal,
            labels=labels, arcs=arcs, original=(wi,si), view=views[si])
        nodes.append(node)
        if labels[LAWS[0]]*labels[LAWS[1]] == -1:
            continuation = bool(arcs)
            stats["opposite"] += 1
            stats["opposite_with_continuation" if continuation else "opposite_without_continuation"] += 1
            conflicts.append(dict(world_index=wi,state_index=si,
                global_state_index=si+(0 if wi == 0 else 459),
                context_sha256=digest(dict(public=public,state=state,mask=list(masks[si]))),
                observation_key=digest(views[si]), continuation_legal=continuation,
                tick=state["tick"], labels=labels, gaps_exact={law:str(gaps[law]) for law in LAWS},
                context=dict(public=public,state=state,mask=list(masks[si]))))
    stats["raw_probability_sum_deviation_max_exact"] = str(max_row_deviation)
    need(stats["opposite"] == expected["opposite"] and
         stats["opposite_with_continuation"] == expected["opposite_with_continuation"] and
         stats["opposite_without_continuation"] == expected["opposite_without_continuation"],
         "Original WSP33 conflict partition")
    need(stats["label_pairs"] == expected["label_pairs"], "Original WSP33 all label-pair counts")
    need(all(stats["strict_labels"][law] == n for law in LAWS), "Original no-tie population")
    need(all(x["tick"] == 6 for x in conflicts if not x["continuation_legal"]),
         "No-continuation conflicts are deadline rows")
    return nodes, conflicts, stats

def quotient_nodes(nodes):
    """Require a support/target-respecting observable quotient; otherwise unresolved."""
    merged, aliases = {}, []
    for node in nodes:
        key = node["key"]
        signature = (node["tick"], node["terminal"], tuple(sorted(node["labels"].items())),
            tuple((a,tuple(sorted(v["all"])),tuple(sorted(v["shared"])))
                  for a,v in sorted(node["arcs"].items())))
        if key in merged:
            old = merged[key]
            oldsig = (old["tick"], old["terminal"], tuple(sorted(old["labels"].items())),
                tuple((a,tuple(sorted(v["all"])),tuple(sorted(v["shared"])))
                      for a,v in sorted(old["arcs"].items())))
            need(signature == oldsig, "UNRESOLVED_PROJECTION_QUOTIENT")
            aliases.append([list(old["original"]),list(node["original"])])
        else:
            merged[key] = node
    return merged, aliases

def solve_boolean_game(nodes):
    """One backward pass. YES uses enlarged support; NO uses shared-positive support."""
    ordered = sorted(nodes, key=lambda k: (-nodes[k]["tick"], nodes[k].get("original",(0,0))))
    result = {}
    for key in ordered:
        node = nodes[key]
        need(type(node["tick"]) is int and 0 <= node["tick"] <= 6, "Tick bound")
        need(node["terminal"] in (None,4,5), "Strict terminal target or none")
        for action, arc in node["arcs"].items():
            need(action in CONTINUATIONS and arc["all"], "Legal nonempty continuation")
            need(set(arc["shared"]) <= set(arc["all"]), "Shared support is included")
            for child in arc["all"]:
                need(child in nodes and nodes[child]["tick"] == node["tick"]+1 and child in result,
                     "Well-founded observable child")
        if node["terminal"] is not None:
            result[key] = dict(status="YES_GUARANTEE_ENLARGED_SUPPORT", action=node["terminal"],
                               losing_children={}, max_steps=0)
            continue
        winners = [a for a,arc in sorted(node["arcs"].items())
            if all(result[c]["status"] == "YES_GUARANTEE_ENLARGED_SUPPORT" for c in arc["all"])]
        if winners:
            action = winners[0]
            result[key] = dict(status="YES_GUARANTEE_ENLARGED_SUPPORT",action=action,losing_children={},
                max_steps=1+max(result[c]["max_steps"] for c in node["arcs"][action]["all"]))
            continue
        losing = {}
        for action,arc in sorted(node["arcs"].items()):
            bad = [c for c in arc["shared"] if result[c]["status"] == "NO_GUARANTEE_SHARED_POSITIVE"]
            if bad:
                losing[action] = min(bad,key=lambda c:nodes[c].get("original",(0,0)))
        if len(losing) == len(node["arcs"]):
            result[key] = dict(status="NO_GUARANTEE_SHARED_POSITIVE",action=None,
                losing_children=losing,max_steps=None)
        else:
            result[key] = dict(status="UNRESOLVED_SUPPORT",action=None,
                losing_children=losing,max_steps=None)
    return result

def public_counter(values):
    return {name:sum(v["status"] == name for v in values) for name in
        ("YES_GUARANTEE_ENLARGED_SUPPORT","NO_GUARANTEE_SHARED_POSITIVE","UNRESOLVED_SUPPORT")}
