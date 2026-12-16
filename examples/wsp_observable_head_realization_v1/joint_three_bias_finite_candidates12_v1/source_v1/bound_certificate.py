"""Design-only nonrecursive algebraic certificate checks; no IO/DP/dispatch."""
from fractions import Fraction as F
from wordbox import need, word, value, validate_box, possible_actions, action_at, parse_key
def rational(text):
    need(type(text) is str and 0 < len(text) <= 32768, "bounded exact rational string")
    x = F(text)
    need(str(x) == text, "canonical reduced Fraction string")
    return x
def normalize_original_rows(raw_states, views):
    """Rebuild legal rows using original probability/fee/reward words, no value recurrence."""
    n = len(views)
    need(1 <= n <= 1024 and len(raw_states) == n, "fixed finite world size")
    rows = []
    for s, source in enumerate(raw_states):
        need(set(source) == {"actions"}, "source row schema")
        legal = {str(a) for a, yes in enumerate(views[s]["mask"]) if yes}
        need(set(source["actions"]) == legal, "every and only legal source action")
        row = {}
        for aa, raw in source["actions"].items():
            a = int(aa)
            if a in (0, 4, 5):
                need(set(raw) == {"kind", "reward_word"} and raw["kind"] == "terminal",
                     "STOP/submit semantics")
                reward = value(word(raw["reward_word"]))
                need(a != 0 or reward == 0, "STOP terminal reward zero")
                row[a] = (reward, ())
            else:
                need(a in (1, 2, 3) and set(raw) == {"kind", "edges"}
                     and raw["kind"] == "continue", "continuation semantics")
                need(1 <= len(raw["edges"]) <= 64, "complete bounded source edge list")
                src = []
                for edge in raw["edges"]:
                    need(set(edge) == {"child", "probability_word", "fee_word"}, "edge schema")
                    ch = edge["child"]
                    need(type(ch) is int and s < ch < n, "all edges strictly topological")
                    p, fee = value(word(edge["probability_word"])), value(word(edge["fee_word"]))
                    need(p >= 0, "nonnegative source probability")
                    src.append((ch, p, fee))
                total = sum((p for _, p, _ in src), F(0))
                need(total > 0, "positive continuation mass")
                edges = tuple((ch, p / total) for ch, p, _ in src)
                reward = -sum((p * fee / total for _, p, fee in src), F(0))
                need(sum((p for _, p in edges), F(0)) == 1, "exact normalized row")
                row[a] = (reward, edges)
        rows.append(row)
    return tuple(rows)
def action_sets(views, box):
    return tuple(possible_actions(s, box) for s in views)

def verify_upper_rows(rows, allowed, value_strings, tight=False):
    """Nonrecursive substitution. Supersolutions suffice; equality proves relaxed tightness."""
    need(len(rows) == len(allowed) == len(value_strings), "upper vector extent")
    vals = tuple(rational(s) for s in value_strings)
    inequalities = 0
    edge_products = 0
    for s, row in enumerate(rows):
        need(allowed[s] and set(allowed[s]).issubset(row), "possible legal actions")
        qs = []
        for a in allowed[s]:
            reward, edges = row[a]
            q = reward
            for ch, p in edges:
                q += p * vals[ch]
                edge_products += 1
            need(vals[s] >= q, "Bellman upper inequality")
            inequalities += 1
            qs.append(q)
        if tight:
            need(vals[s] == max(qs), "maximizing action equality")
    return {"root": vals[0], "inequalities": inequalities, "edge_products": edge_products,
            "substitution_rows": len(rows), "new_DP": 0}
def verify_policy_rows(views, rows, keys, actions, value_strings):
    """Exact captured-t policy and selected Bellman equalities; no value search."""
    need(len(rows) == len(views) == len(actions) == len(value_strings), "policy extents")
    vals = tuple(rational(s) for s in value_strings)
    for s, row in enumerate(rows):
        a = action_at(views[s], keys)
        need(type(actions[s]) is int and actions[s] == a, "rounded captured-t first tie")
        reward, edges = row[a]
        need(vals[s] == reward + sum((p * vals[ch] for ch, p in edges), F(0)),
             "selected Bellman equality")
    return {"root": vals[0], "selected_equalities": len(rows), "new_DP": 0}
def equal64(roots):
    need(len(roots) == 64, "exact64 original root order bound externally")
    return sum((F(x) for x in roots), F(0)) / 64
def decode_box(raw):
    need(type(raw) is list and len(raw) == 3, "three serialized axes")
    return validate_box(tuple(tuple(parse_key(k) for k in row) for row in raw))

def verify_partition(tree, expected_root_box, checked_bounds, verified_lower, max_nodes=63):
    """checked_bounds come from complete algebraic checks, never from report booleans.
    This function checks coverage; it is not an IO/authority adapter."""
    need(set(tree) == {"root", "nodes"}, "tree schema")
    nodes, root_id = tree["nodes"], tree["root"]
    need(type(nodes) is dict and 1 <= len(nodes) <= max_nodes and root_id in nodes,
         "bounded complete node map")
    lower = F(verified_lower)
    seen, frontier = set(), []
    stack = [(root_id, validate_box(expected_root_box), None)]
    while stack:
        node_id, expected, parent_upper = stack.pop()
        need(node_id not in seen and node_id in nodes, "no duplicate/cyclic/missing node")
        seen.add(node_id)
        node = nodes[node_id]
        base = {"box", "upper", "bound", "kind"}
        kind = node["kind"]
        fields = base | {"axis", "cut", "children"} if kind == "split" else base
        need(set(node) == fields and kind in ("split", "frontier", "pruned"), "node fields")
        box = decode_box(node["box"])
        need(box == expected, "exact inherited domain partition")
        source = node["bound"]
        if source == ["parent"]:
            need(parent_upper is not None, "root cannot inherit no bound")
            ub = parent_upper
        else:
            need(type(source) is list and len(source) == 2 and source[0] == "certificate"
                 and source[1] in checked_bounds, "verified bound reference")
            certified_box, certified_upper = checked_bounds[source[1]]
            need(validate_box(certified_box) == box, "certificate same word box")
            ub = F(certified_upper)
            if parent_upper is not None:
                ub = min(ub, parent_upper)
        need(rational(node["upper"]) == ub, "exact declared upper")
        if node_id == root_id:
            need(ub >= lower, "root upper not below independently feasible incumbent")
        if kind == "split":
            axis, cut, children = node["axis"], parse_key(node["cut"]), node["children"]
            need(type(axis) is int and 0 <= axis < 3 and type(children) is list
                 and len(children) == 2 and children[0] != children[1], "binary split")
            lo, hi = box[axis]
            need(lo <= cut < hi, "nonempty disjoint integer children")
            left, right = list(box), list(box)
            left[axis], right[axis] = (lo, cut), (cut + 1, hi)
            stack.append((children[1], tuple(right), ub))
            stack.append((children[0], tuple(left), ub))
        elif kind == "pruned":
            need(ub <= lower, "prune only a complete upper no larger than incumbent")
        else:
            frontier.append((node_id, ub))
    need(seen == set(nodes), "no disconnected or unaccounted node")
    upper = max([lower, *(u for _, u in frontier)])
    return {"status": "FINITE_DOMAIN_OPTIMUM_CERTIFIED" if upper == lower else
                     "GLOBAL_UPPER_CERTIFIED_WITH_OPEN_FRONTIER",
            "lower": str(lower), "upper": str(upper), "gap": str(upper - lower),
            "nodes": len(nodes), "frontier": len(frontier),
            "scope": "the separately bound finite-domain objective and incumbent feasibility",
            "DP": 0, "candidate_generation": 0}
