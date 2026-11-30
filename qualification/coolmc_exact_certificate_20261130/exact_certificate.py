# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact certificate for one already exported author policy. No neural execution."""
import ast
from collections import deque
from decimal import Decimal, localcontext
from fractions import Fraction
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import sys
import time
import traceback
import zipfile

START_WALL = time.monotonic()
START_CPU = time.process_time()
resource.setrlimit(resource.RLIMIT_CPU, (20, 21))
ARCHIVE_PIN = (439909, "bff05e0b796312f1ab38c007469b12aaa769b8253067d184097d80dbf651295a")
PRISM_PIN = (9804, "a97f5696c37902719da16570576ba9b1eee6ca8394a960eb008614817d2d556a")
DRN_PIN = (1042, "22d7057a1f148570792fc69214f705ebeefa4eaf2dedf108a4565e7fac8ecbf6")
RESULT_PIN = (2488, "24a9016e0082a39d9cb9d1900b5939d792347cd0edc7a26987f9e9761f42d918")
WORDS_PIN = (1304, "5e89e89bc811c5f0673a6e025fe28d33c51c6f078b649f0ba312be0d59c2e768")
ACTIONS = ("a0_left", "a1_down", "a2_right", "a3_up")
GOAL = 15
INITIAL = 0
CONTROL = Fraction(33, 100)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def pin(raw, expected):
    if (len(raw), sha(raw)) != expected:
        raise ValueError("fixed complete original artifact pin")
    return raw

def budget():
    if time.monotonic() - START_WALL > 25:
        raise TimeoutError("internal exact certificate deadline")

def ratio(x):
    return {"numerator": str(x.numerator), "denominator": str(x.denominator)}

def decimal(x):
    with localcontext() as context:
        context.prec = 60
        return str(Decimal(x.numerator) / Decimal(x.denominator))

def put(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())

def expression(text):
    text = text.strip()
    text = re.sub(r"(?<![<>=!])=(?!=)", "==", text)
    text = text.replace("&", " and ").replace("|", " or ")
    text = re.sub(r"\btrue\b", "True", text)
    text = re.sub(r"\bfalse\b", "False", text)
    return ast.parse(text, mode="eval").body

def evaluate(node, resolve):
    if isinstance(node, ast.Constant):
        if type(node.value) is bool:
            return node.value
        if type(node.value) is int:
            return Fraction(node.value)
        raise ValueError("unsupported noninteger source literal")
    if isinstance(node, ast.Name):
        return resolve(node.id)
    if isinstance(node, ast.UnaryOp):
        value = evaluate(node.operand, resolve)
        if isinstance(node.op, ast.Not) and type(value) is bool:
            return not value
        if type(value) is Fraction:
            if isinstance(node.op, ast.USub):
                return -value
            if isinstance(node.op, ast.UAdd):
                return value
        raise ValueError("unsupported exact unary operation")
    if isinstance(node, ast.BoolOp):
        values = [evaluate(v, resolve) for v in node.values]
        if any(type(v) is not bool for v in values):
            raise ValueError("nonboolean source guard")
        if isinstance(node.op, ast.And):
            return all(values)
        if isinstance(node.op, ast.Or):
            return any(values)
        raise ValueError("unsupported source boolean")
    if isinstance(node, ast.BinOp):
        left, right = evaluate(node.left, resolve), evaluate(node.right, resolve)
        if type(left) is not Fraction or type(right) is not Fraction:
            raise ValueError("arithmetic type")
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            return left / right
        raise ValueError("unsupported source arithmetic")
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1 or len(node.comparators) != 1:
            raise ValueError("only original single comparisons")
        left, right = evaluate(node.left, resolve), evaluate(node.comparators[0], resolve)
        if type(left) is not type(right) or type(left) not in (bool, Fraction):
            raise ValueError("comparison type")
        op = node.ops[0]
        if isinstance(op, ast.Eq):
            return left == right
        if isinstance(op, ast.NotEq):
            return left != right
        if type(left) is not Fraction:
            raise ValueError("ordered boolean comparison")
        if isinstance(op, ast.Lt):
            return left < right
        if isinstance(op, ast.LtE):
            return left <= right
        if isinstance(op, ast.Gt):
            return left > right
        if isinstance(op, ast.GtE):
            return left >= right
        raise ValueError("unsupported source comparison")
    raise ValueError("unrecognized original PRISM expression: " + type(node).__name__)

def split_top(text, character):
    parts, begin, depth = [], 0, 0
    for i, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("source parentheses")
        elif char == character and depth == 0:
            parts.append(text[begin:i].strip())
            begin = i + 1
    if depth != 0:
        raise ValueError("source parentheses")
    parts.append(text[begin:].strip())
    if any(not p for p in parts):
        raise ValueError("empty original source term")
    return parts

def parse_prism(raw):
    source = re.sub(r"//[^\n]*", "", raw.decode())
    if not re.match(r"\s*mdp\b", source):
        raise ValueError("original MDP source")
    modules = re.findall(r"\bmodule\s+agent\b(.*?)\bendmodule\b", source, re.S)
    if len(modules) != 1:
        raise ValueError("one original agent module")
    constants = {}
    for match in re.finditer(r"\bconst\s+(?:int|double)\s+(\w+)\s*(?:=\s*([^;]+))?;", source):
        name, text = match.groups()
        if name in constants:
            raise ValueError("duplicate source constant")
        constants[name] = None if text is None else expression(text)
    if {name for name, node in constants.items() if node is None} != {"control", "start_position"}:
        raise ValueError("original external constants only")
    formulas = {}
    for name, text in re.findall(r"\bformula\s+(\w+)\s*=\s*([^;]+);", source):
        if name in formulas or name in constants:
            raise ValueError("duplicate source definition")
        formulas[name] = expression(text)
    body = modules[0]
    declaration = r"\bpos\s*:\s*\[\s*0\s*\.\.\s*16\s*\]\s+init\s+start_position\s*;"
    body, count = re.subn(declaration, "", body)
    if count != 1:
        raise ValueError("original finite state declaration")
    pattern = re.compile(r"\[([^\]]+)\]\s*(.*?)\s*->\s*(.*?);", re.S)
    commands = []
    for match in pattern.finditer(body):
        label, guard, branches = match.groups()
        if label not in ACTIONS:
            raise ValueError("original action label")
        terms = []
        for term in split_top(branches, "+"):
            items = split_top(term, ":")
            if len(items) == 1:
                probability, update = expression("1"), items[0]
            elif len(items) == 2:
                probability, update = expression(items[0]), items[1]
            else:
                raise ValueError("one probability/update separator")
            target = re.fullmatch(r"\(\s*pos'\s*=\s*(.*?)\s*\)", update, re.S)
            if target is None:
                raise ValueError("only original single-pos updates")
            terms.append((probability, expression(target.group(1))))
        commands.append((label, expression(guard), terms))
    if pattern.sub("", body).strip() or len(commands) != 44:
        raise ValueError("every original command parsed exactly once")
    rows = {}
    for position in range(17):
        budget()
        cache, active = {"pos": Fraction(position), "control": CONTROL,
                         "start_position": Fraction(INITIAL)}, set()
        def resolve(name):
            if name in cache:
                return cache[name]
            if name in active:
                raise ValueError("cyclic source definition")
            definition = constants.get(name) if name in constants else formulas.get(name)
            if definition is None:
                raise ValueError("unknown original source name")
            active.add(name)
            value = evaluate(definition, resolve)
            active.remove(name)
            cache[name] = value
            return value
        enabled = {}
        for label, guard, terms in commands:
            condition = evaluate(guard, resolve)
            if type(condition) is not bool:
                raise ValueError("original guard must be boolean")
            if not condition:
                continue
            if label in enabled:
                raise ValueError("multiple original commands for state/action")
            transitions = {}
            for probability, target in terms:
                p, t = evaluate(probability, resolve), evaluate(target, resolve)
                if type(p) is not Fraction or p < 0 or type(t) is not Fraction or t.denominator != 1 or not 0 <= t <= 16:
                    raise ValueError("exact nonnegative original transition")
                if p:
                    target_index = int(t)
                    transitions[target_index] = transitions.get(target_index, Fraction(0)) + p
            if sum(transitions.values(), Fraction(0)) != 1:
                raise ValueError("original exact stochastic action")
            enabled[label] = transitions
        if set(enabled) != set(ACTIONS):
            raise ValueError("all four original actions at every state")
        rows[position] = enabled
    return rows, len(commands)

def parse_drn(raw):
    text = raw.decode()
    if "@type: MDP" not in text or "@value_type: double" not in text:
        raise ValueError("actual original double DRN identity")
    if re.search(r"@nr_states\s+14\s+@nr_choices\s+14\s+@model", text) is None:
        raise ValueError("fixed induced-chain size")
    body = text.split("@model", 1)[1]
    chunks = re.split(r"(?m)^state\s+", body)
    if chunks[0].strip() or len(chunks) != 15:
        raise ValueError("all original DRN states")
    rows, positions, labels, initial, targets = {}, {}, {}, [], []
    for chunk in chunks[1:]:
        lines = [line.strip() for line in chunk.splitlines() if line.strip()]
        head = re.fullmatch(r"(\d+)(.*)", lines[0])
        index = int(head.group(1))
        if index in rows or not 0 <= index < 14:
            raise ValueError("unique complete DRN index")
        if head.group(2).strip() == "init":
            initial.append(index)
        elif head.group(2).strip() == '"(pos = 15)"':
            targets.append(index)
        elif head.group(2).strip():
            raise ValueError("unexpected DRN state label")
        pos = re.fullmatch(r"//\[pos=(\d+)\]", lines[1])
        if pos is None:
            raise ValueError("original DRN source-position witness")
        positions[index] = int(pos.group(1))
        action = re.fullmatch(r"action (a[0-3]_(?:left|down|right|up)|__NOLABEL__)", lines[2])
        if action is None:
            raise ValueError("exactly one DRN policy choice")
        labels[index] = action.group(1)
        transitions = {}
        for line in lines[3:]:
            edge = re.fullmatch(r"(\d+)\s*:\s*(0\.33|0\.335|0\.665|1)", line)
            if edge is None:
                raise ValueError("frozen DRN decimal probability domain")
            target, literal = edge.groups()
            target = int(target)
            if target in transitions or not 0 <= target < 14:
                raise ValueError("unique bounded DRN target")
            transitions[target] = Fraction(literal)
        if sum(transitions.values(), Fraction(0)) != 1:
            raise ValueError("exact decimal induced row not stochastic")
        rows[index] = transitions
    if set(rows) != set(range(14)) or len(set(positions.values())) != 14:
        raise ValueError("complete state/position identity")
    if len(initial) != 1 or positions[initial[0]] != INITIAL or len(targets) != 1 or positions[targets[0]] != GOAL:
        raise ValueError("original query boundary labels")
    if rows[targets[0]] != {targets[0]: Fraction(1)} or labels[targets[0]] != "__NOLABEL__":
        raise ValueError("query-target absorbing transformation")
    return rows, positions, labels, initial[0], targets[0]

def solve_fraction(matrix, right_hand_sides):
    size = len(matrix)
    count = len(right_hand_sides[0])
    a = [list(matrix[i]) + list(right_hand_sides[i]) for i in range(size)]
    for column in range(size):
        budget()
        pivot = next((row for row in range(column, size) if a[row][column]), None)
        if pivot is None:
            raise ArithmeticError("singular exact policy system")
        a[column], a[pivot] = a[pivot], a[column]
        scale = a[column][column]
        a[column] = [x / scale for x in a[column]]
        for row in range(size):
            if row == column:
                continue
            factor = a[row][column]
            if factor:
                a[row] = [x - factor * y for x, y in zip(a[row], a[column])]
    return [row[size:size + count] for row in a]

def make_certificate(prism, chain, positions, labels, initial, target):
    for index, row in chain.items():
        if index == target:
            continue
        label = labels[index]
        source_row = {positions[j]: p for j, p in row.items()}
        if label not in ACTIONS or source_row != prism[positions[index]][label]:
            raise ValueError("exported policy row differs from original exact PRISM command")
    absorbing_bad = [i for i, row in chain.items() if i != target and row == {i: Fraction(1)}]
    if not absorbing_bad or any(positions[i] != 16 for i in absorbing_bad):
        raise ValueError("original absorbing non-goal boundary")
    transient = [i for i in sorted(chain) if i != target and i not in absorbing_bad]
    matrix = [[Fraction(int(i == j)) - chain[i].get(j, Fraction(0)) for j in transient] for i in transient]
    right = [[chain[i].get(target, Fraction(0)), Fraction(1)] for i in transient]
    solved = solve_fraction(matrix, right)
    value = {target: Fraction(1), **{i: Fraction(0) for i in absorbing_bad}}
    witness = {}
    for index, solution in zip(transient, solved):
        value[index], witness[index] = solution
    # Independently check residuals against original transition dictionaries.
    for index in transient:
        if value[index] != sum((p * value[j] for j, p in chain[index].items()), Fraction(0)):
            raise ArithmeticError("policy exact residual")
        if witness[index] <= 0 or witness[index] - sum(
                (p * witness[j] for j, p in chain[index].items() if j in witness), Fraction(0)) != 1:
            raise ArithmeticError("positive properness witness exact residual")
    if any(not 0 <= v <= 1 for v in value.values()):
        raise ArithmeticError("policy probability bound")
    # Missing policy-unreachable positions are allowed only when no MDP action
    # can lead from them to the goal. This is graph reachability, not a policy guess.
    reaches = {GOAL}
    while True:
        more = {i for i, actions in prism.items() if any(
            any(j in reaches and p > 0 for j, p in row.items()) for row in actions.values())}
        updated = reaches | more
        if updated == reaches:
            break
        reaches = updated
    full = {positions[i]: v for i, v in value.items()}
    missing = set(prism) - set(full)
    if missing & reaches:
        raise ValueError("unobserved policy states could reach target; cannot complete certificate")
    full.update({i: Fraction(0) for i in missing})
    slacks = []
    for position in sorted(prism):
        if position == GOAL:
            continue
        for label in ACTIONS:
            q = sum((p * full[j] for j, p in prism[position][label].items()), Fraction(0))
            slacks.append({"position": position, "action": label, "slack": full[position] - q})
    exact_optimal = all(row["slack"] >= 0 for row in slacks)
    return value, witness, full, slacks, exact_optimal, transient, sorted(missing)

def main():
    if len(sys.argv) != 4:
        raise ValueError("fixed replay ZIP, original PRISM and new output directory required")
    out = Path(sys.argv[3]);out.mkdir(exist_ok=False)
    status, error = "STARTED", None
    result = {"schema": "hepta-public-coolmc-exact-policy-certificate-v1", "status": status,
              "new_neural_forwards": 0, "new_llm_calls": 0, "weight_edits": 0,
              "candidate_search": False, "new_worlds": 0, "gradient_updates": 0}
    try:
        archive_raw = pin(Path(sys.argv[1]).read_bytes(), ARCHIVE_PIN)
        prism_raw = pin(Path(sys.argv[2]).read_bytes(), PRISM_PIN)
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
            drn_raw = pin(archive.read("science/test.drn"), DRN_PIN)
            author_raw = pin(archive.read("science/RESULT.json"), RESULT_PIN)
            before = pin(archive.read("science/ORIGINAL_PARAMETER_WORDS.json"), WORDS_PIN)
            after = pin(archive.read("science/FINAL_PARAMETER_WORDS.json"), WORDS_PIN)
        if before != after:
            raise ValueError("published actual network words changed")
        author = json.loads(author_raw)
        if author["status"] != "PASS" or author["parameter_words"] != 100 or author["call_counts"] != {
                "author_mdp_optimum": 1, "author_network_forward": 13,
                "author_policy_query": 1, "author_select_action": 13}:
            raise ValueError("fixed actual author replay")
        put(out / "ORIGINAL_INDUCED_POLICY.drn", drn_raw)
        put(out / "ORIGINAL_PRISM.prism", prism_raw)
        prism, command_count = parse_prism(prism_raw)
        chain, positions, labels, initial, target = parse_drn(drn_raw)
        observed_actions = {int(row["state"][0]): row["action_index"]
                            for row in author["raw_selected_actions_observed_by_author_agent"]}
        if len(observed_actions) != 13 or set(observed_actions) != set(positions.values()) - {GOAL}:
            raise ValueError("complete author-observed network decision positions")
        for index, position in positions.items():
            if index != target and labels[index] != ACTIONS[observed_actions[position]]:
                raise ValueError("exported choice differs from observed author action")
        value, proper, full, slacks, optimal, transient, missing = make_certificate(
            prism, chain, positions, labels, initial, target)
        source_probability = value[initial]
        policy_double = Fraction.from_float(author["policy_query"])
        optimum_double = Fraction.from_float(author["mdp_optimum"])
        threshold = Fraction.from_float(0.8221309208337081)
        certificate = {
            "policy_values": [{"drn_state": i, "pos": positions[i], "value": ratio(value[i])} for i in sorted(value)],
            "positive_absorption_witness": [{"drn_state": i, "expected_steps": ratio(proper[i])} for i in transient],
            "full_mdp_values": [{"pos": i, "value": ratio(full[i])} for i in sorted(full)],
            "all_action_bellman_slacks": [{"pos": r["position"], "action": r["action"],
                                           "slack": ratio(r["slack"])} for r in slacks],
            "theorem": "Exact stochastic rows; positive u satisfying (I-Q)u=1 proves transient-policy uniqueness. Exact policy residuals give its reach probability. If every full-MDP Bellman slack is nonnegative, monotone finite-horizon induction upper-bounds every policy by v and the observed policy attains v."
        }
        certificate_raw = canonical(certificate);put(out / "EXACT_CERTIFICATE.json", certificate_raw)
        result.update(
            status="EXACT_POLICY_AND_ALL_ACTION_CERTIFICATE_COMPLETE",
            all_original_prism_commands=command_count, original_mdp_states=len(prism),
            original_mdp_enabled_choices=sum(len(a) for a in prism.values()),
            actual_exported_policy_states=len(chain), actual_exported_policy_choices=len(chain),
            exact_linear_system_dimension=len(transient), linear_solves=1, right_hand_sides=2,
            goal_position=GOAL, original_control=ratio(CONTROL),
            initial_probability=ratio(source_probability), initial_probability_decimal=decimal(source_probability),
            exact_policy_meets_original_numeric_threshold=source_probability >= threshold,
            exact_all_action_optimality_certificate_passed=optimal,
            completed_unreachable_non_goal_positions=missing,
            negative_bellman_slacks=[{"pos": r["position"], "action": r["action"], "slack": ratio(r["slack"])}
                                    for r in slacks if r["slack"] < 0],
            optimal_probability_lower_bound=ratio(source_probability),
            optimal_probability_upper_bound=ratio(source_probability if optimal else Fraction(1)),
            author_double_policy=author["policy_query"], author_double_optimum=author["mdp_optimum"],
            author_policy_minus_exact=ratio(policy_double - source_probability),
            author_policy_minus_exact_decimal=decimal(policy_double - source_probability),
            author_optimum_minus_exact=ratio(optimum_double - source_probability),
            author_optimum_minus_exact_decimal=decimal(optimum_double - source_probability),
            author_policy_minus_author_optimum=ratio(policy_double - optimum_double),
            author_policy_minus_author_optimum_decimal=decimal(policy_double - optimum_double),
            exact_certificate={"bytes": len(certificate_raw), "sha256": sha(certificate_raw)},
            inputs={"actual_replay_archive": {"bytes": ARCHIVE_PIN[0], "sha256": ARCHIVE_PIN[1]},
                    "prism": {"bytes": PRISM_PIN[0], "sha256": PRISM_PIN[1]},
                    "actual_drn": {"bytes": DRN_PIN[0], "sha256": DRN_PIN[1]},
                    "actual_author_result": {"bytes": RESULT_PIN[0], "sha256": RESULT_PIN[1]},
                    "unchanged100_parameter_words": {"bytes": WORDS_PIN[0], "sha256": WORDS_PIN[1]}},
            interpretation="Exact rational interpretation of the original PRISM with control33/100, matched to every exported observed policy row. The query target is made absorbing without changing reachability. This is not an assertion that Storm's unpublished in-memory double coefficient words were recovered from its decimal DRN.",
            scope="This public finite-state property only; no real-world safety, private-model generalization, original-model error bound, or durable transaction claim.")
    except BaseException as exc:
        result.update(status="FAILED_WITHOUT_REPLACEMENT_OR_NN_REPLAY",
                      error={"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()})
    result.update(cpu_seconds=time.process_time() - START_CPU, wall_seconds=time.monotonic() - START_WALL,
                  source_sha256=sha(Path(__file__).read_bytes()))
    raw = canonical(result);put(out / "RESULT.json", raw)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["status"] == "EXACT_POLICY_AND_ALL_ACTION_CERTIFICATE_COMPLETE" else 2

if __name__ == "__main__":
    raise SystemExit(main())
