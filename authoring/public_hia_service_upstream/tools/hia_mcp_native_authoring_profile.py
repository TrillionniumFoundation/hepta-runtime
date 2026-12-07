"""Keep MCP controller authoring inside the unchanged native Core profile.

The emitted programs retain every literal case and every event transition.
This is authoring-time structure only; runtime behavior remains in checked HIA.
"""
from __future__ import annotations

import ast
import copy


def _key(node):
    return ast.dump(node, include_attributes=False)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _statements(source):
    return ast.parse(source).body


def compact_text_banks(source):
    """Share sequential scalar writes without changing their order or extent."""
    tree = ast.parse(source)
    original = copy.deepcopy(tree)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    _require(len(functions) == len(tree.body), "expected only named functions")
    _require("literal_word" not in functions and "literal_byte" not in functions,
             "literal helper name already exists")
    expected_put = _statements(
        "def put(w:mutbuf, at:u64, value:u64) -> u64:\n"
        "    word_store(w, at, value)\n"
        "    return 0\n"
    )[0]
    _require("put" in functions and _key(functions["put"]) == _key(expected_put),
             "scalar word writer changed")
    replacements = []
    banks = 0
    for index, function in enumerate(tree.body):
        if not function.name.startswith("text_bank_"):
            continue
        banks += 1
        signature = copy.deepcopy(function)
        signature.body = _statements("return at")
        expected = _statements(
            f"def {function.name}(w:mutbuf, kind:u64, at:u64) -> u64:\n"
            "    return at\n"
        )[0]
        _require(_key(signature) == _key(expected), "literal bank signature changed")
        _require(bool(function.body) and
                 _key(function.body[-1]) == _key(_statements("return at")[0]),
                 "literal bank fallback changed")
        replacements.append((index, copy.deepcopy(function.body)))
        kinds = set()
        for branch in function.body[:-1]:
            _require(isinstance(branch, ast.If) and not branch.orelse,
                     "literal bank branch changed")
            test = branch.test
            _require(isinstance(test, ast.Compare) and
                     isinstance(test.left, ast.Name) and test.left.id == "kind" and
                     len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq) and
                     len(test.comparators) == 1 and
                     isinstance(test.comparators[0], ast.Constant) and
                     type(test.comparators[0].value) is int,
                     "literal bank selector changed")
            kind = test.comparators[0].value
            _require(kind not in kinds, "duplicate literal bank selector")
            kinds.add(kind)
            _require(bool(branch.body), "empty literal bank branch")
            offset = 0
            replacement = _statements("cursor = at")
            for statement in branch.body[:-1]:
                _require(isinstance(statement, ast.Expr) and
                         isinstance(statement.value, ast.Call),
                         "literal bank statement changed")
                call = statement.value
                _require(isinstance(call.func, ast.Name) and
                         call.func.id in ("put", "store") and
                         len(call.args) == 3 and not call.keywords,
                         "literal bank writer changed")
                _require(_key(call.args[0]) == _key(ast.parse("w", mode="eval").body),
                         "literal bank destination changed")
                address = ast.parse("at + " + str(offset), mode="eval").body
                _require(_key(call.args[1]) == _key(address),
                         "literal writes are not consecutive")
                value = call.args[2]
                width = 8 if call.func.id == "put" else 1
                _require(isinstance(value, ast.Constant) and type(value.value) is int and
                         0 <= value.value < (1 << (width * 8)),
                         "literal value is not an admitted scalar")
                helper = "literal_word" if width == 8 else "literal_byte"
                replacement += _statements(
                    f"cursor = {helper}(w, cursor, {value.value})"
                )
                offset += width
            _require(_key(branch.body[-1]) ==
                     _key(_statements("return at + " + str(offset))[0]),
                     "literal return extent changed")
            branch.body = replacement + _statements("return cursor")
    _require(banks > 0, "no literal banks found")
    helpers = _statements(
        "def literal_word(w:mutbuf, at:u64, value:u64) -> u64:\n"
        "    word_store(w, at, value)\n"
        "    return at + 8\n\n"
        "def literal_byte(w:mutbuf, at:u64, value:u64) -> u64:\n"
        "    store(w, at, value)\n"
        "    return at + 1\n"
    )
    tree.body.extend(helpers)
    inverse = copy.deepcopy(tree)
    del inverse.body[-2:]
    for index, body in replacements:
        inverse.body[index].body = body
    _require(_key(inverse) == _key(original),
             "literal transformation changed another AST node")
    return ast.unparse(ast.fix_missing_locations(tree)) + "\n"


def outline_event_cache_start(source):
    """Extract the phase-100 body, preserving its guard and all other nodes."""
    tree = ast.parse(source)
    original = copy.deepcopy(tree)
    _require(bool(tree.body) and isinstance(tree.body[0], ast.FunctionDef) and
             tree.body[0].name == "advance", "event entry changed")
    _require(not any(isinstance(node, ast.FunctionDef) and
                     node.name == "advance_phase100" for node in tree.body),
             "event helper name already exists")
    entry = tree.body[0]
    signature = copy.deepcopy(entry)
    signature.body = _statements("return 0")
    _require(_key(signature) == _key(_statements(
        "def advance(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n"
        "    return 0\n"
    )[0]), "event entry signature changed")
    guard = _key(ast.parse("phase == 100", mode="eval").body)
    matches = [(index, node) for index, node in enumerate(entry.body)
               if isinstance(node, ast.If) and _key(node.test) == guard]
    _require(len(matches) == 1, "event phase-100 guard is not unique")
    index, branch = matches[0]
    _require(not branch.orelse and bool(branch.body) and
             isinstance(branch.body[-1], ast.Return), "event phase body changed")
    entry_locals = {node.id for node in ast.walk(entry)
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    body_locals = {node.id for statement in branch.body for node in ast.walk(statement)
                   if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)}
    body_reads = {node.id for statement in branch.body for node in ast.walk(statement)
                  if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    _require(not (body_reads & (entry_locals - body_locals)),
             "event phase reads a preceding local variable")
    helper = _statements(
        "def advance_phase100(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n"
        "    return 0\n"
    )[0]
    helper.body = copy.deepcopy(branch.body)
    branch.body = _statements("return advance_phase100(s, o, w)")
    tree.body.append(helper)
    inverse = copy.deepcopy(tree)
    inverse.body[0].body[index].body = copy.deepcopy(inverse.body[-1].body)
    inverse.body.pop()
    _require(_key(inverse) == _key(original),
             "event transformation changed another AST node")
    return ast.unparse(ast.fix_missing_locations(tree)) + "\n"
