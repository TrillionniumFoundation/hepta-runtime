"""Exact-source Actor loader with original hidden and true prebias AST aliases.

This module does not import NumPy or execute any Actor at import time.
The tap aliases the very ndarray supplied to the original w2 matmul.
"""
import ast
import copy
import hashlib
import os
import stat
from pathlib import Path

PINS = {
    "joint_deploy.py": (4445, "c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26"),
    "joint_task.py": (12845, "51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5"),
    "legacy_task.py": (12163, "d8e88364932bb344e4df811f40163550e9c198b8e34778b5664c72367f4bde06"),
}
TAP_NAME = "_wsp_capture_hidden"
TAP_KEY = "_wsp_hidden"
PREBIAS_NAME = "_wsp_capture_prebias"
PREBIAS_KEY = "_wsp_prebias"
EXPECTED_OUT = 'out = n["w2"] @ np.tanh(n["w1"] @ np.r_[pub, mass, bank]+n["b1"])+n["b2"]'

def need(ok, message):
    if not ok:
        raise ValueError(message)

def _dump(node):
    return ast.dump(node, annotate_fields=True, include_attributes=False)

def _read_source(path, length, expected_sha):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == length, "vendor source extent")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(length + 1)
        after = os.fstat(fd)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(identity(before) == identity(after), "vendor source changed")
        need(len(raw) == length and hashlib.sha256(raw).hexdigest() == expected_sha,
             "vendor source identity")
        return raw.decode("utf-8")
    finally:
        os.close(fd)

def read_sources(directory):
    directory = Path(directory)
    need(directory.is_absolute(), "absolute vendor directory")
    return {name: _read_source(directory / name, *pin) for name, pin in PINS.items()}

def _one_function(tree, name):
    matches = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    need(len(matches) == 1, "unique selected source function")
    node = copy.deepcopy(matches[0])
    need(not node.decorator_list and not node.args.defaults and
         all(x is None for x in node.args.kw_defaults) and node.returns is None,
         "definition-only selected function")
    need(not any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(node)),
         "selected feature function has no imports")
    need(not any(isinstance(n, ast.MatMult) for n in ast.walk(node)),
         "selected public feature functions contain no matmul to rewrite")
    return node

def _prepare_original_hidden_modules(texts):
    """Pure AST work: no definition execution, model, NumPy or source imports."""
    need(set(texts) == set(PINS), "exact three vendor roles")
    for name, text in texts.items():
        raw = text.encode("utf-8")
        need((len(raw), hashlib.sha256(raw).hexdigest()) == PINS[name], "vendor text pin")
    legacy = _one_function(ast.parse(texts["legacy_task.py"]), "public_features")
    joint = _one_function(ast.parse(texts["joint_task.py"]), "public_features")
    source = ast.parse(texts["joint_deploy.py"])
    selected = [copy.deepcopy(n) for n in source.body
                if getattr(n, "name", None) in ("prior_mass", "NumpyPolicy")
                or isinstance(n, ast.Assign)]
    need(len(selected) == 4, "original Actor factory four selected definitions")
    assignment_names = [n.targets[0].id for n in selected if isinstance(n, ast.Assign)
                        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)]
    need(assignment_names == ["SCHEMA", "THRESHOLDS"], "original constants only")
    for n in selected:
        if isinstance(n, ast.Assign):
            ast.literal_eval(n.value)
    original = ast.Module(body=selected, type_ignores=[])
    tapped = copy.deepcopy(original)
    classes = [n for n in tapped.body if isinstance(n, ast.ClassDef) and n.name == "NumpyPolicy"]
    need(len(classes) == 1 and not classes[0].bases and not classes[0].decorator_list,
         "original one base-free Actor")
    methods = [n for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name == "predict"]
    need(len(methods) == 1, "original one predict")
    predict = methods[0]
    need(len(predict.body) == 5, "original five-statement predict")
    need(_dump(predict.body[2]) == _dump(ast.parse(EXPECTED_OUT).body[0]), "exact original out AST")
    need(not any(isinstance(n, ast.Name) and n.id == TAP_NAME for n in ast.walk(original)),
         "reserved tap name absent")
    ret = predict.body[-1]
    need(isinstance(ret, ast.Return) and isinstance(ret.value, ast.Call) and
         isinstance(ret.value.func, ast.Name) and ret.value.func.id == "dict" and
         not ret.value.args and
         [k.arg for k in ret.value.keywords] == ["q", "belief", "mass", "bank", "logit"],
         "original return order")
    original_h = predict.body[2].value.left.right
    predict.body[2].value.left.right = ast.NamedExpr(
        target=ast.Name(id=TAP_NAME, ctx=ast.Store()), value=original_h)
    ret.value.keywords.append(ast.keyword(arg=TAP_KEY, value=ast.Name(id=TAP_NAME, ctx=ast.Load())))
    ast.fix_missing_locations(tapped)
    # Mechanically remove only the two instrumentation nodes and recover the original AST.
    recovered = copy.deepcopy(tapped)
    rec_class = next(n for n in recovered.body if isinstance(n, ast.ClassDef))
    rec_predict = next(n for n in rec_class.body
                       if isinstance(n, ast.FunctionDef) and n.name == "predict")
    captured = rec_predict.body[2].value.left.right
    need(isinstance(captured, ast.NamedExpr), "one hidden alias")
    rec_predict.body[2].value.left.right = captured.value
    del rec_predict.body[-1].value.keywords[-1]
    need(_dump(recovered) == _dump(original), "tap removal reproduces original selected AST")
    modules = (ast.Module(body=[legacy], type_ignores=[]),
               ast.Module(body=[joint], type_ignores=[]), tapped)
    report = {
        "vendor_files": {k: {"bytes": v[0], "sha256": v[1]} for k, v in PINS.items()},
        "selected_AST_sha256": [hashlib.sha256(_dump(x).encode()).hexdigest() for x in modules],
        "original_Actor_AST_sha256": hashlib.sha256(_dump(original).encode()).hexdigest(),
        "exact_inverse_AST_identity": True,
        "separate_represent_or_hidden_call": False,
        "original_numpy_matmul_and_bias_order_preserved": True,
        "extra_return_keyword_evaluated_after_original_fields": True,
        "old_hidden_word_identity_claim": False,
    }
    return modules, report


def prepare_modules(texts):
    """Retain the old hidden tap exactly, then alias the returned second
    MatMult array. Removing ONLY the new alias and return keyword recovers
    the already audited original hidden-tap AST byte-for-byte as an AST.
    """
    modules, old_report = _prepare_original_hidden_modules(texts)
    old_actor = modules[2]
    need(not any(isinstance(n, ast.Name) and n.id == PREBIAS_NAME
                 for n in ast.walk(old_actor)), "reserved prebias alias absent")
    tapped = copy.deepcopy(old_actor)
    cls = next(n for n in tapped.body if isinstance(n, ast.ClassDef))
    predict = next(n for n in cls.body
                   if isinstance(n, ast.FunctionDef) and n.name == "predict")
    outer = predict.body[2].value
    need(isinstance(outer, ast.BinOp) and isinstance(outer.op, ast.Add)
         and isinstance(outer.left, ast.BinOp) and isinstance(outer.left.op, ast.MatMult),
         "original separately added second MatMult")
    need([k.arg for k in predict.body[-1].value.keywords] ==
         ["q", "belief", "mass", "bank", "logit", TAP_KEY],
         "old hidden-tap return order unchanged")
    original_matmul = outer.left
    outer.left = ast.NamedExpr(target=ast.Name(id=PREBIAS_NAME, ctx=ast.Store()),
                              value=original_matmul)
    predict.body[-1].value.keywords.append(
        ast.keyword(arg=PREBIAS_KEY, value=ast.Name(id=PREBIAS_NAME, ctx=ast.Load())))
    ast.fix_missing_locations(tapped)
    recovered = copy.deepcopy(tapped)
    rec_cls = next(n for n in recovered.body if isinstance(n, ast.ClassDef))
    rec_predict = next(n for n in rec_cls.body
                       if isinstance(n, ast.FunctionDef) and n.name == "predict")
    alias = rec_predict.body[2].value.left
    need(isinstance(alias, ast.NamedExpr) and
         isinstance(alias.value, ast.BinOp) and isinstance(alias.value.op, ast.MatMult),
         "one true returned MatMult alias")
    rec_predict.body[2].value.left = alias.value
    need(rec_predict.body[-1].value.keywords[-1].arg == PREBIAS_KEY,
         "one final new return field")
    del rec_predict.body[-1].value.keywords[-1]
    need(_dump(recovered) == _dump(old_actor), "exact inverse to original hidden-tap AST")
    result_modules = (modules[0], modules[1], tapped)
    report = dict(old_report)
    report["old_hidden_tap_report"] = old_report
    report["selected_AST_sha256"] = [
        hashlib.sha256(_dump(x).encode()).hexdigest() for x in result_modules]
    report["exact_inverse_to_old_hidden_tap_AST"] = True
    report["prebias_alias_is_original_second_MatMult_result"] = True
    report["extra_MatMult_nodes"] = 0
    report["q_minus_b_or_exact_dot_substitution"] = False
    report["all_bias_Actor_invariance_claimed"] = False
    return result_modules, report

def make_actor(np, directory):
    """Called only by a separately authorized capture run after all input admission."""
    modules, report = prepare_modules(read_sources(directory))
    legacy_ns = {"np": np}
    exec(compile(modules[0], "<pinned legacy public_features>", "exec"), legacy_ns)
    joint_ns = {"np": np, "legacy_public_features": legacy_ns["public_features"]}
    exec(compile(modules[1], "<pinned joint public_features>", "exec"), joint_ns)
    actor_ns = {"np": np, "public_features": joint_ns["public_features"]}
    exec(compile(modules[2], "<pinned original Actor with hidden and prebias aliases>", "exec"), actor_ns)
    return actor_ns["NumpyPolicy"], report
