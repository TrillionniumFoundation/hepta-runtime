"""Exact selected original AST; no missing mcqa stub or function rewrite."""
import ast
import os
import types
from grader_io import check_pin, js, sha

def label(node):
    if isinstance(node, ast.Import) and len(node.names) == 1:
        return "import:" + node.names[0].name
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return "assign:" + node.targets[0].id
    if isinstance(node, ast.FunctionDef):
        return "function:" + node.name
    return None

def projected(source_pin, spec, name, extra=None):
    raw = check_pin(source_pin)
    if len(raw) != spec["bytes"] or sha(raw) != spec["sha256"]:
        raise RuntimeError("AUTHOR_SOURCE")
    text = raw.decode("utf-8")
    tree = ast.parse(text, filename=source_pin["path"])
    selected = {x["label"]: x for x in spec["nodes"]}
    nodes, labels = [], []
    for node in tree.body:
        key = label(node)
        if key not in selected:
            continue
        if key in labels:
            raise RuntimeError("DUPLICATE_NODE")
        rec = selected[key]
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        segment = ("\n".join(text.splitlines()[first - 1:node.end_lineno]) + "\n").encode()
        semantic = ast.dump(node, annotate_fields=True, include_attributes=False).encode()
        if (sha(semantic) != rec["ast_sha256"] or sha(segment) != rec["exact_source_sha256"]
                or len(segment) != rec["exact_source_bytes"]
                or node.lineno != rec["lineno"] or node.end_lineno != rec["end_lineno"]
                or first != rec["decorator_first_lineno"]):
            raise RuntimeError("SELECTED_NODE_CHANGED: " + key)
        nodes.append(node)
        labels.append(key)
    if labels != [x["label"] for x in spec["nodes"]]:
        raise RuntimeError("SELECTED_NODE_ORDER")
    module = types.ModuleType(name)
    module.__file__ = source_pin["path"]
    if extra:
        module.__dict__.update(extra)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), source_pin["path"], "exec"), module.__dict__)
    return module, {"source_sha256": spec["sha256"], "nodes": labels, "body_or_decorator_rewrites": 0}

def load(protocol):
    spec = js(protocol["projection_pin"])
    if spec["body_and_decorator_transformations"] != 0:
        raise RuntimeError("TRANSFORMED_PROJECTION")
    os.environ["MATHVERIFY_PKGS"] = protocol["private_target"]
    q, qr = projected(protocol["author_mathqa_pin"], spec["sources"]["mathqa.py"], "pinned_author_mathqa_core")
    e, er = projected(protocol["author_evaluate_pin"], spec["sources"]["evaluate.py"], "pinned_author_evaluate_grading", {"Q": q})
    if hasattr(q, "loop_signals") or hasattr(q, "mcqa_loop_signals"):
        raise RuntimeError("MCQA_NOT_AVAILABLE_MUST_NOT_BE_STUBBED")
    return q, e, {"mathqa": qr, "evaluate": er, "scope": "selected original grading nodes, not full author package"}

