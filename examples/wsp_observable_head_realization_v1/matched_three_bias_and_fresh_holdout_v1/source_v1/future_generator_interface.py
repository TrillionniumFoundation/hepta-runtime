"""Source-only admission/extraction for a future, once-frozen holdout.

No seed is drawn here; no generator is called at import. The real owner must
freeze three model identities and the full prior-exposure inventory before its
one entropy receipt, and must preserve a unique attempt on any failure.
"""
import ast
import hashlib
import json

SOURCE_SHA256 = "841aad7bf946dd5485760b1883df2ffb6d3a081e56dff9958584f4e23166c484"
SOURCE_BYTES = 17734
NAMES = ("schedule_signature", "generate_schedules")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def extract_generator(original_source_bytes, bound_history_reader):
    need(type(original_source_bytes) is bytes and len(original_source_bytes) == SOURCE_BYTES
         and hashlib.sha256(original_source_bytes).hexdigest() == SOURCE_SHA256,
         "complete original generator source byte identity")
    tree = ast.parse(original_source_bytes.decode("utf-8"), filename="pinned_original_holdout.py")
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in NAMES]
    need(tuple(node.name for node in nodes) == NAMES, "exact two original definitions in source order")
    need(all(not node.decorator_list and not node.args.defaults
             and all(x is None for x in node.args.kw_defaults) for node in nodes),
         "definition-only extraction without default/decorator execution")
    scope = {"json": json, "read_gzip": bound_history_reader}
    code = compile(ast.Module(body=nodes, type_ignores=[]), "pinned_original_holdout.py", "exec")
    exec(code, scope)
    return {name: scope[name] for name in NAMES}


def require_ready_contract(protocol, model_freeze, entropy_receipt, exposure_receipt):
    """Typed preconditions only; the future owner proves file/hash ordering."""
    need(protocol["generator"]["seed"] is not None, "not ready: seed deliberately absent at proposal")
    need(type(protocol["generator"]["seed"]) is int
         and 0 <= protocol["generator"]["seed"] < (1 << 128), "one recorded unsigned128 seed")
    need(set(model_freeze["models"]) == {"A", "B4", "PG3"}, "exact three frozen model labels")
    for model in model_freeze["models"].values():
        for field in ("canonical_sha256", "gzip_sha256"):
            s = model[field]
            need(type(s) is str and len(s) == 64
                 and all(c in "0123456789abcdef" for c in s), "complete model byte pins")
    need(model_freeze["holdout_generated"] is False and model_freeze["holdout_evaluated"] is False,
         "model freeze recorded before any holdout work")
    need(entropy_receipt["seed"] == protocol["generator"]["seed"]
         and entropy_receipt["draw_calls"] == 1
         and entropy_receipt["model_freeze_sha256"] == model_freeze["file_sha256"],
         "one entropy draw binds exact prior model freeze")
    need(exposure_receipt["all_declared_files_verified"] is True
         and exposure_receipt["inventory_complete_for_declared_scope"] is True
         and entropy_receipt["exposure_receipt_sha256"] == exposure_receipt["file_sha256"],
         "complete bound history precedes seed; no guessed coverage")


def call_once_after_owner_admission(functions, legacy_schedule_protocol, ctx,
                                    original_train, all_prior_exposed_rows, audit):
    """This function is not called by this proposal; original duplicate failure is preserved."""
    need(set(functions) == set(NAMES), "pinned original function closure")
    d = legacy_schedule_protocol["schedule"]
    need(d["worlds_per_split"] == 16 and d["ood_seed_offset"] == 1000000
         and type(d["seed"]) is int and 0 <= d["seed"] < (1 << 128), "frozen future32 schedule")
    return functions["generate_schedules"](legacy_schedule_protocol, ctx, original_train,
                                          all_prior_exposed_rows, audit)
