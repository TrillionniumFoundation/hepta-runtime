# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit composite-origin admission, with original numerical helpers intact."""
from pathlib import Path
import re
from original import shadow_contract as O
import composite_common as P
import composite_v5_provenance as N

HERE = Path(__file__).resolve().parent
PROTOCOL_SHA = "a45a852c12248a717ab9f4ae5e912f2b72e35e8c5e16da711a23fe99386981af"
ORIGINAL_SOURCE_MANIFEST_SHA = "641e74fbe18e3150c9725d79846e132663cd7329518b3aa237a14122dc6b617d"
ORIGINAL_SOURCE_FILES = O.strict_json((HERE / "ORIGINAL_SOURCE_FILES.json").read_bytes())
OWN_FILES = tuple("original/" + name for name in O.OWN_FILES) + (
    "CONTINUATION_ORIGIN_PROTOCOL_ZH.md", "ORIGINAL_SOURCE_FILES.json",
    "composite_common.py", "composite_v5_provenance.py", "continuation_shadow_contract.py",
    "run_continuation_shadow.py", "freeze_continuation_shadow.py",
    "RUNNER_DIFF.patch", "INPUTS_TEMPLATE.json", "README_ZH.md",
)
# Explicit reuse, not mutation of the old module or its failed-origin validator.
ContractError = O.ContractError
need, digest, strict_json, json_bytes = O.need, O.digest, O.strict_json, O.json_bytes
create, sha_string, read_asset = O.create, O.sha_string, O.read_asset
load_fields, saved_rows = O.load_fields, O.saved_rows
exact_readout, make_law = O.exact_readout, O.make_law
REPRESENTATIONS, FAMILIES, ARRAYS = O.REPRESENTATIONS, O.FAMILIES, O.ARRAYS
MAX_FILE, RULE_SHA, FRESH_PROTOCOL_SHA = O.MAX_FILE, O.RULE_SHA, O.FRESH_PROTOCOL_SHA

def source_identity():
    need(digest((HERE / "ORIGINAL_SOURCE_FILES.json").read_bytes()) == ORIGINAL_SOURCE_MANIFEST_SHA,
         "Original nine-file byte inventory changed")
    actual_old = O.source_identity()
    need(actual_old == ORIGINAL_SOURCE_FILES, "An original shadow file was edited")
    result = {name: dict(sha256=digest((HERE / name).read_bytes()),
                         bytes=(HERE / name).stat().st_size) for name in OWN_FILES}
    need(result["CONTINUATION_ORIGIN_PROTOCOL_ZH.md"]["sha256"] == PROTOCOL_SHA,
         "The explicit composite-origin protocol changed")
    return result

def exact_review_bindings(review, assets, roles):
    rows = review.get("bindings")
    need(type(rows) is list and len(rows) == len(roles),
         "Complete independent review role bindings required")
    bound = {}
    for item in rows:
        need(type(item) is dict and set(item) == {"role", "path", "bytes", "sha256"}
             and type(item["role"]) is str and item["role"] not in bound,
             "Independent bindings must have unique exact roles")
        bound[item["role"]] = {k: v for k,v in item.items() if k != "role"}
    need(set(bound) == set(roles)
         and all(bound[role] == assets[role] for role in roles),
         "Independent review must bind every exact path, length and SHA")

def verify_shadow_source_review(raw):
    freeze = strict_json(raw["shadow_source_freeze"])
    review = strict_json(raw["shadow_source_review"])
    need(freeze["schema"] == "hepta.posterior-continuation-shadow.source-freeze.v3"
         and freeze["source_files"] == source_identity()
         and freeze["original_shadow_files"] == ORIGINAL_SOURCE_FILES
         and freeze["protocol_sha256"] == PROTOCOL_SHA
         and freeze["decision_rule_sha256"] == RULE_SHA,
         "The source-only freeze differs from actual source")
    need(review["schema"] == "hepta.posterior-continuation-shadow.source-review.v3"
         and review["review_pass"] is True and review["scientific_rules_unchanged"] is True
         and review["source_freeze_sha256"] == digest(raw["shadow_source_freeze"])
         and review["source_files"] == freeze["source_files"]
         and review["production_adoption_count"] == 0,
         "Independent source review is missing or binds another source")

COMPOSITE_ROLES = set(N.COMPOSITE_ROLES)
NATIVE = strict_json((HERE / "original/NATIVE_REQUIREMENTS.json").read_bytes())
REQUIRED_ROLES = COMPOSITE_ROLES | set(NATIVE) | {
    "composite_review", "shadow_source_freeze", "shadow_source_review",
}
BINARY_ROLES = set(N.BINARY_ROLES)
EVIDENCE_ROLES = tuple(sorted((COMPOSITE_ROLES | set(N.ARCHIVED_EVIDENCE_ROLES)
    | {"composite_review", "shadow_source_freeze", "shadow_source_review"}) - BINARY_ROLES))

def evidence_suffix(role):
    return ".md" if role in ("fresh_protocol", "fresh_predeclared_protocol") else ".json"

def load_inputs(path):
    """Review gates precede every scientific record/archive byte read."""
    manifest_raw = Path(path).read_bytes()
    need(len(manifest_raw) <= 65536, "Small explicit input manifest required")
    manifest = strict_json(manifest_raw)
    need(type(manifest) is dict and set(manifest) == {"schema","run_id","execution_provider","assets"}
         and manifest["schema"] == "hepta.posterior-continuation-shadow.inputs.v3"
         and manifest["execution_provider"] in ("LOCAL_OFFLINE_CPU","ROG_OFFLINE_CPU")
         and type(manifest["run_id"]) is str
         and re.fullmatch("[a-zA-Z0-9_.-]{1,96}", manifest["run_id"]),
         "New isolated shadow execution identity required")
    assets = manifest["assets"]
    need(type(assets) is dict and set(assets) == REQUIRED_ROLES,
         "All and only the explicit composite inputs are required")
    raw = {role:read_asset(assets[role]) for role in ("shadow_source_freeze","shadow_source_review","composite_review")}
    verify_shadow_source_review(raw)
    review = strict_json(raw["composite_review"])
    need(review.get("schema") == "hepta.fresh-validation-composite-admission.bd7197.v3"
         and all(review.get(k) is True for k in ("numeric_admitted","provenance_admitted",
                 "identity_admitted","accounting_admitted","shadow_execution_admitted"))
         and type(review.get("production_adoption_count")) is int
         and review["production_adoption_count"] == 0
         and review.get("quality_adoption_admitted") is False,
         "Independent source/identity/accounting/numerical composite admission required")
    exact_review_bindings(review, assets, COMPOSITE_ROLES)
    for role, (size, sha) in N.FIXED_EXTERNAL.items():
        need(assets[role]["bytes"] == size and assets[role]["sha256"] == sha,
             "Exact preserved external v5 evidence changed")
    for role, expected in NATIVE.items():
        need(assets[role]["bytes"] == expected["bytes"] and assets[role]["sha256"] == expected["sha256"],
             "An originally qualified native asset changed")
    for role in sorted(REQUIRED_ROLES - set(raw)):
        raw[role] = read_asset(assets[role])
    raw, meta = N.materialize_and_validate(raw, review)
    need(type(review.get("task_gates_all_pass")) is bool
         and review["task_gates_all_pass"] is meta["all_original_task_gates"],
         "Independent review omitted or changed original 12 quality gates")
    if not meta["all_original_task_gates"]:
        need(review.get("quality_status") == "rejected",
             "A numerically valid but quality-rejected panel must remain rejected")
    meta["input_manifest_sha256"] = digest(manifest_raw)
    return manifest, raw, meta
