"""Exact original PublicLifecycle reference source projection.

Only source locations change. All 42 target files, 315 original function
blocks, 140 locked packages and predecessor index bytes remain fixed.
Current product Rust files are separate physical inputs and are not replaced.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path

from public_lifecycle_source_successor import _pin, _read, encoded, require, sha

RELATION = "authoring/public_lifecycle_reference_source_v1/relation.json"
RELATION_SHA = "87da69d7a8b5a75141ce10561a6841e8af2ffa9d00c9359f24c5c53b11823227"
PREDECESSOR_SHA = "bfb6fe733e24e9a0df8765d9a8fbe2431e7a18a9b118d19b898a174ac4345f10"
CURRENT_SHA = "7a23918afb08f841378df16d4ffa9e4ecf3bf0084cf3954fe93aaa6b53cb5799"
AUTHORITY = "758d884b37ff800777d38fbfacd69b6097ecddc0"


def _relation(root):
    raw = _read(root, RELATION)
    require(sha(raw) == RELATION_SHA, "fixed complete public reference relation changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.public-lifecycle.reference-source-projection.v1"
            and value["authority_commit"] == AUTHORITY,
            "complete reference authority changed")
    return value


def required_sources(root):
    relation = _relation(root)
    return {RELATION, relation["predecessor"]["path"],
            relation["current"]["path"], *(row["path"] for row in relation["source_map"])}


def validate(root):
    relation = _relation(root)
    old_raw, new_raw = _pin(root, relation["predecessor"]), _pin(root, relation["current"])
    require(sha(old_raw) == PREDECESSOR_SHA and sha(new_raw) == CURRENT_SHA,
            "complete public reference index changed")
    old, new = json.loads(old_raw), json.loads(new_raw)
    require(encoded(old) == old_raw and encoded(new) == new_raw,
            "complete canonical public reference index changed")
    forward, reverse = {}, {}
    for row in relation["source_map"]:
        require(row["authority_path"] not in forward and row["path"] not in reverse
                and row["path"] == "tests/hia_native/public_lifecycle/original_sources/"
                    + row["authority_path"],
                "public reference source projection is incomplete or aliases another path")
        require(len(row["git_blob"]) == 40, "original reference Git blob identity is missing")
        raw = _pin(root, row)
        import hashlib
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                == row["git_blob"], "original complete reference Git blob differs")
        forward[row["authority_path"]] = row["path"]
        reverse[row["path"]] = row["authority_path"]
    original_names = {row["source"] for row in old["files"].values()}
    original_names.update(row["source"] for row in old["original_blocks"])
    require(set(forward) == original_names, "complete reference source domain changed")
    selected = copy.deepcopy(old)
    for row in (*selected["files"].values(), *selected["original_blocks"]):
        row["source"] = forward[row["source"]]
    require(encoded(selected) == new_raw, "complete reference forward path map differs")
    for row in (*selected["files"].values(), *selected["original_blocks"]):
        row["source"] = reverse[row["source"]]
    require(encoded(selected) == old_raw, "complete reference inverse path map differs")
    require(len(new["files"]) == 42 and len(new["original_blocks"]) == 315
            and new["locked_packages"] == 140,
            "original public reference domain was reduced")
    require(relation["scope"] == {"production_activated": False,
                                  "whole_runtime_replaced": False,
                                  "async_cancellation_qualified": False},
            "reference source projection claims another qualification")
    return {"status": "COMPLETE_ORIGINAL_REFERENCE_SOURCE_PASS",
            "physical_inputs": len(forward), "target_files": 42,
            "original_function_blocks": 315, "locked_packages": 140,
            "predecessor_sha256": PREDECESSOR_SHA, "current_sha256": CURRENT_SHA}
