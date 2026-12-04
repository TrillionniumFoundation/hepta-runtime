"""Bind an explicit reader helper to the current admitted whole Owner source.

Copyright (c) 2026 Muvon Un Limited.
This is an integration candidate, with no CLI or gate execution. The current
Runtime commit is supplied by the already admitted workflow input. A future
source relation must include this file and the complete implementation closure.
"""
from __future__ import annotations

import ast
import types
from pathlib import Path

import gate_contract as contract

HELPER_PATH = ".github/scripts/hia_native_reader_pair.py"
PROFILE_PATH = ".github/scripts/hia_native_reader_pair_profile.py"
PLAN_PATH = ".github/scripts/hia_native_reader_pair_plan.json"
HELPER_PIN = {
    "bytes": 64081,
    "sha256": "699e5e5f3d179e199a9189e9b4e4ddf16d2606dcd43e19307912f9393c4bdd25",
    "git_blob": "b555432dd472c77e385b5acd8cad28bc50cee978",
}
PROFILE_GIT = "22a823122a8cb0589d624fa3ee82ae235cf62349"
PROFILE_BYTES = 10657
PLAN_GIT = "fe70609007ce198d24ba023a87e72f9f96fb04d8"
PLAN_BYTES = 267296
OLD_OWNER = b'OWNER_GIT = "921f73913d8682f033e16c64faf5b6943b3b0c65"\nOWNER_BYTES = 73634\n'


def require(value, message):
    contract.require(value, message)


def changed_once(raw, before, after):
    require(raw.count(before) == 1, "one complete explicit source boundary is required")
    result = raw.replace(before, after, 1)
    require(result.count(after) == 1 and result.replace(after, before, 1) == raw,
            "complete explicit source inverse differs")
    return result


def owner_helper_source(helper_raw, owner_raw, owner_pin):
    """Only the two whole-file Owner constants may change in the fixed helper."""
    require(contract.pin(helper_raw) == HELPER_PIN,
            "the fixed reader implementation differs from its reviewed source")
    require(contract.pin(owner_raw) == owner_pin,
            "the actual complete Owner bytes differ from admitted Git authority")
    segments = contract.owner_segments(owner_raw)
    selected = ('OWNER_GIT = "' + owner_pin["git_blob"] + '"\n'
                + 'OWNER_BYTES = ' + str(owner_pin["bytes"]) + '\n').encode()
    result = changed_once(helper_raw, OLD_OWNER, selected)
    before_tree, after_tree = ast.parse(helper_raw), ast.parse(result)
    changed = []
    require(len(before_tree.body) == len(after_tree.body), "helper source cardinality differs")
    for before, after in zip(before_tree.body, after_tree.body):
        if ast.dump(before, include_attributes=True) == ast.dump(after, include_attributes=True):
            continue
        require(isinstance(before, ast.Assign) and isinstance(after, ast.Assign)
                and len(before.targets) == len(after.targets) == 1
                and isinstance(before.targets[0], ast.Name)
                and isinstance(after.targets[0], ast.Name)
                and before.targets[0].id == after.targets[0].id
                and before.targets[0].id in ("OWNER_GIT", "OWNER_BYTES"),
                "an executable reader statement changed during Owner binding")
        changed.append(before.targets[0].id)
    # A currently admitted file identical to the original requires no changes.
    require(set(changed) <= {"OWNER_GIT", "OWNER_BYTES"}, "unknown Owner source edit")
    return result, {
        "original_helper": contract.pin(helper_raw), "selected_helper": contract.pin(result),
        "original_owner_boundary": OLD_OWNER.decode(), "selected_owner_boundary": selected.decode(),
        "whole_forward_inverse_equal": True, "changed_identity_constants": changed,
        "original_owner_segments": segments, "actual_owner": owner_pin,
        "original_methods_changed": False, "reader_statements_changed": False,
    }


def held_module(directory, leaf, raw, name, initial=None):
    """Compile exactly the complete bytes durably saved and reopened by dirfd."""
    directory.save(leaf, raw)
    actual = directory.read(leaf, limit=len(raw))
    require(actual == raw, "complete selected implementation readback differs")
    module = types.ModuleType(name)
    module.__file__ = str(directory.path / leaf)
    if initial:
        require(not set(initial) & set(module.__dict__), "selected module namespace collision")
        module.__dict__.update(initial)
    exec(compile(actual, module.__file__, "exec", dont_inherit=True, optimize=0), module.__dict__)
    directory.verify()
    return module


class AdmittedOwner:
    """Keep actual Git, source and compiled-method identities through the stage.

    No current pin is guessed from R8 or embedded in a self-referential map.
    The helper still compares every actual method code, including its filename,
    first line and line table, against compilation of the entire admitted file.
    """
    def __init__(self, authority, preparation, directory):
        require(type(authority) is contract.GitAuthority,
                "the independently admitted complete Git authority is required")
        required = {contract.OWNER_PATH, HELPER_PATH, PROFILE_PATH, PLAN_PATH}
        require(required <= set(authority.names), "whole explicit reader closure is incomplete")
        authority.verify()
        self.authority, self.preparation, self.directory = authority, preparation, directory
        self.owner_raw = authority.raws[contract.OWNER_PATH]
        self.owner_pin = contract.pin(self.owner_raw)
        require(Path(preparation.__file__).absolute() == authority.root / contract.OWNER_PATH,
                "actual Owner module is outside the admitted Runtime source")
        row = authority.rows[contract.OWNER_PATH]
        require({key: row[key] for key in self.owner_pin} == self.owner_pin
                and row["git_mode"] == "100644", "complete actual Owner Git leaf differs")
        helper_raw = authority.raws[HELPER_PATH]
        selected_raw, transformation = owner_helper_source(helper_raw, self.owner_raw, self.owner_pin)
        self.helper_raw = selected_raw
        self.readers = held_module(directory, "selected-reader-owner.py", selected_raw,
                                   "_admitted_original_reader_owner")
        self.binding = self.readers.original_owner(preparation.Owner, self.owner_raw)
        require(self.binding["source"] == self.owner_pin and self.binding["all_method_code_equal"],
                "actual compiled original Owner is not the admitted whole source")
        profile_raw = authority.raws[PROFILE_PATH]
        require(len(profile_raw) == PROFILE_BYTES
                and contract.pin(profile_raw)["git_blob"] == PROFILE_GIT,
                "the complete reviewed dispatcher hook differs")
        selected_profile = changed_once(
            profile_raw, b"import parallel_reader as readers\n", b"readers = _admitted_readers\n")
        self.profile_raw = selected_profile
        self.profile = held_module(directory, "selected-reader-profile.py", selected_profile,
                                    "_admitted_original_reader_profile",
                                    {"_admitted_readers": self.readers})
        self.plan_raw = authority.raws[PLAN_PATH]
        require(len(self.plan_raw) == PLAN_BYTES
                and contract.pin(self.plan_raw)["git_blob"] == PLAN_GIT,
                "all 144 original statements and the fixed dependency plan are required")
        self.receipt = {
            "schema": "hepta.runtime.admitted-whole-owner-reader-successor.v1",
            "runtime_commit": authority.commit, "runtime_tree": authority.tree,
            "original_owner_path": contract.OWNER_PATH, "original_owner_git_leaf": row,
            "owner_binding": self.binding, "helper_transformation": transformation,
            "profile_before": contract.pin(profile_raw), "profile_after": contract.pin(selected_profile),
            "profile_change": "one import replaced by the explicitly supplied selected reader module",
            "plan": contract.pin(self.plan_raw), "source_paths": list(authority.names),
            "qualified_gate_claimed": False,
        }
        directory.save("admitted-owner-source.json", contract.encoded(self.receipt))
        self.verify()

    def verify(self):
        self.authority.verify()
        require(self.directory.read("selected-reader-owner.py", limit=len(self.helper_raw))
                == self.helper_raw and self.directory.read("selected-reader-profile.py",
                limit=len(self.profile_raw)) == self.profile_raw,
                "actual selected complete implementation changed")
        require(contract.owner_segments(self.owner_raw)
                == self.receipt["helper_transformation"]["original_owner_segments"],
                "the unchanged whole original Owner segments differ")
        require(self.readers.original_owner(self.preparation.Owner, self.owner_raw) == self.binding,
                "actual compiled original Owner changed during the selected stage")
        self.directory.verify()
