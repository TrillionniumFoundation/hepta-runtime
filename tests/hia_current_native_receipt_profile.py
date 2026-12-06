"""Admit the exact native protocol-03 receipt generation without changing bytes.

The original producer and its historical read-only profile stay intact. This
module selects one published source tuple and checks its additive receipt fields
before the original validator checks every unchanged field.
"""
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import subprocess


SOURCE_COMMIT = "f021ba67f1bda1c433359304ae729b5e24da8fad"
SOURCE_TREE = "cd592aa99ff6daa3acefa0aeef162deef0efdc2d"
# Retain D10/D11/D12 exactly; D13 has its own complete Store-module source relation.
PUBLISHED_SOURCE_TREES = {
    SOURCE_COMMIT: SOURCE_TREE,
    "53e240fdf392353b3a0a00956d130c9d9e47dbb2": "86289d81e63ee6ea29a78bdd7c98ec48f24b7ec4",
    "5bf4a0d37461a2d773210c5f062296c7b4e4595c": "445b5a6f7702717c8282c027f9bffa9a0819d712",
    "527263f6427c0f510907bc140ebc3c776e659262": "679762576022189293b2306355ac478c456c65cb",
}
GENERATION = "hepta.native-worker-install.protocol03-complete-receipt.v1"
PROFILE = "tools/hia_mcp_job_control_v1_profile.py"
AUTHOR = "tools/generate_hia_worker_install_bind.py"
HISTORY = "tests/fixtures/hia_worker_install_receipt_profile_v1.json"
NATIVE = "examples/hia_bootstrap/source_worker_install_bind.hepta"
QUALIFIER = "tools/qualify_hia_worker_install_receipt_v1.py"
ENDPOINTS = {
    PROFILE: {"bytes": 20143, "sha256": "ae0f092cf150845e8c189c59864f89b3ac955b81aeb0b039823bc9d1a8b62af0"},
    AUTHOR: {"bytes": 36846, "sha256": "e0de1775a6d27dede47d17ea483c38584f281716f64c94fb10ced0fc646b4469"},
    HISTORY: {"bytes": 38267, "sha256": "757b5eaf1c2a5701d060f08418212de5a9803b57fa7026f6d2a5b535507ed4e7"},
    NATIVE: {"bytes": 331008, "sha256": "aa762f8caa1b3d3aca287d788af58cec3f358a77dcce5f84444f6de92cf547e8"},
    QUALIFIER: {"bytes": 8514, "sha256": "07726c0f1e7c8a9acddcbb00748bfa24a98fe7505701c90aa41ca9a4630b9fa7"},
}
OLD_AUTHOR = {"bytes": 36438, "sha256": "5485a3eabaab7309a13bb66037e3de4674b13d303a3982bc6329907feba22a34"}
OLD_NATIVE = {"bytes": 330233, "sha256": "4e8bd6fd4662b086b21b18b38c4c99d4b308d0d8245fb96a44eadb53329db7ff"}
HISTORICAL_COMMIT = "777c3fda9d31d0eda7b200aa00b3426da322af63"
FIELDS = {"schema": "hepta.hia.native-worker-install.v1", "installed": True, "source_attested": True}
OLD_FRAGMENT = b"        prefix=('{' if first else ', ')+json.dumps(key)+': '\n"
NEW_FRAGMENT = b"""        # The complete result is emitted only after the installation owner's
        # final source audit, publication, and directory fsync have succeeded.
        # Keep the original path/digest fields and the historical source profiles.
        start = ('{"schema": "hepta.hia.native-worker-install.v1", "installed": true, "source_attested": true, '
                 if selected.number == "03" else "{")
        prefix=(start if first else ', ')+json.dumps(key)+': '
"""


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def project_original_fields(value):
    """Validate the new fields, then expose only old fields to the old validator."""
    require(type(value) is dict, "native receipt is not an object")
    for key, wanted in FIELDS.items():
        require(key in value and type(value[key]) is type(wanted) and value[key] == wanted,
                "native protocol-03 success field differs: " + key)
    return {key: item for key, item in value.items() if key not in FIELDS}


_CAPSULE_ROLE_COMMIT = "5bf4a0d37461a2d773210c5f062296c7b4e4595c"
_CAPSULE_ROLE_HELPER = "hia_current_native_capsule_role_profile.py"
_CAPSULE_ROLE_HELPER_PIN = {'bytes': 15643, 'sha256': '2ebdc6d73740e60abbb2f30e5fb408395f8240d08e2ba538dd26053e2f4bf999'}
_STORE_MODULE_COMMIT = "527263f6427c0f510907bc140ebc3c776e659262"
_STORE_MODULE_HELPER = "hia_current_native_store_module_profile.py"
_STORE_MODULE_HELPER_PIN = {'bytes': 19141, 'sha256': 'dc425e39d7f3617498030e17c7addb4aefc37b69e65b15309e4956b393ee5ea5'}


def _capsule_role_module():
    path = Path(__file__).with_name(_CAPSULE_ROLE_HELPER)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "capsule-role reader dependency has a path alias")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and not before.st_mode & 0o111,
            "capsule-role reader dependency mode differs")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and pin(raw) == _CAPSULE_ROLE_HELPER_PIN,
            "capsule-role complete reader dependency differs")
    spec = importlib.util.spec_from_file_location("hia_current_capsule_role_receipt", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def _store_module_module():
    path = Path(__file__).with_name(_STORE_MODULE_HELPER)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "Store-module reader dependency has a path alias")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and not before.st_mode & 0o111,
            "Store-module reader dependency mode differs")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and pin(raw) == _STORE_MODULE_HELPER_PIN,
            "Store-module complete reader dependency differs")
    spec = importlib.util.spec_from_file_location("hia_current_store_module_receipt", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def source_relation(captured, *, commit=SOURCE_COMMIT):
    require(type(commit) is str and commit in PUBLISHED_SOURCE_TREES, "native receipt source commit is not an admitted generation")
    if commit == _STORE_MODULE_COMMIT:
        store = _store_module_module()
        previous, relation = store.reconstruct(captured)
        retained = source_relation(previous, commit=store.PREDECESSOR_COMMIT)
        return store.compose_proof(retained, relation,
            {"path": _STORE_MODULE_HELPER, **_STORE_MODULE_HELPER_PIN})
    if commit == _CAPSULE_ROLE_COMMIT:
        capsule = _capsule_role_module()
        previous, relation = capsule.reconstruct(captured)
        retained = source_relation(previous, commit=capsule.PREDECESSOR_COMMIT)
        return capsule.compose_proof(retained, relation,
            {"path": _CAPSULE_ROLE_HELPER, **_CAPSULE_ROLE_HELPER_PIN})
    selected_tree = PUBLISHED_SOURCE_TREES[commit]
    require(set(captured) == set(ENDPOINTS), "native receipt source endpoint set differs")
    for name, raw in captured.items():
        require(type(raw) is bytes and pin(raw) == ENDPOINTS[name],
                "native receipt whole source endpoint differs: " + name)
    history = json.loads(captured[HISTORY])
    require(history["schema"] == "hepta.hia.worker-install-receipt-profile-history.v1"
            and history["current_protocol"] == "03" and history["retained_protocols"] == ["01", "02"]
            and history["predecessor_commit"] == HISTORICAL_COMMIT,
            "native receipt historical generation differs")
    old = history["original_author"]["text"].encode("utf-8")
    require(pin(old) == OLD_AUTHOR
            and {key: history["original_author"][key] for key in ("bytes", "sha256")} == OLD_AUTHOR
            and history["original_HIA"] == OLD_NATIVE
            and history["current_author"] == ENDPOINTS[AUTHOR]
            and history["current_HIA"] == ENDPOINTS[NATIVE],
            "native receipt historical whole source relation differs")
    current = captured[AUTHOR]
    require(old.count(OLD_FRAGMENT) == 1 and current.count(NEW_FRAGMENT) == 1
            and current == old.replace(OLD_FRAGMENT, NEW_FRAGMENT)
            and old == current.replace(NEW_FRAGMENT, OLD_FRAGMENT),
            "native receipt author change is not the exact reversible protocol-03 prefix")
    return {"schema": GENERATION, "source_commit": commit, "source_tree": selected_tree,
            "sources": copy.deepcopy(ENDPOINTS), "original_author": OLD_AUTHOR,
            "original_native": OLD_NATIVE, "retained_protocols": ["01", "02"],
            "exact_author_inverse_and_replay": True,
            "native_added_fields": copy.deepcopy(FIELDS),
            "current_native_source": ENDPOINTS[NATIVE],
            "original_native_qualifier": ENDPOINTS[QUALIFIER],
            "qualification_executed_by_this_reader": False,
            "raw_receipt_rewritten": False}


class NativeReceiptProfile:
    """An explicit adapter around the complete admitted historical validator."""

    def __init__(self, module, proof, recheck):
        self.proof = copy.deepcopy(proof)
        self._original = module.validate_worker_install_record
        self._recheck = recheck

    def validate_worker_install_record(self, value, **kwargs):
        projected = project_original_fields(value)
        self._original(projected, **kwargs)
        # Callers keep the complete real native result, never the projection.
        return value

    def recheck(self):
        self._recheck()


def selected(module):
    value = getattr(module, "_native_receipt_profile", None)
    require(value is None or type(value) is NativeReceiptProfile,
            "native receipt profile was replaced")
    return value


def proof(module):
    value = selected(module)
    return None if value is None else copy.deepcopy(value.proof)


def recheck(module):
    value = selected(module)
    if value is not None:
        value.recheck()


def admit_profile(module, *, public, source, commit, git_reader):
    """Retain the original default; select the new domain by complete Git input."""
    if type(commit) is not str or commit not in PUBLISHED_SOURCE_TREES:
        return module
    source = Path(source)
    require(source.is_absolute() and source.resolve(strict=True) == source,
            "native receipt source root is not canonical")
    store = _store_module_module() if commit == _STORE_MODULE_COMMIT else None
    capsule = _capsule_role_module() if commit in (_CAPSULE_ROLE_COMMIT, _STORE_MODULE_COMMIT) else None
    endpoints = store.ENDPOINTS if store is not None else (ENDPOINTS if capsule is None else capsule.ENDPOINTS)
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                   "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}
    def capture():
        tree = subprocess.check_output(
            ["/usr/bin/git", "--no-replace-objects", "-C", str(source), "rev-parse", commit + "^{tree}"],
            env=environment, timeout=30).decode().strip()
        require(tree == PUBLISHED_SOURCE_TREES[commit], "native receipt selected source tree differs")
        captured = {}
        for name in endpoints:
            raw = git_reader(public, source, commit, name)
            mode = (source / name).lstat().st_mode
            require(stat.S_ISREG(mode) and not (mode & 0o111),
                    "native receipt source executable mode differs: " + name)
            captured[name] = raw
        return captured
    captured = capture()
    declared = source_relation(captured, commit=commit)
    def unchanged():
        if store is not None:
            _store_module_module()
        if capsule is not None:
            _capsule_role_module()
        require(capture() == captured, "native receipt source changed after admission")
    adapter = NativeReceiptProfile(module, declared, unchanged)
    module.validate_worker_install_record = adapter.validate_worker_install_record
    module._native_receipt_profile = adapter
    adapter.recheck()
    return module
