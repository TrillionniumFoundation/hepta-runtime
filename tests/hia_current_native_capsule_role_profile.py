"""Read the exact D12 source relation for the protocol-03 receipt validator.

This is source custody only. The published F12 relation is fixed data; its
test-suite hooks are never imported. Six complete source changes are reversed
and replayed with the original admitted byte-relation engine. The resulting
five receipt endpoints still pass through the unchanged D11 receipt relation.
No installed bytes, receipt fields, compiler gates or execution results change.
"""
import ast
import base64
import copy
from hashlib import sha256
import json
import zlib


SOURCE_COMMIT = "5bf4a0d37461a2d773210c5f062296c7b4e4595c"
SOURCE_TREE = "445b5a6f7702717c8282c027f9bffa9a0819d712"
SOURCE_PARENT = "303275a012c880dadc398280acb304a29f2828e5"
PREDECESSOR_COMMIT = "53e240fdf392353b3a0a00956d130c9d9e47dbb2"
PREDECESSOR_TREE = "86289d81e63ee6ea29a78bdd7c98ec48f24b7ec4"
RELATION_SOURCE = "tools/hia_worker_capsule_role_history.py"
ENGINE = "tools/hia_frozen_component_sources.py"
SUPERVISOR = "tools/hia_current_source_generation.py"
PROFILE = "tools/hia_mcp_job_control_v1_profile.py"
AUTHOR = "tools/generate_hia_worker_install_bind.py"
HISTORY = "tests/fixtures/hia_worker_install_receipt_profile_v1.json"
NATIVE = "examples/hia_bootstrap/source_worker_install_bind.hepta"
QUALIFIER = "tools/qualify_hia_worker_install_receipt_v1.py"
RECEIPT_ENDPOINTS = (PROFILE, AUTHOR, HISTORY, NATIVE, QUALIFIER)
RELATION_BYTES = 1501105
RELATION_SHA256 = "8ddc57e31103ab901b8e0d62024b9d006936d4f134ad21b87f53ce6da2d13312"
RELATION_SCOPE = "EXPLICIT_RETAINED_WORKER_AND_COLD_SOURCE_TESTS_ONLY"
RELATION_BASE = "e1c9c8163ac11adaa1bc55f56b50a235bfeb5feb"
RELATION_PRIOR = "9c37f43f8e5ab8b22a5dce92cb64d8a13a490a71ac4fca1e15b2844a6644686a"
RELATION_INNER = "f425d33c7861335ebf32f0e6060798d3bf16191f93fcae83b171d37db12c9505"
BEFORE = {'docs/HIA_SELFHOST_CORE_SUPPORT.json': {'bytes': 372420,
                                         'sha256': 'ee95b5af9266ac555777b7bc96ce26ad168ab7c174a7293db03e7f8a6c8a15e3'},
 'examples/hia_bootstrap/core_edit/nominal_build_adapter.hepta': {'bytes': 287030,
                                                                  'sha256': '9d14f8414beb607a9f13b697d8661b63ff7abe79213a2b83c78114d67d925f59'},
 'examples/hia_bootstrap/release_stage_job_control_v1.hiastd': {'bytes': 92279,
                                                                'sha256': '3c699c0b2a0aad411c9e93c980069bc1243422b19864936d43373896ef2b7c90'},
 'examples/hia_bootstrap/release_stage_sources.tsv': {'bytes': 121225,
                                                      'sha256': '235592798bb9fa5ec1c9883218750f949546e24cc6bbfb17fe724d04e1cf6ecc'},
 'examples/hia_bootstrap/source_core_edit_link.hepta': {'bytes': 356935,
                                                        'sha256': '6b39b24e6f9d8015f11d08545945c33409984e40f065b34389e5209343656e98'},
 'examples/hia_bootstrap/source_filter_member.hepta': {'bytes': 467211,
                                                       'sha256': '2f3e45be14a68843a4159bfe1c7f58e11558b0a8a44be2764d5302abb629d86c'},
 'examples/hia_bootstrap/source_worker_install_bind.hepta': {'bytes': 331008,
                                                             'sha256': 'aa762f8caa1b3d3aca287d788af58cec3f358a77dcce5f84444f6de92cf547e8'},
 'examples/hia_bootstrap/worker_install_entry.hiastd': {'bytes': 8823,
                                                        'sha256': 'f02d4091f01c12d4ed36fda0a13235c5e5dcdac14887b8c5a3d3e8c189ed4ae0'},
 'tests/test_hia_worker_bootstrap_root_profile.py': {'bytes': 7117,
                                                     'sha256': 'c5e10843c1a036fc4b6f46390ba0a129de1d78976104925da8bc045db883f497'},
 'tools/generate_hia_worker_install_bind.py': {'bytes': 36846,
                                               'sha256': 'e0de1775a6d27dede47d17ea483c38584f281716f64c94fb10ced0fc646b4469'},
 'tools/generate_hia_worker_install_recipes.py': {'bytes': 16487,
                                                  'sha256': '2d5ffa7708567df663623247a7f54049aac8b330ae92c03497164a00c71b1fad'},
 'tools/hia_cold_direct_profile_history.py': {'bytes': 6381,
                                              'sha256': '0b61838a40da8aea29ae73045efd8c6b75b6892bd03325535c0c5d5ce7dc93ca'},
 'tools/hia_cold_register_source_history.py': {'bytes': 7249,
                                               'sha256': '15ddaf94aad12eed2a6de783c820d41c4023ad6800284d56382bcfe8670e647f'},
 'tools/hia_core_edit_build_object.S': {'bytes': 60549,
                                        'sha256': '45efed807fd4a88bc4efa72ea5663267f52cab2d3c7ef25447d107c63996a48e'}}
AFTER = {'docs/HIA_SELFHOST_CORE_SUPPORT.json': {'bytes': 372420,
                                         'sha256': 'aa01175edaf1ec7f0166e4aceb63de08b5515064fb6e8e0e5f6e0a73b468cef4'},
 'examples/hia_bootstrap/core_edit/nominal_build_adapter.hepta': {'bytes': 287030,
                                                                  'sha256': '9d14f8414beb607a9f13b697d8661b63ff7abe79213a2b83c78114d67d925f59'},
 'examples/hia_bootstrap/release_stage_job_control_v1.hiastd': {'bytes': 92279,
                                                                'sha256': '3c699c0b2a0aad411c9e93c980069bc1243422b19864936d43373896ef2b7c90'},
 'examples/hia_bootstrap/release_stage_sources.tsv': {'bytes': 121225,
                                                      'sha256': '235592798bb9fa5ec1c9883218750f949546e24cc6bbfb17fe724d04e1cf6ecc'},
 'examples/hia_bootstrap/source_core_edit_link.hepta': {'bytes': 356935,
                                                        'sha256': '6b39b24e6f9d8015f11d08545945c33409984e40f065b34389e5209343656e98'},
 'examples/hia_bootstrap/source_filter_member.hepta': {'bytes': 467211,
                                                       'sha256': '2f3e45be14a68843a4159bfe1c7f58e11558b0a8a44be2764d5302abb629d86c'},
 'examples/hia_bootstrap/source_worker_install_bind.hepta': {'bytes': 330267,
                                                             'sha256': '1e51601e1542bd313cf8851199e6d7289394251e82a8751495bedeb499b9cc8e'},
 'examples/hia_bootstrap/worker_install_entry.hiastd': {'bytes': 52173,
                                                        'sha256': '80c267631456cdc6e7780467bf96b1ac3add4f31f41811a946161851793ebd00'},
 'tests/test_hia_worker_bootstrap_root_profile.py': {'bytes': 7447,
                                                     'sha256': '5195d728e175353983ac078cb893185c297a462b1ea734fae414411929c0a2e4'},
 'tools/generate_hia_worker_install_bind.py': {'bytes': 37787,
                                               'sha256': '8908f59975079ce3176c26b4096913a70a714172a2802e82d4f4fb04448ee363'},
 'tools/generate_hia_worker_install_recipes.py': {'bytes': 17420,
                                                  'sha256': 'd84a303a64ffbc1f1cf90bbbb38f5aceb8bedd73e794209319edbbf0f7ce1358'},
 'tools/hia_cold_direct_profile_history.py': {'bytes': 6381,
                                              'sha256': '0b61838a40da8aea29ae73045efd8c6b75b6892bd03325535c0c5d5ce7dc93ca'},
 'tools/hia_cold_register_source_history.py': {'bytes': 7249,
                                               'sha256': '15ddaf94aad12eed2a6de783c820d41c4023ad6800284d56382bcfe8670e647f'},
 'tools/hia_core_edit_build_object.S': {'bytes': 60549,
                                        'sha256': '45efed807fd4a88bc4efa72ea5663267f52cab2d3c7ef25447d107c63996a48e'}}
SUPPORT = {'tests/fixtures/hia_worker_bootstrap_root_profile_v1.json': {'bytes': 263207,
                                                              'sha256': 'e72e1463a7831658e76ce63ea627084758d5e586aa81518d713bd848bbeb3b7a'},
 'tests/fixtures/hia_worker_install_receipt_profile_v1.json': {'bytes': 38267,
                                                               'sha256': '757b5eaf1c2a5701d060f08418212de5a9803b57fa7026f6d2a5b535507ed4e7'},
 'tests/test_hia_seed_cold_direct_backend.py': {'bytes': 12044,
                                                'sha256': 'f8e309b5c3738e5fdd69a337f63273d6984af9d59b8675b9b4866dbc1f8825ff'},
 'tests/test_hia_seed_cold_sha_backend.py': {'bytes': 9078,
                                             'sha256': 'f3329082fe757ea13882dfa0fdb58c18809f8feb5539d846e3d7ee1c96454c28'},
 'tests/test_hia_worker_capsule_roles.py': {'bytes': 11021,
                                            'sha256': '2401d9a4b32727a328a1baf4f12019481f52cc3119eff4cc862c0602aec06e43'},
 'tools/hia_frozen_component_sources.py': {'bytes': 15561,
                                           'sha256': '60a30ab07d6c58ef0523531636a3250cc9e75402bffe75a07115012efa5d0774'}}
EXTRA = {
    RELATION_SOURCE: {"bytes": 362144, "sha256": "dd1020f18cf3ac3cc0241c2ccd605bf08dbeca0ce74f3cd14588f994a2b3e817"},
    SUPERVISOR: {"bytes": 295206, "sha256": "30e43fd624636486e44364ca2259ef1bf1bcaf05daba8dc0cf40c66973bf895d"},
    PROFILE: {"bytes": 20143, "sha256": "ae0f092cf150845e8c189c59864f89b3ac955b81aeb0b039823bc9d1a8b62af0"},
    QUALIFIER: {"bytes": 8514, "sha256": "07726c0f1e7c8a9acddcbb00748bfa24a98fe7505701c90aa41ca9a4630b9fa7"},
}
ENDPOINTS = {**AFTER, **SUPPORT, **EXTRA}
CHANGED = frozenset(name for name in BEFORE if BEFORE[name] != AFTER[name])


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    require(type(raw) is bytes, "capsule-role source must be complete bytes")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate capsule-role source relation field")
        result[key] = value
    return result


def _literal(raw, name):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
             and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
             and node.targets[0].id == name]
    require(len(nodes) == 1, "capsule-role data definition is not unique: " + name)
    value = ast.literal_eval(nodes[0].value)
    require(type(value) is str, "capsule-role relation constant is not a string")
    return value


def _relation(raw):
    require(_literal(raw, "_RELATION_SHA256") == RELATION_SHA256,
            "capsule-role relation declaration differs")
    encoded = _literal(raw, "_RELATION_ZLIB")
    compressed = base64.b64decode(encoded, validate=True)
    decoder = zlib.decompressobj()
    expanded = decoder.decompress(compressed, RELATION_BYTES + 1)
    require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
            and len(expanded) == RELATION_BYTES
            and sha256(expanded).hexdigest() == RELATION_SHA256,
            "complete capsule-role source relation differs")
    value = json.loads(expanded, object_pairs_hook=_pairs)
    require(set(value) == {"schema", "scope", "base", "files", "before", "after",
                           "support", "method_ids", "prior_relation_sha256",
                           "inner_relation_sha256"}
            and value["schema"] == "hepta.hia.worker-capsule-role-source-history.v1"
            and value["scope"] == RELATION_SCOPE and value["base"] == RELATION_BASE
            and value["before"] == BEFORE and value["after"] == AFTER
            and value["support"] == SUPPORT and set(value["files"]) == CHANGED
            and value["prior_relation_sha256"] == RELATION_PRIOR
            and value["inner_relation_sha256"] == RELATION_INNER,
            "capsule-role complete source relation domain differs")
    return value


def _inverse(raw):
    """Execute only the two complete original byte-relation definitions."""
    lines = raw.splitlines(keepends=True)
    parsed = ast.parse(raw)
    definitions = []
    for name in ("history_pin", "history_inverse"):
        nodes = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
                 and node.name == name]
        require(len(nodes) == 1 and not nodes[0].decorator_list,
                "original source inverse definition differs: " + name)
        node = nodes[0]
        definitions.append(b"".join(lines[node.lineno - 1:node.end_lineno]))
    selected = b"from hashlib import sha256\n\n" + b"\n\n".join(definitions) + b"\n"
    namespace = {"__name__": "_hia_capsule_receipt_source_inverse", "__file__": ENGINE}
    exec(compile(selected, ENGINE, "exec", dont_inherit=True), namespace)
    return namespace["history_inverse"], {
        "whole_source": copy.deepcopy(SUPPORT[ENGINE]),
        "complete_definition_names": ["history_pin", "history_inverse"],
        "complete_definitions": [pin(raw) for raw in definitions],
        "selected_buffer": pin(selected),
        "unrelated_module_top_level_executed": False,
    }


def reconstruct(captured):
    """Return original D11 receipt inputs only after the entire D12 tuple binds."""
    require(type(captured) is dict and set(captured) == set(ENDPOINTS)
            and len(ENDPOINTS) == 24 and len(CHANGED) == 6,
            "capsule-role complete source endpoint set differs")
    for name, raw in captured.items():
        require(pin(raw) == ENDPOINTS[name], "capsule-role whole source differs: " + name)
    relation = _relation(captured[RELATION_SOURCE])
    inverse, engine = _inverse(captured[ENGINE])
    previous = {name: captured[name] for name in AFTER}
    for name in CHANGED:
        previous[name] = inverse(captured[name], relation["files"][name], BEFORE[name])
    require({name: pin(raw) for name, raw in previous.items()} == BEFORE,
            "capsule-role inverse did not restore all fourteen F11 source endpoints")
    receipt = {name: previous[name] if name in previous else captured[name]
               for name in RECEIPT_ENDPOINTS}
    return receipt, {
        "schema": "hepta.runtime.native-receipt-capsule-role-source.v1",
        "physical_sources": copy.deepcopy(ENDPOINTS),
        "reconstructed_source_endpoints": copy.deepcopy(BEFORE),
        "reconstructed_receipt_sources": {name: pin(raw) for name, raw in receipt.items()},
        "fixed_relation": {"bytes": RELATION_BYTES, "sha256": RELATION_SHA256,
                           "declared_original_scope": RELATION_SCOPE},
        "inverse_engine": engine,
        "changed_sources": sorted(CHANGED),
        "complete_inverse_and_forward_replay": True,
        "physical_captures_rewritten": False,
        "historical_suite_executed": False,
        "native_execution_qualified_by_this_reader": False,
    }


def compose_proof(retained, relation, dependency):
    require(retained["source_commit"] == PREDECESSOR_COMMIT
            and retained["source_tree"] == PREDECESSOR_TREE
            and retained["exact_author_inverse_and_replay"] is True
            and retained["qualification_executed_by_this_reader"] is False,
            "retained receipt proof is not the exact original D11 domain")
    result = copy.deepcopy(retained)
    result.update(schema="hepta.native-worker-install.protocol03-capsule-role-receipt.v1",
                  source_commit=SOURCE_COMMIT, source_tree=SOURCE_TREE,
                  source_parent=SOURCE_PARENT, sources=copy.deepcopy(ENDPOINTS),
                  current_native_source=copy.deepcopy(AFTER[NATIVE]),
                  capsule_role_directory="worker-capsule-roles-v1",
                  source_relation=copy.deepcopy(relation),
                  reader_dependency=copy.deepcopy(dependency),
                  retained_receipt_proof=copy.deepcopy(retained),
                  qualification_executed_by_this_reader=False,
                  installed_role_directory_qualified_by_this_reader=False,
                  raw_receipt_rewritten=False)
    return result
