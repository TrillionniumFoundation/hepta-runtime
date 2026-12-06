"""Read the exact D13 Store-module source relation without claiming execution.

All twenty-five current sources bind before four complete-file inverses and two
exact append-prefix inverses recover the unchanged D12 reader input. Only fixed
relation data and the original two byte-inverse functions are evaluated. The
D12/D11 receipt readers still validate their complete retained domains; no
installed role, Store module, receipt bytes or native execution is inferred.
"""
import ast
import base64
import copy
from hashlib import sha256
import json
import zlib


SOURCE_COMMIT = "527263f6427c0f510907bc140ebc3c776e659262"
SOURCE_TREE = "679762576022189293b2306355ac478c456c65cb"
SOURCE_PARENT = "2dd846a689ba495d6599ac79fb3f5ecae204f3e5"
PREDECESSOR_COMMIT = "5bf4a0d37461a2d773210c5f062296c7b4e4595c"
PREDECESSOR_TREE = "445b5a6f7702717c8282c027f9bffa9a0819d712"
RELATION_SOURCE = "tools/hia_worker_capsule_role_history.py"
ENGINE = "tools/hia_frozen_component_sources.py"
SUPERVISOR = "tools/hia_current_source_generation.py"
PLAN = "examples/hia_bootstrap/agent_store/build-plan.json"
NATIVE = "examples/hia_bootstrap/source_worker_install_bind.hepta"
RELATION_BYTES = 272776
RELATION_SHA256 = "0dcafd06fa61e210c28a30d8ef996a92a09dcf5c7c9847f3190adce9707fd256"
RELATION_SCOPE = "EXPLICIT_RETAINED_WORKER_AND_COLD_SOURCE_TESTS_ONLY"
RELATION_BASE = "303275a012c880dadc398280acb304a29f2828e5"
RELATION_PRIOR = "8ddc57e31103ab901b8e0d62024b9d006936d4f134ad21b87f53ce6da2d13312"
BEFORE = {'docs/HIA_SELFHOST_CORE_SUPPORT.json': {'bytes': 372420,
                                         'sha256': 'aa01175edaf1ec7f0166e4aceb63de08b5515064fb6e8e0e5f6e0a73b468cef4'},
 'examples/hia_bootstrap/agent_store/build-plan.json': {'bytes': 27864,
                                                        'sha256': '25ba09ab1c790274bf2a919d47014c7c59041568bcf844240d81c7e8352bc92a'},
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
 'tests/test_hia_worker_capsule_roles.py': {'bytes': 11021,
                                            'sha256': '2401d9a4b32727a328a1baf4f12019481f52cc3119eff4cc862c0602aec06e43'},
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
AFTER = {'docs/HIA_SELFHOST_CORE_SUPPORT.json': {'bytes': 372420,
                                         'sha256': '9816631a533913aad3e3d2acc8d3b18acfd0f0e02b64ec8a733d46c2e652784e'},
 'examples/hia_bootstrap/agent_store/build-plan.json': {'bytes': 27864,
                                                        'sha256': '25ba09ab1c790274bf2a919d47014c7c59041568bcf844240d81c7e8352bc92a'},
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
 'examples/hia_bootstrap/worker_install_entry.hiastd': {'bytes': 53069,
                                                        'sha256': '1dd31dfcfaafb231805ea62fbfe01344eee867b66134f7385d551520826bfb39'},
 'tests/test_hia_worker_bootstrap_root_profile.py': {'bytes': 7447,
                                                     'sha256': '5195d728e175353983ac078cb893185c297a462b1ea734fae414411929c0a2e4'},
 'tests/test_hia_worker_capsule_roles.py': {'bytes': 15749,
                                            'sha256': 'e21b3398dffdbd45d789a86c29c15b80f76e8e0d6c3766aafb40f4572076ea90'},
 'tools/generate_hia_worker_install_bind.py': {'bytes': 37787,
                                               'sha256': '8908f59975079ce3176c26b4096913a70a714172a2802e82d4f4fb04448ee363'},
 'tools/generate_hia_worker_install_recipes.py': {'bytes': 18188,
                                                  'sha256': '9311afbc181c1fddb20ad996f17c07a41e7f6b34d8b1f8e366a3403bb5d14d34'},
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
 'tools/hia_frozen_component_sources.py': {'bytes': 15561,
                                           'sha256': '60a30ab07d6c58ef0523531636a3250cc9e75402bffe75a07115012efa5d0774'}}
EXTRA = {'tools/hia_current_source_generation.py': {'bytes': 296470,
                                            'sha256': 'bdb3298e42ff66487588f98e2ec39232ee91da30931868ef9dd04d61418f0595'},
 'tools/hia_mcp_job_control_v1_profile.py': {'bytes': 20143,
                                             'sha256': 'ae0f092cf150845e8c189c59864f89b3ac955b81aeb0b039823bc9d1a8b62af0'},
 'tools/hia_worker_capsule_role_history.py': {'bytes': 402384,
                                              'sha256': 'b8dcb828a7387e24ac9dd4b1869936b6cf2e690647b2be3b4c210db4c07a05ef'},
 'tools/qualify_hia_worker_install_receipt_v1.py': {'bytes': 8514,
                                                    'sha256': '07726c0f1e7c8a9acddcbb00748bfa24a98fe7505701c90aa41ca9a4630b9fa7'}}
PREDECESSOR_EXTRA = {'tools/hia_current_source_generation.py': {'bytes': 295206,
                                            'sha256': '30e43fd624636486e44364ca2259ef1bf1bcaf05daba8dc0cf40c66973bf895d'},
 'tools/hia_mcp_job_control_v1_profile.py': {'bytes': 20143,
                                             'sha256': 'ae0f092cf150845e8c189c59864f89b3ac955b81aeb0b039823bc9d1a8b62af0'},
 'tools/hia_worker_capsule_role_history.py': {'bytes': 362144,
                                              'sha256': 'dd1020f18cf3ac3cc0241c2ccd605bf08dbeca0ce74f3cd14588f994a2b3e817'},
 'tools/qualify_hia_worker_install_receipt_v1.py': {'bytes': 8514,
                                                    'sha256': '07726c0f1e7c8a9acddcbb00748bfa24a98fe7505701c90aa41ca9a4630b9fa7'}}
METHOD_IDS = ['tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_all_changed_sources_have_complete_exact_preimages',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_all_generated_root_outputs_are_exact',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_all_six_capsules_and_service_lease_select_only_current_protocol',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_member_declaration_preserves_all_204_original_rows',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_original_complete_204_role_class_runs_all_three_methods',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerBootstrapRootProfileSourceTests.test_service_config_successor_keeps_the_legacy_graph',
 'tests.test_hia_worker_bootstrap_root_profile.WorkerInstallReceiptProfileSourceTests.test_complete_original_author_and_all_three_rendered_protocols']
ENDPOINTS = {**AFTER, **SUPPORT, **EXTRA}
PREDECESSOR_ENDPOINTS = {
    **{name: value for name, value in BEFORE.items() if name != PLAN},
    **SUPPORT, **PREDECESSOR_EXTRA,
}
CHANGED = frozenset(name for name in BEFORE if BEFORE[name] != AFTER[name])


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    require(type(raw) is bytes, "Store-module source must be complete bytes")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate Store-module source relation field")
        result[key] = value
    return result


def _literal(raw, name):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
             and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
             and node.targets[0].id == name]
    require(len(nodes) == 1, "Store-module data definition is not unique: " + name)
    value = ast.literal_eval(nodes[0].value)
    require(type(value) is str, "Store-module relation constant is not a string")
    return value


def _relation(raw):
    require(_literal(raw, "_STORE_MODULE_RELATION_SHA256") == RELATION_SHA256,
            "Store-module relation declaration differs")
    encoded = _literal(raw, "_STORE_MODULE_RELATION_ZLIB")
    compressed = base64.b64decode(encoded, validate=True)
    decoder = zlib.decompressobj()
    expanded = decoder.decompress(compressed, RELATION_BYTES + 1)
    require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
            and len(expanded) == RELATION_BYTES
            and sha256(expanded).hexdigest() == RELATION_SHA256,
            "complete Store-module source relation differs")
    value = json.loads(expanded, object_pairs_hook=_pairs)
    require(set(value) == {"schema", "scope", "base", "files", "before", "after",
                           "support", "method_ids", "prior_relation_sha256"}
            and value["schema"] == "hepta.hia.worker-store-module-source-history.v1"
            and value["scope"] == RELATION_SCOPE and value["base"] == RELATION_BASE
            and value["before"] == BEFORE and value["after"] == AFTER
            and value["support"] == SUPPORT and value["method_ids"] == METHOD_IDS
            and set(value["files"]) == CHANGED
            and value["prior_relation_sha256"] == RELATION_PRIOR,
            "Store-module complete source relation domain differs")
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
    namespace = {"__name__": "_hia_store_receipt_source_inverse", "__file__": ENGINE}
    exec(compile(selected, ENGINE, "exec", dont_inherit=True), namespace)
    return namespace["history_inverse"], {
        "whole_source": copy.deepcopy(SUPPORT[ENGINE]),
        "complete_definition_names": ["history_pin", "history_inverse"],
        "complete_definitions": [pin(raw) for raw in definitions],
        "selected_buffer": pin(selected),
        "unrelated_module_top_level_executed": False,
    }


def reconstruct(captured):
    """Restore all D12 reader input only after the entire D13 tuple binds."""
    require(type(captured) is dict and set(captured) == set(ENDPOINTS)
            and len(ENDPOINTS) == 25 and len(CHANGED) == 4,
            "Store-module complete source endpoint set differs")
    for name, raw in captured.items():
        require(pin(raw) == ENDPOINTS[name], "Store-module whole source differs: " + name)
    relation = _relation(captured[RELATION_SOURCE])
    inverse, engine = _inverse(captured[ENGINE])
    previous = {name: captured[name] for name in AFTER}
    for name in CHANGED:
        previous[name] = inverse(captured[name], relation["files"][name], BEFORE[name])
    require({name: pin(raw) for name, raw in previous.items()} == BEFORE,
            "Store-module inverse did not restore all sixteen F12 source endpoints")
    retained = {name: previous[name] if name in previous else captured[name]
                for name in PREDECESSOR_ENDPOINTS}
    prefixes = {}
    for name in (RELATION_SOURCE, SUPERVISOR):
        complete = captured[name]
        prefix = complete[:PREDECESSOR_EXTRA[name]["bytes"]]
        suffix = complete[len(prefix):]
        require(pin(prefix) == PREDECESSOR_EXTRA[name] and suffix
                and prefix + suffix == complete,
                "Store-module append does not retain the complete F12 prefix: " + name)
        retained[name] = prefix
        prefixes[name] = {"current": pin(complete), "retained_prefix": pin(prefix),
                          "exact_suffix": pin(suffix), "complete_forward_replay": True}
    require(len(PREDECESSOR_ENDPOINTS) == 24
            and {name: pin(raw) for name, raw in retained.items()} == PREDECESSOR_ENDPOINTS,
            "Store-module inverse did not restore all twenty-four D12 reader inputs")
    return retained, {
        "schema": "hepta.runtime.native-receipt-store-module-source.v1",
        "physical_sources": copy.deepcopy(ENDPOINTS),
        "reconstructed_source_endpoints": copy.deepcopy(BEFORE),
        "reconstructed_reader_sources": copy.deepcopy(PREDECESSOR_ENDPOINTS),
        "fixed_relation": {"bytes": RELATION_BYTES, "sha256": RELATION_SHA256,
                           "declared_original_scope": RELATION_SCOPE},
        "inverse_engine": engine,
        "changed_sources": sorted(CHANGED),
        "complete_append_prefixes": prefixes,
        "complete_inverse_and_forward_replay": True,
        "physical_captures_rewritten": False,
        "historical_suite_executed": False,
        "native_execution_qualified_by_this_reader": False,
    }


def compose_proof(retained, relation, dependency):
    require(retained["schema"] == "hepta.native-worker-install.protocol03-capsule-role-receipt.v1"
            and retained["source_commit"] == PREDECESSOR_COMMIT
            and retained["source_tree"] == PREDECESSOR_TREE
            and retained["sources"] == PREDECESSOR_ENDPOINTS
            and retained["exact_author_inverse_and_replay"] is True
            and retained["qualification_executed_by_this_reader"] is False,
            "retained receipt proof is not the exact original D12 domain")
    result = copy.deepcopy(retained)
    result.update(schema="hepta.native-worker-install.protocol03-store-module-receipt.v1",
                  source_commit=SOURCE_COMMIT, source_tree=SOURCE_TREE,
                  source_parent=SOURCE_PARENT, sources=copy.deepcopy(ENDPOINTS),
                  current_native_source=copy.deepcopy(AFTER[NATIVE]),
                  source_relation=copy.deepcopy(relation),
                  reader_dependency=copy.deepcopy(dependency),
                  retained_receipt_proof=copy.deepcopy(retained),
                  qualification_executed_by_this_reader=False,
                  installed_role_directory_qualified_by_this_reader=False,
                  installed_store_modules_qualified_by_this_reader=False,
                  raw_receipt_rewritten=False)
    return result
