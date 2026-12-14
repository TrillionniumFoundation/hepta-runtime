#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the explicit current compiler and SSH components as a distinct tuple."""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import stat
import types


HERE = "authoring/current_compiler_master"
BASELINE_PIN = {"bytes": 2178,
                "sha256": "cebf4ba7b81d9370805d523dc29d5d54907e7dc2903dd121ee9a028c8b7e9829"}
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
HELPER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
CONTROLS = ".github/scripts/test_hia_native_prepare.py"
BINDING = "native/runtime_mcp_sources.json"
CI = ".github/workflows/ci.yml"
PROFILE = "public-host-processes-current-v1"
COMPILER_PROFILE = "native/current_hia_compiler_d5e29598.json"
HELPER_RELATION = "authoring/current_public_compiler/service_helper_build_composition.json"
HELPER_RELATION_PIN = {"bytes": 844,
    "sha256": "c743b4580a68d138ee64aae4987bd172a04a562fa6f6801c914f0672b79b3039"}
HELPER_IMAGE_RELATION = "authoring/current_public_compiler/service_helper_image_composition.json"
HELPER_IMAGE_RELATION_PIN = {"bytes": 17161,
    "sha256": "79cda715d206ec10835c93bb9841308414cd3b1355e443d2551bd20abdbc16f1"}
HELPER_IMAGE_PROFILE = "native/current_service_helper_d5e29598.json"
HELPER_IMAGE_PROFILE_PIN = {"bytes": 16439,
    "sha256": "3d8d360ffe7afd3a81d1d0b65fca7e16d871237dbb758fb82d5b2154d63f1fe1"}
HELPER_GRAPH_RELATION = "authoring/current_public_compiler/service_helper_graph_composition.json"
HELPER_GRAPH_RELATION_PIN = {"bytes": 57951,
    "sha256": "8b68dc772a3889b87fa3f2bbe02086d8616d740c802b10f584904c085d50251b"}
OBSERVATION_RELATION = "authoring/public_observation_composition/entry_composition.json"
OBSERVATION_RELATION_PIN = {'bytes': 58242, 'sha256': '6a2d7f709a671d7c426117b03a59df1131a03fc56a80bbfab811b629caa211ad'}
OBSERVATION_DEPENDENCIES = "authoring/public_observation_composition/dependency_completion.json"
OBSERVATION_DEPENDENCIES_PIN = {"bytes": 41546,
    "sha256": "7fd03e63c6f4f80039180d1bc5d5830f159f7bd99477b82c42780d6799dda81d"}
REFERENCE_RELATION = "authoring/current_authority_reference/composition.json"
MIDDLEWARE_RELATION = "authoring/current_authority_middleware/composition.json"
AUTHORITY_RELATION = "authoring/current_authority_profile/graph_composition.json"
AUTHORITY_RELATION_PIN = {'bytes': 18466, 'sha256': 'bfccb512a70d43ee26b17974c2936b7ad18f286a0fc65db5e2c7719687b0f0c1'}
AUTHORITY_PROFILE = "native/current_authority_d5e29598.json"
COMPONENTS = {
    "ssh_master_control": {
        "source": {"bytes": 88222,
                   "sha256": "f8cf967dbe2415c86632f059af0df63b20ed948d0979cb28ff14dc95466f4ea7"}},
    "ssh_original_group": {
        "source": {"bytes": 40433,
                   "sha256": "bccd50475b549c292b3df8b64933c0094a6d727cc3813937b3faa40c1f20809a"}},
    "ssh_master_root": {
        "source": {"bytes": 60871,
                   "sha256": "c971bb08ef8525e04fa1d93f6ab2fb2b55d8549d6cb61364947e43287e10b501"}},
    "ssh_master_wire": {
        "source": {"bytes": 45957,
                   "sha256": "9ed1fb5330a46cfa43c09c3eecbb599831b37042416103c3f6c2616ee2f966fa"}},
    "ssh_master_owner": {
        "source": {"bytes": 141751,
                   "sha256": "45b8078f151cb007354f5a8fc9f9fbb472196d93059cdfa61eb2aa4f3a4b713c"}},
    "ssh_endpoint_setup": {
        "source": {"bytes": 98726,
                   "sha256": "a39968218d1a6f9c4fb038964a4993a90742279584a3c15217c6cfe3ed91edde"}},
    "ssh_passenger_child": {
        "source": {"bytes": 84187,
                   "sha256": "41753256d3c0cebabff1e4acb7fbed306f03be5085f20f1aa6815fee350a3bac"}},
    "ssh_mux_capture_owner": {
        "source": {"bytes": 98008,
                   "sha256": "1921918bcc15b19cb6d89c71e3b028dba5f3c05592c528cab6200c5216684b23"}},
    "ssh_outer_capture_reply": {
        "source": {"bytes": 41327,
                   "sha256": "55029dbdd046fdb1e405e7a9c5fdb3f205e4428f82a9d7cc0efb9a61a9a2dd55"}},
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode=None):
    value = {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if mode is not None:
        value["mode"] = mode
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def source(root, name):
    relative = Path(name)
    assert not relative.is_absolute() and ".." not in relative.parts and relative.as_posix() == name
    path = root / name
    assert not path.is_symlink() and all(not p.is_symlink() for p in path.parents)
    before = path.stat()
    assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644, name
    raw = path.read_bytes()
    after = path.stat()
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                           value.st_mtime_ns, value.st_ctime_ns)
    assert stamp(before) == stamp(after), name
    return raw


def module_at(path):
    module = types.ModuleType("current_compiler_admission_" + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def exact_changes(original, changes):
    current, pairs = original.decode(), []
    for row in changes:
        old, new, count = row["before"], row["after"], row["count"]
        assert current.count(old) == count and count > 0
        if count == 1:
            pairs.append([old, new])
            current = current.replace(old, new, 1)
        else:
            # The original relation accepts one unique context per change.
            # Expand a repeated one-line change into its full adjacent context.
            search_from = 0
            for _ in range(count):
                at = current.index(old, search_from)
                begin, end = current.rfind("\n", 0, at) + 1, at + len(old)
                while current.count(current[begin:end]) != 1:
                    if end < len(current):
                        next_line = current.find("\n", end)
                        end = len(current) if next_line == -1 else next_line + 1
                    elif begin:
                        begin = current.rfind("\n", 0, begin - 1) + 1
                    else:
                        raise ValueError("repeated change has no unique source context")
                prior = current[begin:end]
                assert prior.count(old) == 1
                after = prior.replace(old, new, 1)
                current = current.replace(prior, after, 1)
                pairs.append([prior, after])
                search_from = begin + len(after)
    inverse = current
    for old, new in reversed(pairs):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == original
    return current.encode(), pairs


def prioritize_added_inputs(original):
    """Reorder two complete checks; every accepted input is still read afresh."""
    prior = '''    for name, expected in original["sources"].items():
        selected = prior_path(name, mapping)
        raw, mode = checked(root, selected, expected, modes[name])
        observed[selected] = pin(raw, mode)
'''
    additions = '''    for name, expected in mapping["additions"].items():
        require(set(expected) == {"bytes", "sha256", "git_blob", "mode"},
                "complete added source pin is missing: " + name)
        raw, mode = checked(root, name, expected)
        observed[name] = pin(raw, mode)
'''
    before, after = prior + additions, additions + prior
    text = original.decode()
    assert text.count(prior) == text.count(additions) == text.count(before) == 1
    changed = text.replace(before, after, 1)
    assert changed.count(after) == 1 and changed.replace(after, before, 1).encode() == original
    old_tree, new_tree = ast.parse(text), ast.parse(changed)
    old_function = [node for node in old_tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "inspected"]
    new_function = [node for node in new_tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "inspected"]
    assert len(old_function) == len(new_function) == 1
    old_body, new_body = old_function[0].body, new_function[0].body
    differing = [index for index, (old, new) in enumerate(zip(old_body, new_body, strict=True))
                 if ast.dump(old, include_attributes=False) != ast.dump(new, include_attributes=False)]
    assert len(differing) == 2 and differing[1] == differing[0] + 1
    first, second = differing
    assert all(isinstance(body[index], ast.For) for body in (old_body, new_body)
               for index in differing)
    assert ast.dump(old_body[first], include_attributes=False) == ast.dump(new_body[second], include_attributes=False)
    assert ast.dump(old_body[second], include_attributes=False) == ast.dump(new_body[first], include_attributes=False)
    new_body[first], new_body[second] = new_body[second], new_body[first]
    assert ast.dump(old_tree, include_attributes=False) == ast.dump(new_tree, include_attributes=False)
    return changed.encode(), {
        "schema": "hepta.runtime.public-source-read-order.v1",
        "original_helper": pin(original), "reordered_helper_before_map_selection": pin(changed.encode()),
        "complete_helper_change": {"before": before, "after": after, "count": 1},
        "complete_prior_loop": identity(prior.encode()),
        "complete_additions_loop": identity(additions.encode()),
        "changed_statement_indices": differing,
        "whole_helper_inverse_exact": True, "whole_helper_ast_equal_after_reversing_two_loops": True,
        "each_complete_loop_body_and_checks_unchanged": True,
        "all_accepted_source_bytes_modes_and_terminal_checks_retained": True,
        "source_reads_cached": False, "historical_pass_relabelled": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    baseline_raw = source(root, HERE + "/BASELINE.json")
    assert identity(baseline_raw) == BASELINE_PIN
    baseline = json.loads(baseline_raw)
    retained = {name: source(root, HERE + "/retained/" + name) for name in baseline["files"]}
    assert all(identity(raw) == baseline["files"][name] for name, raw in retained.items())
    mapping = json.loads(retained[MAP])
    old_binding = json.loads(retained[BINDING])
    main_composition = module_at(root / "authoring/main_runtime_composition/compose.py")
    main_dependency_relation = main_composition.dependencies(root)

    # Keep all preceding test bodies and exact source profiles; extend only
    # PublicHiaServiceInputControls' explicit set of admitted complete tuples.
    controls = retained[CONTROLS].decode()
    start = controls.index("class PublicHiaServiceInputControls(")
    end = controls.index("class MigrationTargetInputControls(", start)
    old = controls[start:end]
    extended = old.replace('"public-host-processes-v1"}',
                           '"public-host-processes-v1", "' + PROFILE + '"}')
    assert old.count('"public-host-processes-v1"}') == 6
    equality = 'if self.public_profile == "public-host-processes-v1":'
    membership = 'if self.public_profile in {"public-host-processes-v1", "' + PROFILE + '"}:'
    assert extended.count(equality) == 1
    extended = extended.replace(equality, membership, 1)
    assert extended.replace(membership, equality, 1).replace(
        '"public-host-processes-v1", "' + PROFILE + '"}', '"public-host-processes-v1"}') == old
    controls = controls[:start] + extended + controls[end:]
    assert controls.replace(extended, old, 1).encode() == retained[CONTROLS]
    # Historical migration tests continue to exercise their exact original
    # tuples. Select their retained fixture only when the complete new tuple
    # is present; every original test method and assertion stays intact.
    control_changes = [
        ('if prepare.pin((self.source / migration).read_bytes()) == prepare.MIGRATION_HOST_PROCESSES_PINS[migration]:',
         'if prepare.pin((self.source / migration).read_bytes()) in (prepare.MIGRATION_HOST_PROCESSES_PINS[migration], prepare.MIGRATION_CURRENT_PUBLIC_PINS[migration]):'),
        ('            self.assertEqual(prepare.pin((self.source / name).read_bytes()),\n'
         '                             prepare.MIGRATION_HOST_PROCESSES_PINS[name])\n',
         '            if (name == "native/migration.json" and prepare.pin((self.source / name).read_bytes())\n'
         '                    == prepare.MIGRATION_CURRENT_PUBLIC_PINS[name]):\n'
         '                original = (ROOT / "authoring/current_compiler_master/retained" / name).read_bytes()\n'
         '                self.assertEqual(prepare.pin(original), prepare.MIGRATION_HOST_PROCESSES_PINS[name])\n'
         '                (self.source / name).write_bytes(original)\n'
         '            self.assertEqual(prepare.pin((self.source / name).read_bytes()),\n'
         '                             prepare.MIGRATION_HOST_PROCESSES_PINS[name])\n')]
    controls, control_pairs = exact_changes(controls.encode(), [
        {"before": before, "after": after, "count": 1} for before, after in control_changes])
    controls = controls.decode()
    def migration_test_bodies(raw):
        return {(group.name, case.name): ast.dump(case, include_attributes=False)
                for group in ast.parse(raw).body if isinstance(group, ast.ClassDef)
                and group.name in {"ClosureReferenceInputControls", "HostProcessesMigrationInputControls"}
                for case in group.body if isinstance(case, ast.FunctionDef) and case.name.startswith("test_")}
    assert migration_test_bodies(controls) == migration_test_bodies(retained[CONTROLS])
    controls_raw, main_control_relation = main_composition.controls(controls.encode())
    controls = controls_raw.decode()
    ast.parse(controls)
    (root / CONTROLS).write_text(controls)

    relation_path = HERE + "/current_build_relation.json"
    relation = json.loads(source(root, relation_path))
    authority_raw = source(root, AUTHORITY_RELATION)
    assert identity(authority_raw) == AUTHORITY_RELATION_PIN
    authority = json.loads(authority_raw)
    assert authority["schema"] == "hepta.runtime.current-authority-graph-relation.v1"
    assert all(authority[key] is True for key in (
        "complete_original_source_inverse_exact", "original_default_authority_guard_retained",
        "original_process_budgets_unchanged"))
    assert authority["actual_qualified_authority_images"] == 9
    assert all(authority[key] is False for key in (
        "public_route_qualified", "whole_public_graph_current", "production_activated", "old_stack_removal_qualified"))
    authority_prior, authority_pairs = {}, {}
    for name, row in authority["files"].items():
        current = source(root, name)
        assert identity(current) == row["current"], name
        prior = current.decode()
        for change in reversed(row["changes"]):
            assert change["count"] == prior.count(change["after"]) == 1, name
            prior = prior.replace(change["after"], change["before"], 1)
        assert identity(prior.encode()) == row["prior"], name
        rebuilt, pairs = exact_changes(prior.encode(), row["changes"])
        assert rebuilt == current, name
        authority_prior[name], authority_pairs[name] = prior.encode(), pairs
    authority_profile = json.loads(source(root, AUTHORITY_PROFILE))
    assert authority_profile["schema"] == "hepta.runtime.current-authority-image-profile.v1"
    assert authority_profile["scope"]["qualified_images"] == 9
    assert authority_profile["scope"]["authority_image_domain_qualified"] is True
    assert authority_profile["scope"]["whole_public_graph_current"] is False
    assert authority_profile["qualification"]["original_reader_refusals"] == 16
    assert authority_profile["qualification"]["independent_readers"] == 2
    assert authority_profile["qualification"]["original_process_limits_seconds"] == [180, 60, 60, 180]
    for name, expected in authority_profile["source_inputs"].items():
        assert identity(source(root, name)) == expected, name
    observation_raw = source(root, OBSERVATION_RELATION)
    assert identity(observation_raw) == OBSERVATION_RELATION_PIN
    observation = json.loads(observation_raw)
    assert observation["schema"] == "hepta.runtime.public-observation-host.entry-source-relation.v1"
    assert observation["whole_original_source_inverse_exact"] is True
    assert observation["whole_original_budget_and_retry_policies_retained"] is True
    assert observation["old_host_slots_preserved"] == list(range(142))
    assert observation["new_public_selectors"] == [42, 43]
    assert observation["new_global_slots"] == [142, 143]
    assert all(observation[key] is False for key in (
        "historical_pass_relabelled", "native_executed", "production_activated",
        "public_route_qualified", "whole_runtime_qualified"))
    observation_prior, observation_pairs = {}, {}
    for name, row in observation["files"].items():
        current = authority_prior.get(name, source(root, name))
        assert identity(current) == row["current"], name
        prior = current.decode()
        for change in reversed(row["changes"]):
            assert change["count"] == prior.count(change["after"]) == 1, name
            prior = prior.replace(change["after"], change["before"], 1)
        assert identity(prior.encode()) == row["prior"], name
        rebuilt, pairs = exact_changes(prior.encode(), row["changes"])
        assert rebuilt == current, name
        observation_prior[name], observation_pairs[name] = prior.encode(), pairs
    helper_relation_raw = source(root, HELPER_RELATION)
    assert identity(helper_relation_raw) == HELPER_RELATION_PIN
    helper_relation = json.loads(helper_relation_raw)
    assert helper_relation["files"] == {} and helper_relation["native_component_qualified"] is False
    assert helper_relation["whole_public_graph_current"] is False
    assert helper_relation["original_stage_timeout_seconds"] == 600
    assert all(helper_relation[key] is True for key in (
        "whole_original_source_inverse_exact", "all_original_assert_nodes_exact",
        "all_original_raise_nodes_exact"))
    image_relation_raw = source(root, HELPER_IMAGE_RELATION)
    assert identity(image_relation_raw) == HELPER_IMAGE_RELATION_PIN
    image_relation = json.loads(image_relation_raw)
    assert image_relation["current_candidate_requires_independent_native_qualification"] is True
    assert image_relation["public_route_qualified"] is False
    assert image_relation["whole_public_graph_current"] is False
    assert set(image_relation["files"]) == {"scripts/public_current_service_helper.py"}
    for name, row in image_relation["files"].items():
        current = source(root, name)
        assert identity(current) == row["current"]
        prior = current.decode()
        for change in reversed(row["changes"]):
            assert change["count"] == prior.count(change["after"]) == 1
            prior = prior.replace(change["after"], change["before"], 1)
        assert identity(prior.encode()) == row["prior"] == {
            "bytes": 16759, "sha256": "5b6fa157a86ad9ecaec3782eb1877d7fbfa004bebda964b4ecfd9d68313a030d"}
        assert exact_changes(prior.encode(), row["changes"])[0] == current
    image_profile_raw = source(root, HELPER_IMAGE_PROFILE)
    assert identity(image_profile_raw) == HELPER_IMAGE_PROFILE_PIN
    image_profile = json.loads(image_profile_raw)
    assert image_profile["schema"] == "hepta.runtime.current-service-helper-image-profile.v1"
    assert image_profile["scope"]["whole_public_graph_current"] is False
    assert image_profile["qualification"]["original_native_qualification_bodies_executed"] is True
    assert image_profile["qualification"]["original_stage_deadlines_seconds"] == [600, 600]
    graph_relation_raw = source(root, HELPER_GRAPH_RELATION)
    assert identity(graph_relation_raw) == HELPER_GRAPH_RELATION_PIN
    graph_relation = json.loads(graph_relation_raw)
    assert graph_relation["original_default_compiler_profiles_retained"] is True
    assert graph_relation["helper_runtime_image_instances_migrated"] == 8
    assert graph_relation["retained_dependency_groups_with_selection"] == ["io", "catalog"]
    assert graph_relation["public_route_qualified"] is False
    assert graph_relation["whole_public_graph_current"] is False
    graph_prior, graph_pairs = {}, {}
    for name, row in graph_relation["files"].items():
        current = observation_prior.get(name, authority_prior.get(name, source(root, name)))
        assert identity(current) == row["current"], name
        prior = current.decode()
        for change in reversed(row["changes"]):
            assert change["count"] == prior.count(change["after"]) == 1
            prior = prior.replace(change["after"], change["before"], 1)
        assert identity(prior.encode()) == row["prior"], name
        rebuilt, pairs = exact_changes(prior.encode(), row["changes"])
        assert rebuilt == current, name
        graph_prior[name], graph_pairs[name] = prior.encode(), pairs
    for name, row in relation["files"].items():
        admitted = graph_prior.get(name, observation_prior.get(name, authority_prior.get(name, source(root, name))))
        assert identity(admitted) == row["current"], name
        if name in ("scripts/public_nine_build.py", "scripts/hia_native_runtime_mcp_build.py"):
            assert identity(retained[name]) == row["prior"], name
            current, pairs = exact_changes(retained[name], row["changes"])
            assert current == admitted, name
            if name in graph_prior:
                current = observation_prior.get(name, authority_prior.get(name, source(root, name)))
                pairs.extend(graph_pairs[name])
            if name in observation_prior:
                assert current == observation_prior[name], name
                current = authority_prior.get(name, source(root, name))
                pairs.extend(observation_pairs[name])
            if name in authority_prior:
                assert current == authority_prior[name], name
                current = source(root, name)
                pairs.extend(authority_pairs[name])
            if name == "scripts/public_nine_build.py":
                mapping["builder_changes"].extend(pairs)
                mapping["current_builder"] = identity(current)
            else:
                mapping["replacement_files"][name]["changes"].extend(pairs)
                mapping["replacement_files"][name]["current"] = identity(current)
        else:
            assert name in mapping["additions"], name
            mapping["additions"][name] = pin(source(root, name), 0o644)

    # The named profile and both adapters are bound even when not selected by
    # the historical default constructor. The old profile itself is unchanged.
    extra = {CONTROLS, CI, COMPILER_PROFILE, "tests/test_hia_current_compiler_profiles.py",
             "tests/test_hia_current_observation_migration.py",
             "scripts/public_current_member_compiler.py", "scripts/public_hia_service_compiler.py"}
    extra.update(relation.get("new_source_paths", []))
    extra.update(helper_relation["new_source_paths"])
    extra.update(image_relation["new_source_paths"])
    extra.update(graph_relation["new_source_paths"])
    extra.update(observation["new_source_paths"])
    extra.update(authority["new_source_paths"])
    extra.update(authority_profile["source_inputs"])
    dependencies_raw = source(root, OBSERVATION_DEPENDENCIES)
    assert identity(dependencies_raw) == OBSERVATION_DEPENDENCIES_PIN
    dependencies = json.loads(dependencies_raw)
    assert dependencies["schema"] == "hepta.runtime.public-observation-original-dependencies.v1"
    assert dependencies["whole_original_blobs_byte_exact"] is True
    assert dependencies["native_executed"] is False
    observation_reader = module_at(root / "authoring/public_observation_composition/read_composition.py")
    assert observation_reader.dependencies(root) == dependencies
    extra.update(dependencies["new_source_paths"])
    extra.update(dependencies["required_source_paths"])
    # The normal assembly preparation reads additional preceding authors and
    # native bridges. Bind its complete actual capture, not only new files or
    # the fixed process table, so sparse construction cannot omit an input.
    observation_preparation = observation_reader.assembly(root)
    for name, expected in observation_preparation["source_inputs"].items():
        assert identity(source(root, name)) == expected, name
        extra.add(name)
    main_config_relation = main_composition.configuration(root)
    validator = json.loads(source(root, "native/public_observation_config_validation_composition.json"))
    assert validator["catalog_and_operator_composition_commute"] is True
    assert validator["native_executed"] is False
    for name, expected in validator["source_inputs"].items():
        assert identity(source(root, name)) == expected, name
        extra.add(name)
    # Observation reads jobs/configuration members of two complete Rust input
    # relations. Bind the entire admitted tuples and their fixed authorities,
    # so a sparse admission view cannot combine new members with old siblings.
    # The original readers still reject every mixed tuple and perform their
    # complete forward/inverse checks; this does not qualify Rust execution.
    preparation = module_at(root / "authoring/main_runtime_composition/retained" / PREPARE)
    _, product_inputs, _, reference_inputs = main_composition.source_relations(root, preparation)
    rust_relation_inputs = {
        preparation.PRODUCT_MAP, preparation.HELPER_PRODUCT_MAP,
        preparation.AUDIT_PRODUCT_MAP, preparation.CLOSURE_PRODUCT_MAP,
        preparation.RUNTIME_REFERENCE_PROFILE, preparation.RUNTIME_REFERENCE_MAP,
        *product_inputs["current_files"], *preparation.RUNTIME_REFERENCE_PRIOR_PINS,
        *(preparation.RUNTIME_REFERENCE_ROOT + name
          for name in preparation.RUNTIME_REFERENCE_PRIOR_PINS),
    }
    extra.update(rust_relation_inputs)
    extra.update(main_composition.paths(root))
    extra.update(product_inputs["source_inputs"])
    extra.update(reference_inputs["source_inputs"])
    extra.update(name for name in observation["files"]
                 if name not in {"scripts/public_nine_build.py", "scripts/hia_native_runtime_mcp_build.py"})
    reference = json.loads(source(root, REFERENCE_RELATION))
    assert reference["files"] == {} and reference["historical_rust_reference_only"] is True
    assert reference["current_rust_replay_qualified"] is False
    assert reference["whole_public_graph_current"] is False
    extra.update(reference["new_source_paths"])
    middleware = json.loads(source(root, MIDDLEWARE_RELATION))
    assert middleware["schema"] == "hepta.runtime.current-authority-middleware-composition.v1"
    assert middleware["files"] == {}
    assert all(middleware[key] is False for key in (
        "retained_reference_source_changed", "whole_public_graph_current",
        "production_activated", "old_stack_removal_qualified"))
    assert middleware["control_entrypoints"] == [
        "authoring/current_authority_middleware/test_source.py"]
    extra.update(middleware["new_source_paths"])
    middleware_inputs = json.loads(source(root, "authoring/current_authority_middleware/INPUTS.json"))
    middleware_source = module_at(root / "authoring/current_authority_middleware/source.py")
    assert middleware_inputs["schema"] == "hepta.runtime.current-authority-middleware-inputs.v1"
    assert set(middleware_inputs["files"]) == set(middleware_source.INPUTS)
    main_middleware_relation = json.loads(source(root,
        "authoring/current_authority_middleware_main69/composition.json"))
    assert main_middleware_relation["schema"] == "hepta.runtime.middleware-main69-composition.v1"
    assert main_middleware_relation["files"] == {}
    assert main_middleware_relation["prior_author_files_changed"] is False
    assert main_middleware_relation["prior_11b6_qualification_transferred"] is False
    main_middleware = module_at(root / "authoring/current_authority_middleware_main69/profile.py").Profile(root)
    middleware_current_inputs = {name: source(root, name) for name in middleware_inputs["files"]}
    main_middleware_source_relation = main_middleware.compare_composition(middleware_current_inputs)
    extra.update(main_middleware_relation["new_source_paths"])
    extra.update(middleware_inputs["files"])
    # Preserve all original native evidence and old input pins. The new binding
    # separately captures each complete current input, including the changed
    # Rust shutdown owner; historical native results do not qualify this tuple.
    continuation_path = "authoring/main_runtime_composition/native_continuation.json"
    continuation_raw = source(root, continuation_path)
    assert identity(continuation_raw) == {'bytes': 302627, 'sha256': 'd797279582546837078b13b4799eba0ea9a2d6a916deeef41c5e096cb6f984f7'}
    continuation = json.loads(continuation_raw)
    assert continuation["schema"] == "hepta.runtime.main-native-continuation-inputs.v1"
    assert continuation["incoming_native_tip"] == "cec97bfb3191ae0873da343546e30643f64fbc39"
    assert continuation["all_incoming_paths_byte_exact"] is True
    assert all(continuation[key] is False for key in (
        "historical_evidence_relabelled", "current_native_behavior_qualified",
        "whole_runtime_qualified", "production_activated"))
    for name, expected in continuation["current_inputs"].items():
        assert pin(source(root, name)) == expected, name
        extra.add(name)
    for name, row in continuation["outer_reference_differences"].items():
        raw = source(root, name)
        assert pin(raw) == row["current"]
        restored = raw.decode()
        for change in reversed(row["changes"]):
            assert change["count"] == restored.count(change["after"]) == 1
            restored = restored.replace(change["after"], change["before"], 1)
        assert pin(restored.encode()) == row["prior"]
        assert row["old_proof_reference_preserved"] is True
        assert row["new_current_execution_qualified"] is False
    extra.add(continuation_path)
    for component, expected in COMPONENTS.items():
        native, composition = "native/" + component + ".hepta", "native/" + component + "_composition.json"
        actual = identity(source(root, native))
        value = json.loads(source(root, composition))
        assert actual == expected["source"] == value["source"], component
        assert value["production_activated"] is False and value["public_route_qualified"] is False
        extra.update((native, composition))
    for folder in (HERE, "authoring/current_public_compiler", "authoring/ssh_master_control",
                   "authoring/ssh_original_group", "authoring/ssh_master_lifecycle",
                   "authoring/ssh_endpoint_setup", "authoring/ssh_passenger", "authoring/ssh_mux_capture",
                   "authoring/current_authority"):
        for path in sorted((root / folder).rglob("*")):
            if path.is_dir():
                continue
            assert path.suffix in {".py", ".json", ".md", ".txt", ".pseudo", ".S", ".c", ".yml", ".hepta"}, path
            extra.add(path.relative_to(root).as_posix())

    ci = retained[CI].decode()
    anchor = "          /usr/bin/python3 -B -m unittest discover -s scripts -p 'test_hia_native_route_registry.py' -v\n"
    commands = ["tests/test_hia_current_compiler_profiles.py", *relation.get("control_entrypoints", []),
                *helper_relation["control_entrypoints"], *image_relation["control_entrypoints"],
                *graph_relation["control_entrypoints"], *observation["control_entrypoints"],
                *authority["control_entrypoints"],
                *reference["control_entrypoints"], *middleware["control_entrypoints"],
                "tests/test_hia_current_observation_migration.py", main_composition.CONTROL,
                *main_middleware_relation["control_entrypoints"]]
    assert len(commands) == len(set(commands))
    added = "".join("          /usr/bin/python3 -I -B " + name + " -v\n" for name in commands)
    assert ci.count(anchor) == 2
    ci = ci.replace(anchor, anchor + added)
    assert ci.replace(anchor + added, anchor) == retained[CI].decode()
    ci_raw, main_ci_relation = main_composition.ci(ci.encode(), root)
    ci = ci_raw.decode()
    (root / CI).write_text(ci)
    main_admission_programs = main_composition.verify_programs(root)

    for name in sorted(extra):
        assert name not in {MAP, HELPER, PREPARE, BINDING, "scripts/public_nine_build.py"}
        raw = source(root, name)
        if name in old_binding["sources"] and name not in mapping["additions"]:
            assert identity(raw) == old_binding["sources"][name], name
        else:
            mapping["additions"][name] = pin(raw, 0o644)
    mapping["native_implementation_additions"] = sorted(
        name for name in mapping["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    map_raw = encoded(mapping)
    (root / MAP).write_bytes(map_raw)
    helper_raw, read_order = prioritize_added_inputs(retained[HELPER])
    helper = helper_raw.decode()
    old_pin = re.findall(r"^MAP_PIN = .*?$", helper, re.M)
    assert len(old_pin) == 1
    new_pin = "MAP_PIN = " + repr(identity(map_raw))
    helper = helper.replace(old_pin[0], new_pin, 1)
    assert helper.replace(new_pin, old_pin[0], 1).encode() == helper_raw
    read_order["current_helper"] = pin(helper.encode())
    read_order["map_pin_assignment_change"] = [old_pin[0], new_pin]
    (root / HELPER).write_text(helper)
    owner = module_at(root / HELPER)
    bound = owner.bind_sources(root)
    (root / BINDING).write_bytes(bound)
    manifest = json.loads(bound)
    registration = manifest["source_registration"]
    old_registration = old_binding["source_registration"]
    old_routes = {row["name"]: row for row in old_registration["routes"]}
    routes = {row["name"]: row for row in registration["routes"]}
    assert {name: routes[name] for name in old_routes} == old_routes
    added_routes = set(routes) - set(old_routes)
    assert added_routes == {"process_read", "process_status"}
    for name, selector in (("process_read", 42), ("process_status", 43)):
        assert [routes[name][key] for key in ("tool_selector", "child_selector", "owner_slot")] == [selector, selector, 142]
        assert routes[name]["public_qualified"] is False
    registration_changes = {"frontend", "frontend_identity", "routes", "registered_tools",
                            "unregistered_tools", "source_registered_route_count",
                            "source_unregistered_route_count", "direct_hia_members", "descriptor_slots"}
    assert set(registration) == set(old_registration)
    assert all(registration[key] == value for key, value in old_registration.items()
               if key not in registration_changes)
    old_layout, layout = old_binding["current_layout"], manifest["current_layout"]
    layout_changes = {"descriptor_slots", "direct_hia_members", "source_registered_route_count",
                      "source_unregistered_route_count", "implemented_route_count",
                      "expected_physical_containers", "expected_runtime_hia_images"}
    assert set(layout) == set(old_layout)
    assert all(layout[key] == value for key, value in old_layout.items() if key not in layout_changes)
    registry = module_at(root / "scripts/hia_native_route_registry.py")
    prior_migration = json.loads(retained["native/migration.json"])
    migration = registry.migration_registration(prior_migration, registration)
    # Only derived registration metadata changes. Every original handler,
    # production replacement obligation and qualification flag remains intact.
    def obligations(document):
        value = json.loads(json.dumps(document))
        value.pop("current_source_registration", None)
        for row in value["legacy_tool_handlers"]:
            row.pop("source_registered", None)
            row.pop("source_registration", None)
        return value
    assert obligations(migration) == obligations(prior_migration)
    (root / "native/migration.json").write_bytes(encoded(migration))
    readme = retained["native/README.md"].decode()
    begin, end = readme.index(registry.BEGIN), readme.index(registry.END) + len(registry.END)
    section = registry.readme_registration(registration, manifest["current_layout"], len(manifest["sources"]))
    (root / "native/README.md").write_text(readme[:begin] + section + readme[end:])
    profile = {"binding": pin(bound), "helper": pin(helper.encode()), "map": pin(map_raw)}
    prepare = retained[PREPARE].decode()
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    inserted = '    "' + PROFILE + '": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    assert prepare.count(anchor) == 1
    prepare = prepare.replace(anchor, anchor + inserted, 1)
    assert prepare.replace(anchor + inserted, anchor, 1).encode() == retained[PREPARE]
    migration_pins = {"native/migration_target.json": pin(source(root, "native/migration_target.json")),
                      "native/migration.json": pin(encoded(migration))}
    migration_constants = ("MIGRATION_CURRENT_PUBLIC_PINS = " + repr(migration_pins) + "\n"
                           "CURRENT_PUBLIC_SOURCE_REGISTRATION = "
                           + repr(migration["current_source_registration"]) + "\n")
    migration_changes = [
        ('RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n',
         migration_constants + 'RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n'),
        ('    require(sum((successor, closure, retained, host_processes)) == 1,\n',
         '    current_public = all(actual[name] == {**expected, "mode": 0o644}\n'
         '                         for name, expected in MIGRATION_CURRENT_PUBLIC_PINS.items())\n'
         '    require(sum((successor, closure, retained, host_processes, current_public)) == 1,\n'),
        ('    if successor or closure or host_processes:\n',
         '    if successor or closure or host_processes or current_public:\n'),
        ('        if closure or host_processes:\n',
         '        if closure or host_processes or current_public:\n'),
        ('                "whole_runtime_replaced": False} if closure else HOST_PROCESSES_SOURCE_REGISTRATION),\n',
         '                "whole_runtime_replaced": False} if closure else\n'
         '                CURRENT_PUBLIC_SOURCE_REGISTRATION if current_public else HOST_PROCESSES_SOURCE_REGISTRATION),\n'),
        ('        "source_profile": ("public-host-processes-v1" if host_processes else\n',
         '        "source_profile": ("public-host-processes-current-v1" if current_public else\n'
         '                           "public-host-processes-v1" if host_processes else\n')]
    prepare_raw, prepare_pairs = exact_changes(prepare.encode(), [
        {"before": before, "after": after, "count": 1} for before, after in migration_changes])
    prepare = prepare_raw.decode()
    prepare_raw, main_prepare_relation = main_composition.prepare(prepare.encode(), root)
    prepare = prepare_raw.decode()
    ast.parse(prepare)
    (root / PREPARE).write_text(prepare)
    assert owner.verify_current(root)["current_binding"] == identity(bound)
    assert registry.verify_registry_documents(root) == registration
    report = {"schema": "hepta.runtime.current-compiler-master.source-admission.v1",
              "status": "SOURCE_ADMISSION_PASS", "profile": PROFILE,
              "baseline": BASELINE_PIN, "binding": pin(bound), "map": pin(map_raw),
              "helper": pin(helper.encode()), "prepare": pin(prepare.encode()),
              "bound_inputs": len(manifest["sources"]),
              "newly_bound_paths": sorted(set(manifest["sources"]) - set(old_binding["sources"])),
              "source_registration_unchanged": registration == old_registration,
              "current_layout_unchanged": layout == old_layout,
              "all_prior_registered_routes_unchanged": True,
              "new_registered_routes": sorted(added_routes),
              "current_layout_domain": "source_registration_and_build_expectations",
              "source_registration": registration,
              "current_layout": layout,
              "original_production_obligations_unchanged": True,
              "all_prior_prepare_profiles_unchanged": True,
              "current_migration_pair": migration_pins,
              "complete_prior_prepare_inverse_after_current_profile_and_migration_selection": True,
              "prior_migration_test_bodies_unchanged": True,
              "prior_migration_test_fixture_selection_changes": control_pairs,
              "current_migration_prepare_changes": prepare_pairs,
              "whole_prior_helper_inverse_exact": True,
              "current_public_source_read_order": read_order,
              "explicit_current_compiler_reference": COMPILER_PROFILE,
              "current_service_helper_author_relation": HELPER_RELATION_PIN,
              "current_service_helper_image_relation": HELPER_IMAGE_RELATION_PIN,
              "current_service_helper_graph_relation": HELPER_GRAPH_RELATION_PIN,
              "current_observation_source_relation": OBSERVATION_RELATION_PIN,
              "current_observation_complete_dependencies": OBSERVATION_DEPENDENCIES_PIN,
              "current_observation_complete_preparation": identity(encoded(observation_preparation)),
              "current_observation_preparation_source_count": len(observation_preparation["source_inputs"]),
              "complete_rust_relation_inputs": {
                  name: identity(source(root, name)) for name in sorted(rust_relation_inputs)},
              "production_source_relation": product_inputs,
              "runtime_reference_source_relation": reference_inputs,
              "current_main_configuration_author_relation": main_config_relation,
              "current_main_complete_admission_programs": main_admission_programs,
              "current_main_observation_dependency_relation": main_dependency_relation,
              "current_main_prepare_relation": main_prepare_relation,
              "current_main_original_control_fixture_relation": main_control_relation,
              "current_main_original_ci_obligations": main_ci_relation,
              "current_main_middleware_source_relation": main_middleware_source_relation,
              "current_authority_original_reference_source_relation": identity(source(root, REFERENCE_RELATION)),
              "current_authority_middleware_source_relation": identity(source(root, MIDDLEWARE_RELATION)),
              "complete_current_middleware_source_inputs": middleware_inputs,
              "current_authority_middleware_qualified_for_this_tuple": False,
              "current_authority_graph_relation": AUTHORITY_RELATION_PIN,
              "current_authority_image_profile": identity(source(root, AUTHORITY_PROFILE)),
              "current_authority_independent_qualification": authority["qualification_evidence"],
              "current_authority_normal_graph_qualified_for_this_tuple": False,
              "current_service_helper_image_profile": HELPER_IMAGE_PROFILE_PIN,
              "current_service_helper_independent_qualification": image_profile["qualification_evidence"],
              "current_service_helper_normal_entry_qualified_for_this_tuple": False,
              "independent_ssh_native_owners": COMPONENTS,
              "ci_control_entrypoints": commands, "ci_lanes": 2,
              "whole_runtime_replaced": False, "current_product_qualified": False,
              "production_activated": False, "old_stack_removal_qualified": False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(encoded(report))
    print(json.dumps({"status": report["status"], "bound_inputs": report["bound_inputs"],
                      "binding": report["binding"], "profile": PROFILE}, sort_keys=True))


if __name__ == "__main__":
    main()
