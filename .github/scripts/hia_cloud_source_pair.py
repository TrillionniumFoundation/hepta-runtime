#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Generate the explicit current-main source pair with original bounded owners.

This observation covers source generation and the retained finite source controls.
Installation, native execution, and release qualification remain separate gates.
"""
from __future__ import annotations
import argparse, ast, base64, hashlib, importlib.util, json, os, re, shlex, stat, subprocess, sys, time, traceback, zipfile
from pathlib import Path
BASE = 'f8b7560efb55f11e7c12def96fc5c1722318bb7e'
SEED_PARENT = 'f8b7560efb55f11e7c12def96fc5c1722318bb7e'
CORE = '2135f4db66a556ada97772935cb3075f4bfb8227'
CORE_TREE = 'e1f7449b8b458d88412c97a2b0d1f4129397ff42'
OLD_CORE = '43f93b153cf2342e11b0e041eac1078a9b9d2107'
BRANCH = 'codex/hia-runtime9e435-repair-same-core-a79e-r1'
LITERALS = {
    "hia/authoring/worker_terminal_failure_v1/source_profiles.py": 1,
    ".github/workflows/hia-arm64-retained-subjects.yml": 1,
    ".github/workflows/hia-ubuntu2204-source-pair.yml": 1,
    ".github/workflows/hia-worker-terminal-native.yml": 2,
    ".github/workflows/hia-worker-installed-manager.yml": 2,
    ".github/workflows/hia-worker-connected-v2.yml": 1,
}
PAIR = "config/hia-source-pair.json"
RELEASE = "deploy/contracts/hia-release-pair.json"
FORMAL = "deploy/contracts/hia-release-formal.json"
ANCESTRY = "config/hia-product-ancestry.json"
JSON_PINS = (PAIR, RELEASE, FORMAL)
REGISTRY_INPUTS = "hia/authoring/current_registry_source_v2/INPUTS.json"
REGISTRY_AUTHOR = "hia/authoring/current_registry_source_v2/integrate_source.py"
REGISTRY_PROFILE = "authoring/worker_terminal_failure_v1/source_profiles.py"
REGISTRY_OUTPUTS = frozenset({
    "hia/authoring/current_registry_source_v2/SOURCE_RELATION.json",
    "hia/native/runtime_mcp_sources.json",
    "hia/scripts/hia_native_public_source.py",
    "hia/.github/scripts/hia_runtime_public_source_relation.json",
    "hia/native/README.md",
    "hia/.github/scripts/hia_native_prepare.py",
})
CONTROL_COUNTS = {
    "source-pair-controls": 8, "catalog-controls": 29, "module-registry-controls": 28,
    "explicit-product-controls": 53, "formal-pair-controls": 1,
    "current-registration-controls": 20, "reviewed-source-refusal-controls": 18,
    "arm-source-qualification-controls": 105, "arm-exporter-controls": 117,
    "source-import-controls": 141,
}
def require(condition, message):
    if not condition: raise RuntimeError(message)
def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
def physical(info):
    return [getattr(info, k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")]
def create(path, raw):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
def load(name, path):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module
def remaining(deadline, maximum):
    left = deadline - time.monotonic()
    require(left > 0, "cloud source owner deadline exhausted")
    return min(maximum, left)
def git(root, *args, limit=30):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit,
        env={"PATH":os.defpath, "LANG":"C.UTF-8", "LC_ALL":"C.UTF-8",
             "GIT_CONFIG_GLOBAL":os.devnull, "GIT_CONFIG_NOSYSTEM":"1",
             "GIT_OPTIONAL_LOCKS":"0", "GIT_NO_LAZY_FETCH":"1",
             "GIT_NO_REPLACE_OBJECTS":"1", "GIT_TERMINAL_PROMPT":"0"})
    require(result.returncode == 0, "read-only Git failed: " + args[0] + ": " + result.stderr.decode(errors="replace")[:500])
    return result.stdout
def tracked(root):
    rows = {}
    for item in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not item: continue
        meta, name = item.split(b"\t", 1)
        mode, oid, stage = meta.decode("ascii").split()
        require(mode in ("100644","100755") and stage == "0", "ordinary source entry required")
        path = name.decode("utf-8")
        require(path not in rows, "duplicate source path")
        rows[path] = {"mode": mode, "git_blob": oid}
    require(rows, "empty Runtime source domain")
    return rows
def snapshot(root, boundary, deadline):
    rows = {}
    for name, indexed in tracked(root).items():
        remaining(deadline, 30)
        path = root / name; before = physical(path.lstat())
        raw, mode = boundary.read_indexed_file(root, name.encode())
        require(physical(path.lstat()) == before, "source changed during capture: " + name)
        require(bool(mode & 0o111) == (indexed["mode"] == "100755"), "source mode differs: " + name)
        rows[name] = {**indexed, **pin(raw), "actual_git_blob": blob(raw), "native9": before}
    return rows


SAME_CORE_MODE = 'hepta.runtime.same-core-repair-refresh.v1'
SAME_CORE_SOURCE = '9e435ebd6971759a70a109badce109fcdc6f5354'
SAME_CORE_SOURCE_TREE = '9093b89b8f50ef48fa6f57d16f24d85a0edb6522'
SAME_CORE_PARENT_TREE = '8b5e30454d88d9cc936ffe86bca7cebf5800c809'
SAME_CORE_RETAINED_SEED = '7f910f914b705ecca59c06ba6754e370ca280ecb'
SAME_CORE_RETAINED_MERGE = 'f17893246c05b0f85da4a2e62b7050f2213e6f9d'
REFRESH_LEDGER_OUTPUTS = ('docs/rea-native/compatibility/REA_6_8_0_LEDGER.json', 'docs/qualification/rea-original-discovery-20261225/LEDGER.json')
REFRESH_CONTROL_SPECS = [{'label': 'rea-mapping-refresh-controls', 'path': 'tests/rea_compatibility_ledger_tests.py', 'count': 43, 'ids': ['__main__.LedgerIntegrityTests.test_authenticated_catalog_requires_both_independent_profiles', '__main__.LedgerIntegrityTests.test_auxiliary_cli_is_separate_from_published_tool_count_and_detects_drift', '__main__.LedgerIntegrityTests.test_catalog_compaction_preserves_string_and_number_tokens', '__main__.LedgerIntegrityTests.test_discovery_cannot_be_used_as_provider_qualification', '__main__.LedgerIntegrityTests.test_duplicate_json_members_are_not_silently_overwritten', '__main__.LedgerIntegrityTests.test_handwritten_pass_is_refused_in_interfaces_auxiliary_and_gate_declarations', '__main__.LedgerIntegrityTests.test_having_no_external_dependencies_does_not_close_code_or_differential_blockers', '__main__.LedgerIntegrityTests.test_malformed_catalog_is_not_hashed_as_valid', '__main__.LedgerIntegrityTests.test_mapping_cannot_declare_a_passed_qualification', '__main__.LedgerIntegrityTests.test_mapping_cannot_invent_an_upstream_tool_or_native_handler', '__main__.LedgerIntegrityTests.test_mapping_cannot_rename_partial_to_equivalent', '__main__.LedgerIntegrityTests.test_nonfinite_constants_are_refused', '__main__.LedgerIntegrityTests.test_offline_check_binds_immutable_snapshot_beyond_name_digest', '__main__.LedgerIntegrityTests.test_offline_check_binds_observation_and_probe_bytes', '__main__.LedgerIntegrityTests.test_offline_check_cannot_hide_cli_coverage_by_emptying_auxiliary_map', '__main__.LedgerIntegrityTests.test_offline_check_detects_stale_source_bytes_and_unmapped_handlers', '__main__.LedgerIntegrityTests.test_offline_check_needs_no_cache_network_process_or_current_git_head', '__main__.LedgerIntegrityTests.test_offline_check_rejects_count_name_order_and_index_drift', '__main__.LedgerIntegrityTests.test_offline_check_rejects_row_and_summary_fake_qualification', '__main__.LedgerIntegrityTests.test_offline_check_reprojects_mapping_even_if_mapping_digest_is_updated', '__main__.LedgerIntegrityTests.test_offline_check_retains_strict_parity_gate_and_rejects_cache_argument', '__main__.LedgerIntegrityTests.test_operation_candidate_is_not_a_qualification_without_receipts', '__main__.LedgerIntegrityTests.test_optional_empty_index_preserves_inventory_and_fake_pass_is_rejected', '__main__.LedgerIntegrityTests.test_raw_pin_update_cannot_hide_wrong_catalog_semantic_digest', '__main__.LedgerIntegrityTests.test_reference_byte_tamper_is_refused_before_classification', '__main__.LedgerIntegrityTests.test_refresh_mapping_recomputes_qualification_and_preserves_parity_refusal', '__main__.LedgerIntegrityTests.test_refresh_mapping_refuses_changed_immutable_snapshot_without_writing', '__main__.LedgerIntegrityTests.test_refresh_mapping_refuses_changed_probe_and_unmapped_handlers_before_write', '__main__.LedgerIntegrityTests.test_refresh_mapping_updates_current_source_deterministically_without_raw_execution', '__main__.LedgerIntegrityTests.test_relative_paths_and_symlink_escapes_are_refused', '__main__.LedgerIntegrityTests.test_restore_rejects_duplicate_zip_members_without_network', '__main__.LedgerIntegrityTests.test_runtime_inventory_detects_added_and_deleted_native_handlers', '__main__.LedgerIntegrityTests.test_unknown_mapping_gate_is_refused', '__main__.RedactedDiscoveryPublicationTests.test_every_redacted_leaf_is_bound_including_selected_paths', '__main__.RedactedDiscoveryPublicationTests.test_extra_semantic_changes_are_rejected_even_with_self_updated_pins', '__main__.RedactedDiscoveryPublicationTests.test_original_stdout_and_job_references_cannot_be_replaced', '__main__.RedactedDiscoveryPublicationTests.test_publication_does_not_promote_discovery_or_components', '__main__.RedactedDiscoveryPublicationTests.test_publication_keeps_probe_source_binding_and_host_completeness', '__main__.RedactedDiscoveryPublicationTests.test_publication_metadata_is_closed_and_type_sensitive', '__main__.RedactedDiscoveryPublicationTests.test_redacted_payload_cannot_masquerade_as_original_stdout_v1', '__main__.RedactedDiscoveryPublicationTests.test_redaction_set_cannot_add_drop_duplicate_or_retarget_a_leaf', '__main__.RedactedDiscoveryPublicationTests.test_reviewed_publication_keeps_original_stdout_separate_from_payload', '__main__.RedactedDiscoveryPublicationTests.test_v1_offline_fixture_retains_original_stdout_validation'], 'source': {'bytes': 40690, 'sha256': 'd4f6fd57700985bd0382361a7e6a864347509e812d64f4971cb0cc86cef4ea6f', 'git_blob': '8d792feb655ba14237943ac4cce11f574d4a52e9'}}, {'label': 'operator-client-report-controls', 'path': 'tests/test_operator_client_contract.py', 'count': 27, 'ids': ['__main__.OperatorClientContractTests.test_actual_http_client_preserves_missing_key_refusal', '__main__.OperatorClientContractTests.test_all_129_sessions_are_read_through_original_cursor', '__main__.OperatorClientContractTests.test_changed_request_cannot_reuse_an_original_uid_key', '__main__.OperatorClientContractTests.test_confirmed_exit_and_signal_admit_even_when_capture_is_incomplete', '__main__.OperatorClientContractTests.test_directory_preparation_is_create_only_in_selected_owned_parent', '__main__.OperatorClientContractTests.test_directory_preparation_refuses_parent_alias', '__main__.OperatorClientContractTests.test_empty_pty_inventory_admits_without_mutation', '__main__.OperatorClientContractTests.test_incomplete_or_changed_target_configuration_is_refused', '__main__.OperatorClientContractTests.test_invalid_or_nonadvancing_pty_pages_are_refused', '__main__.OperatorClientContractTests.test_main_admission_and_persisted_keys_precede_service_changes', '__main__.OperatorClientContractTests.test_maximum_installer_host_name_stays_within_key_bound', '__main__.OperatorClientContractTests.test_new_attempts_and_hosts_receive_distinct_uid_keys', '__main__.OperatorClientContractTests.test_new_restart_attempt_never_reuses_previous_probe', '__main__.OperatorClientContractTests.test_non_authoritative_and_incomplete_exit_receipts_are_refused', '__main__.OperatorClientContractTests.test_optional_sudo_canary_key_replays_and_rejects_changed_request', '__main__.OperatorClientContractTests.test_persistent_running_pty_is_refused_after_current_read', '__main__.OperatorClientContractTests.test_pty_read_must_return_original_host_and_session', '__main__.OperatorClientContractTests.test_restart_probes_keep_each_host_key_and_target_directory', '__main__.OperatorClientContractTests.test_restart_requires_complete_output_and_exact_once_count', '__main__.OperatorClientContractTests.test_running_or_unknown_session_on_second_page_is_refused', '__main__.OperatorClientContractTests.test_selected_hosts_have_no_main_or_controller_home_assumption', '__main__.OperatorClientContractTests.test_two_aliases_for_one_target_get_distinct_owned_directories', '__main__.OperatorClientContractTests.test_uid_requests_keep_persisted_identity_for_same_attempt', '__main__.OperatorClientContractTests.test_unavailable_target_read_refuses_upgrade', '__main__.OperatorClientContractTests.test_unicode_pty_requests_use_recorded_per_host_keys', '__main__.OperatorClientContractTests.test_unknown_pty_states_are_refused', '__main__.OperatorClientContractTests.test_upgrade_report_preserves_original_matrix_context_without_effects'], 'source': {'bytes': 30307, 'sha256': '3de315bfbf34252f19cdc8283ced68d48d4bd2d4728fac78530186e59332b1cc', 'git_blob': '1a0eaf5f95a748d71511ccf361daa4458037b039'}}]

def allowed(root):
    sync = load("_cloud_catalog", root / "scripts/sync_hia_catalog.py")
    names = (set(JSON_PINS) | set(LITERALS) | set(REGISTRY_OUTPUTS)
             | {REGISTRY_INPUTS, REGISTRY_AUTHOR, ARM_EXPORTER, ARM_QUALIFICATION, ANCESTRY,
                "src/mcp/hia_core_language_registry.json"})
    for key in ("RUNTIME_CATALOG","DEPLOY_CONTRACT","MACOS_RUNTIME_CATALOG","MACOS_DEPLOY_CONTRACT",
                "LINUX_OWNED_RUNTIME_CATALOG","LINUX_OWNED_DEPLOY_CONTRACT"):
        names.add(str(getattr(sync, key)))
    names.update(str(p) for p in sync.CURRENT_WORKER_EXAMPLES)
    return names, sync

ARM_EXPORTER = "tests/hia_arm64_subject_export.py"
ARM_QUALIFICATION = "tests/hia_arm64_github_qualification.py"
ARM_QUALIFICATION_PIN = {'bytes': 96757, 'sha256': '76cb754931024ed3f6a9461d931436f3a033684c845103de09f90e9c9d739a13'}
ARM_EXPORTER_PIN = {'bytes': 116904, 'sha256': '4457cb51bdd8170ea0d5a2ad3113414daefa74d78e8133816dbb8f2ef75f910d'}
def project_arm_sources(raw):
    """Add only this observed source identity; preserve every historical member."""
    require(pin(raw) == ARM_EXPORTER_PIN, "ARM exporter full preimage differs")
    anchor = b"HEPTA_SOURCES = frozenset({\n"
    require(raw.count(anchor) == 1 and CORE.encode() not in raw, "ARM source identity projection is not unique")
    after = raw.replace(anchor, anchor + ('    "' + CORE + '",\n').encode(), 1)
    before_tree, after_tree = ast.parse(raw), ast.parse(after)
    def selection(tree):
        values = [n for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                  and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "HEPTA_SOURCES"]
        require(len(values) == 1, "ARM exporter selection declaration differs")
        expression = values[0].value
        require(isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name)
                and expression.func.id == "frozenset" and len(expression.args) == 1
                and not expression.keywords, "ARM exporter selection call differs")
        values_set = ast.literal_eval(expression.args[0])
        require(type(values_set) is set and all(type(v) is str and re.fullmatch("[0-9a-f]{40}", v)
                                              for v in values_set), "ARM exporter set differs")
        return values[0], values_set
    old_node, old_set = selection(before_tree)
    new_node, new_set = selection(after_tree)
    require(CORE not in old_set and new_set == old_set | {CORE}, "ARM exporter historical members changed")
    after_tree.body[after_tree.body.index(new_node)] = old_node
    require(ast.dump(before_tree) == ast.dump(after_tree), "ARM exporter code changed outside its source set")
    require(after.replace(anchor + ('    "' + CORE + '",\n').encode(), anchor, 1) == raw,
            "ARM exporter complete inverse differs")
    return after

def project_arm_qualification(raw, exporter_before, exporter_after):
    """Rebind only the production route's digest of the changed exporter."""
    require(pin(raw) == ARM_QUALIFICATION_PIN
            and pin(exporter_before) == ARM_EXPORTER_PIN,
            "ARM qualification or exporter complete preimage differs")
    old_digest, new_digest = pin(exporter_before)["sha256"], pin(exporter_after)["sha256"]
    require(old_digest != new_digest, "ARM exporter projection did not change its bytes")
    before = "        EXPORTER: " + repr(old_digest) + ",\n"
    after = "        EXPORTER: " + repr(new_digest) + ",\n"
    text = raw.decode("utf-8")
    require(text.count(before) == 1, "production ARM exporter pin is not unique")
    projected = text.replace(before, after, 1)
    require(projected.count(after) == 1 and projected.replace(after, before, 1) == text,
            "production ARM source pin complete inverse differs")
    tree = ast.parse(text)
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == "PINS"]
    require(len(assignments) == 1 and isinstance(assignments[0].value, ast.Dict),
            "production ARM pin map declaration differs")
    mapping = assignments[0].value
    runtime = [value for key, value in zip(mapping.keys, mapping.values)
               if isinstance(key, ast.Constant) and key.value == "runtime"]
    require(len(runtime) == 1 and isinstance(runtime[0], ast.Dict),
            "production Runtime source pin map differs")
    fields = [value for key, value in zip(runtime[0].keys, runtime[0].values)
              if isinstance(key, ast.Name) and key.id == "EXPORTER"]
    require(len(fields) == 1 and isinstance(fields[0], ast.Constant)
            and fields[0].value == old_digest, "production exporter pin binding differs")
    fields[0].value = new_digest
    require(ast.dump(tree) == ast.dump(ast.parse(projected)),
            "production qualification changed outside its exporter digest")
    return projected.encode("utf-8")

def command_environment():
    """Drop only the two observed setup-python build/search overrides."""
    environment = os.environ.copy()
    removed = [name for name in ("LD_LIBRARY_PATH", "PKG_CONFIG_PATH") if name in environment]
    for name in removed:
        del environment[name]
    return environment, removed

def run_command(argv, cwd, output, label, deadline, cap=45):
    destination = output / "commands" / label
    destination.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    environment, removed = command_environment()
    row = {"argv": argv, "cwd": str(cwd), "maximum_seconds": cap, "returncode": None, "timed_out": False,
           "removed_setup_python_environment_keys": removed}
    try:
        with (destination / "stdout").open("xb") as stdout, (destination / "stderr").open("xb") as stderr:
            try:
                result = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                    timeout=remaining(deadline, cap), env=environment)
                row["returncode"] = result.returncode
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                raise
    finally:
        row["elapsed_seconds"] = time.monotonic() - started
        for stream in ("stdout","stderr"):
            if (destination / stream).exists(): row[stream] = pin((destination / stream).read_bytes())
        create(destination / "COMMAND.json", encoded(row))
    require(row["returncode"] == 0, "official command failed: " + label)
    return (destination / "stdout").read_bytes()
def child_generate(root, core, output, deadline):
    permitted, sync = allowed(root)
    sync.check_source_revision(core, CORE)
    require(git(core, "rev-parse", "HEAD^{tree}").decode().strip() == CORE_TREE, "Core tree differs")
    originals = {name: (root / name).read_bytes() for name in
                 set(JSON_PINS) | set(LITERALS) | {ARM_EXPORTER, ARM_QUALIFICATION, REGISTRY_INPUTS, REGISTRY_AUTHOR}}
    for name, raw in originals.items():
        require(raw == git(root, "show", BASE + ":" + name), "original production leaf differs: " + name)
    raw = run_command([sys.executable,"-B","-E","-s","-m","hepta.hia_agent_worker","--installation-manifest"],
                      core, output, "default-worker-observation", deadline, 45)
    require(len(raw) <= 65536, "default Worker observation exceeds its original JSON bound")
    worker = json.loads(raw, object_pairs_hook=sync._unique_object, parse_constant=sync._invalid_constant)
    require(type(worker) is dict and set(worker) == {"worker_sha256","backend_sha256","catalog_sha256"}
            and all(type(x) is str and re.fullmatch("[0-9a-f]{64}",x) for x in worker.values()),
            "default Worker observation has unexpected fields")
    require(pin((core / "examples/hia_bootstrap/selfhost.hepta").read_bytes()) == {
        "bytes": 468872,
        "sha256": "30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"},
        "fixed Worker compiler source changed; a new source/image relation is required")
    catalog = (core / sync.SOURCE_CATALOG).read_bytes()
    registry = (core / "docs/HIA_LANGUAGE_REGISTRY.json").read_bytes()
    support = (core / "docs/HIA_SELFHOST_CORE_SUPPORT.json").read_bytes()
    require(worker["catalog_sha256"] == pin(catalog)["sha256"], "default Worker catalog differs from full source")
    pair = json.loads(originals[PAIR]); release = json.loads(originals[RELEASE]); formal = json.loads(originals[FORMAL])
    require(pair["hepta_source_sha"] == release["core"]["commit"] == formal["core_commit"] == OLD_CORE,
            "original current Core pins disagree")
    require(pair["production_activated"] is False and formal["receipt_authorizes_execution"] is False
            and formal["full_language_formally_proved"] is False, "original qualification scope differs")
    pair.update(hepta_source_sha=CORE, catalog_bytes=len(catalog), catalog_sha256=pin(catalog)["sha256"],
                language_registry_sha256=pin(registry)["sha256"], selfhost_support_sha256=pin(support)["sha256"],
                default_worker_installation=worker)
    release["core"].update(commit=CORE, tree=CORE_TREE)
    formal["core_commit"] = CORE
    workflow = (core / formal["workflow"]["path"]).read_bytes()
    formal["workflow"].update(pin(workflow))
    mutations = {PAIR: encoded(pair), RELEASE: encoded(release), FORMAL: encoded(formal)}
    for name, count in LITERALS.items():
        require(originals[name].count(OLD_CORE.encode()) == count, "original active literal count differs: " + name)
        mutations[name] = originals[name].replace(OLD_CORE.encode(), CORE.encode())
    mutations[ARM_EXPORTER] = project_arm_sources(originals[ARM_EXPORTER])
    mutations[ARM_QUALIFICATION] = project_arm_qualification(
        originals[ARM_QUALIFICATION], originals[ARM_EXPORTER], mutations[ARM_EXPORTER])
    # Only the already-reviewed current Core literal changes in this HIA input.
    # Every other manifest member, source domain, predecessor and scope stays exact.
    reviewed = json.loads(originals[REGISTRY_INPUTS],
                         object_pairs_hook=sync._unique_object,
                         parse_constant=sync._invalid_constant)
    require(encoded(reviewed) == originals[REGISTRY_INPUTS],
            "reviewed input manifest must retain its complete canonical bytes")
    profile_path = "hia/" + REGISTRY_PROFILE
    prior_profile = {**pin(originals[profile_path]),
                     "git_blob": blob(originals[profile_path]), "mode": 0o644}
    require(reviewed["files"][REGISTRY_PROFILE] == prior_profile,
            "original profile does not match the complete reviewed input")
    reviewed["files"][REGISTRY_PROFILE] = {
        **pin(mutations[profile_path]), "git_blob": blob(mutations[profile_path]), "mode": 0o644}
    mutations[REGISTRY_INPUTS] = encoded(reviewed)
    restored = json.loads(mutations[REGISTRY_INPUTS])
    restored["files"][REGISTRY_PROFILE] = prior_profile
    require(encoded(restored) == originals[REGISTRY_INPUTS],
            "reviewed input projection changed another original field")
    before_pin = "INPUTS_PIN = " + repr(pin(originals[REGISTRY_INPUTS])) + "\n"
    after_pin = "INPUTS_PIN = " + repr(pin(mutations[REGISTRY_INPUTS])) + "\n"
    author_before = originals[REGISTRY_AUTHOR].decode("utf-8")
    require(author_before.count(before_pin) == 1 and before_pin != after_pin,
            "original registry author input pin is not the complete selected preimage")
    author_after = author_before.replace(before_pin, after_pin, 1)
    require(author_after.count(after_pin) == 1
            and author_after.replace(after_pin, before_pin, 1) == author_before,
            "registry author changed outside its exact input pin")
    mutations[REGISTRY_AUTHOR] = author_after.encode("utf-8")
    for name, payload in mutations.items():
        require((root / name).read_bytes() == originals[name], "production preimage changed: " + name)
        sync._replace_if_different(root / name, payload)
    create(output / "PIN_PROJECTIONS.json", encoded([
        {"path": name, "before": pin(originals[name]), "after": pin(raw),
         "before_base64": base64.b64encode(originals[name]).decode(),
         "after_base64": base64.b64encode(raw).decode()} for name, raw in sorted(mutations.items())]))
    for action in ("--write", "--check"):
        run_command([sys.executable, "-I", "-B", str(root / REGISTRY_AUTHOR),
                     "--source", str(root / "hia"), action],
                    root, output, "registry-source-" + action[2:], deadline, 45)
    for label, mode in (("default",None),("macos",sync.MACOS_SCALAR_MODE),("linux-owned",sync.LINUX_OWNED_MODE)):
        for action in ("--write","--check"):
            argv = [sys.executable,"-I","-B","scripts/sync_hia_catalog.py",action,
                    "--hepta-root",str(core),"--expected-hepta-sha",CORE]
            if mode is not None: argv += ["--execution-mode",mode]
            run_command(argv, root, output, "catalog-"+label+"-"+action[2:], deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/sync_hia_module_sources.py",action,
                     "--hepta-root",str(core),"--expected-hepta-sha",CORE],
                    root, output, "module-source-"+action[2:], deadline, 45)
    run_command([sys.executable,"-I","-B","scripts/check_hia_source_pair.py","--hepta-root",str(core),
                 "--observe-default-worker"], root, output, "complete-pair-observation", deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/generate_hia_product_ancestry.py",
                     "--runtime-source",str(root),action], root, output, "ancestry-"+action[2:], deadline, 20)
    for script, label in (("tools/generate_hia_language_registry.py","core-language-registry"),
                          ("tools/generate_hia_selfhost_contract.py","core-selfhost-support")):
        run_command([sys.executable,"-I","-B",script,"--check"], core, output, label, deadline, 45)
    create(output / "GENERATION.json", encoded({"status":"PUBLIC_SOURCE_GENERATION_COMPLETED",
        "core_commit":CORE,"core_tree":CORE_TREE,"allowed_output_paths":sorted(permitted),
        "retained_23_author_gate_executed":False,"native_or_mcp_qualified":False,"final_tuple":None}))
def allowed_refresh(root):
    names, sync = allowed(root)
    return names | set(REFRESH_LEDGER_OUTPUTS), sync

def child_refresh_same_core(root, core, output, deadline):
    permitted, sync = allowed_refresh(root)
    sync.check_source_revision(core, CORE)
    require(git(core, "rev-parse", "HEAD^{tree}").decode().strip() == CORE_TREE, "Core tree differs")
    originals = {name: (root / name).read_bytes() for name in
                 set(JSON_PINS) | set(LITERALS) | {ARM_EXPORTER, ARM_QUALIFICATION, REGISTRY_INPUTS, REGISTRY_AUTHOR}}
    for name, raw in originals.items():
        require(raw == git(root, "show", BASE + ":" + name), "original production leaf differs: " + name)
    raw = run_command([sys.executable,"-B","-E","-s","-m","hepta.hia_agent_worker","--installation-manifest"],
                      core, output, "default-worker-observation", deadline, 45)
    require(len(raw) <= 65536, "default Worker observation exceeds its original JSON bound")
    worker = json.loads(raw, object_pairs_hook=sync._unique_object, parse_constant=sync._invalid_constant)
    require(type(worker) is dict and set(worker) == {"worker_sha256","backend_sha256","catalog_sha256"}
            and all(type(x) is str and re.fullmatch("[0-9a-f]{64}",x) for x in worker.values()),
            "default Worker observation has unexpected fields")
    require(pin((core / "examples/hia_bootstrap/selfhost.hepta").read_bytes()) == {
        "bytes": 468872,
        "sha256": "30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"},
        "fixed Worker compiler source changed; a new source/image relation is required")
    catalog = (core / sync.SOURCE_CATALOG).read_bytes()
    registry = (core / "docs/HIA_LANGUAGE_REGISTRY.json").read_bytes()
    support = (core / "docs/HIA_SELFHOST_CORE_SUPPORT.json").read_bytes()
    require(worker["catalog_sha256"] == pin(catalog)["sha256"], "default Worker catalog differs from full source")
    pair = json.loads(originals[PAIR]); release = json.loads(originals[RELEASE]); formal = json.loads(originals[FORMAL])
    require(pair["hepta_source_sha"] == release["core"]["commit"] == formal["core_commit"] == CORE
            and release["core"]["tree"] == CORE_TREE, "selected current Core pins disagree")
    require(pair["production_activated"] is False and formal["receipt_authorizes_execution"] is False
            and formal["full_language_formally_proved"] is False, "original qualification scope differs")
    require(pair["catalog_bytes"] == len(catalog) and pair["catalog_sha256"] == pin(catalog)["sha256"]
            and pair["language_registry_sha256"] == pin(registry)["sha256"]
            and pair["selfhost_support_sha256"] == pin(support)["sha256"]
            and pair["default_worker_installation"] == worker,
            "same-Core source documents or actual Worker installation differ")
    workflow = (core / formal["workflow"]["path"]).read_bytes()
    require({name: formal["workflow"][name] for name in ("bytes", "sha256")} == pin(workflow),
            "same-Core formal workflow differs from the selected source")
    for name, count in LITERALS.items():
        require(originals[name].count(CORE.encode()) == count, "current active literal count differs: " + name)
    reviewed = json.loads(originals[REGISTRY_INPUTS],
                         object_pairs_hook=sync._unique_object,
                         parse_constant=sync._invalid_constant)
    require(encoded(reviewed) == originals[REGISTRY_INPUTS],
            "reviewed input manifest must retain its complete canonical bytes")
    profile_path = "hia/" + REGISTRY_PROFILE
    require(reviewed["files"][REGISTRY_PROFILE] == {
        **pin(originals[profile_path]), "git_blob": blob(originals[profile_path]), "mode": 0o644},
        "current profile does not match the complete reviewed input")
    selected_pin = "INPUTS_PIN = " + repr(pin(originals[REGISTRY_INPUTS])) + "\n"
    require(originals[REGISTRY_AUTHOR].decode("utf-8").count(selected_pin) == 1,
            "current registry author is not bound to the complete selected input")
    create(output / "PIN_PROJECTIONS.json", encoded([]))
    for action in ("--write", "--check"):
        run_command([sys.executable, "-I", "-B", str(root / REGISTRY_AUTHOR),
                     "--source", str(root / "hia"), action],
                    root, output, "registry-source-" + action[2:], deadline, 45)
    for label, mode in (("default",None),("macos",sync.MACOS_SCALAR_MODE),("linux-owned",sync.LINUX_OWNED_MODE)):
        for action in ("--write","--check"):
            argv = [sys.executable,"-I","-B","scripts/sync_hia_catalog.py",action,
                    "--hepta-root",str(core),"--expected-hepta-sha",CORE]
            if mode is not None: argv += ["--execution-mode",mode]
            run_command(argv, root, output, "catalog-"+label+"-"+action[2:], deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/sync_hia_module_sources.py",action,
                     "--hepta-root",str(core),"--expected-hepta-sha",CORE],
                    root, output, "module-source-"+action[2:], deadline, 45)
    run_command([sys.executable,"-I","-B","scripts/check_hia_source_pair.py","--hepta-root",str(core),
                 "--observe-default-worker"], root, output, "complete-pair-observation", deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/generate_hia_product_ancestry.py",
                     "--runtime-source",str(root),action], root, output, "ancestry-"+action[2:], deadline, 20)
    for script, label in (("tools/generate_hia_language_registry.py","core-language-registry"),
                          ("tools/generate_hia_selfhost_contract.py","core-selfhost-support")):
        run_command([sys.executable,"-I","-B",script,"--check"], core, output, label, deadline, 45)
    for label, extra in (("current", []), ("original-discovery", [
            "--environment", "docs/qualification/rea-original-discovery-20261225/ENVIRONMENT.json",
            "--ledger", "docs/qualification/rea-original-discovery-20261225/LEDGER.json"])):
        for action in ("refresh-mapping", "check-mapping"):
            run_command([sys.executable, "-I", "-B", "scripts/rea_compatibility_ledger.py", action, *extra],
                        root, output, "rea-" + label + "-" + action, deadline, 45)
    for name, raw in originals.items():
        require((root / name).read_bytes() == raw,
                "same-Core refresh changed a fixed production input: " + name)
    create(output / "GENERATION.json", encoded({"status":"PUBLIC_SOURCE_GENERATION_COMPLETED",
        "core_commit":CORE,"core_tree":CORE_TREE,"allowed_output_paths":sorted(permitted),
        "retained_23_author_gate_executed":False,"native_or_mcp_qualified":False,"final_tuple":None}))

def child_controls(root, core, output, deadline):
    commands = [
        ("source-pair-controls",["scripts/test_hia_source_pair.py","-v"]),
        ("catalog-controls",["-m","unittest","discover","-s","scripts","-p","test_sync_hia_catalog.py","-v"]),
        ("module-registry-controls",["tests/test_hia_module_source_registry.py","-v"]),
        ("explicit-product-controls",["tests/test_hia_explicit_product_integration.py","-v"]),
        ("formal-pair-controls",["tests/test_hia_release_formal.py","RepositoryFormalPairControls.test_repository_formal_selection_matches_the_active_release_pair","-v"]),
        ("source-import-controls",["tests/test_hia_native_helper_mcp_integration.py","-v"]),
    ]
    for label, args in commands:
        run_command([sys.executable,"-I","-B",*args], root, output, label, deadline, 180)
        check_control_output(output, label)
    create(output / "CONTROLS.json", encoded({"status":"SELECTED_ORIGINAL_SOURCE_CONTROLS_COMPLETED",
        "commands":[name for name,_ in commands],"native_or_mcp_qualified":False,"final_tuple":None}))

def child_controls_refresh(root, core, output, deadline):
    # Original six commands and every original natural source control run first.
    child_controls(root, core, output, deadline)
    results = []
    for spec in REFRESH_CONTROL_SPECS:
        raw = (root / spec["path"]).read_bytes()
        require({**pin(raw), "git_blob": blob(raw)} == spec["source"], "repair control source differs")
        run_command([sys.executable, "-I", "-B", spec["path"], "-v"],
                    root, output, spec["label"], deadline, 180)
        stderr = (output / "commands" / spec["label"] / "stderr").read_bytes().decode("utf-8")
        counts = re.findall(r"(?m)^Ran ([0-9]+) tests? in ", stderr)
        ids = re.findall(r"(?m)^test_[^\n]*?\((__main__\.[A-Za-z_][A-Za-z_0-9]*\.test_[A-Za-z_0-9]+)\) \.\.\. ok$", stderr)
        require(counts == [str(spec["count"])] and re.search(r"(?m)^OK\s*$", stderr)
                and "skipped=" not in stderr and sorted(ids) == spec["ids"]
                and len(ids) == len(set(ids)), "complete repair control domain differs: " + spec["label"])
        require((root / spec["path"]).read_bytes() == raw, "repair control source changed")
        results.append({"label": spec["label"], "count": spec["count"], "ids": ids, "source": spec["source"]})
    create(output / "commands" / "same-core-repair-control-domain.json", encoded({
        "mode": SAME_CORE_MODE, "status": "PASS", "original_source_controls_replaced": False,
        "original_outer_count": 520, "original_nested_count": 16, "additional_count": 70,
        "controls": results, "host_or_service_qualified": False}))

def check_control_output(output, label):
    raw = (output / "commands" / label / "stderr").read_bytes()
    text = raw.decode("utf-8")
    counts = re.findall(r"(?m)^Ran ([0-9]+) tests? in ", text)
    require(counts and int(counts[-1]) == CONTROL_COUNTS[label]
            and re.search(r"(?m)^OK\s*$", text)
            and "skipped=" not in text,
            "complete original control outcome or count differs: " + label)

def run_source_control_commands(root, output, commands, deadline):
    """Keep the four original controls within two slots and one owner deadline."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Lock
    priority = ("reviewed-source-refusal-controls", "current-registration-controls",
                "arm-source-qualification-controls", "arm-exporter-controls")
    require(len(commands) == 4 and {label for label, _ in commands} == set(priority),
            "source control command labels differ")
    by_label = dict(commands)
    trace_lock, sequence = Lock(), 0
    def trace(event, **fields):
        nonlocal sequence
        with trace_lock:
            print(json.dumps({"schema": "hepta.runtime.source-control-schedule.v1",
                              "sequence": sequence, "event": event,
                              "observed_monotonic": time.monotonic(),
                              "absolute_deadline": deadline, **fields}, sort_keys=True), flush=True)
            sequence += 1
    trace("configured", maximum_concurrent_commands=2, submission_order=list(priority))
    def execute(label, args):
        started = time.monotonic()
        status = "FAILED"
        trace("started", label=label)
        try:
            run_command([sys.executable, "-I", "-B", *args], root, output, label, deadline, 180)
            check_control_output(output, label)
            status = "COMPLETED"
        finally:
            trace("finished", label=label, status=status,
                  elapsed_seconds=time.monotonic() - started)
    failures = []
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [(label, executor.submit(execute, label, by_label[label])) for label in priority]
        for label, future in futures:
            try:
                future.result()
            except Exception as error:
                failures.append((label, error))
    if failures:
        raise RuntimeError("original source control groups failed: " +
                           ", ".join(label for label, _ in failures)) from failures[0][1]
    remaining(deadline, 180)

def child_source_controls(root, core, output, deadline):
    fixture = output.parent / "historical-source-fixture"
    require(not fixture.exists(), "fresh historical source fixture required")
    historical = root.parent / "historical"
    require(git(historical, "rev-parse", "HEAD").decode().strip()
            == "8dadd4d2a2beb46cbe730bfeca941320ffdcf712"
            and git(historical, "rev-parse", "HEAD^{tree}").decode().strip()
            == "1f0a999685fd85e853d28cb5774e5f025bd49c38",
            "actual original historical source donor differs")
    run_command([sys.executable, "-I", "-B", str(root / REGISTRY_AUTHOR),
                 "--source", str(root / "hia"), "--prepare-historical-fixture", str(fixture),
                 "--historical-git-root", str(historical)],
                root, output, "original-historical-source-preparation", deadline, 90)
    commands = [
        ("current-registration-controls", ["scripts/test_hia_current_source_registry.py", "-v"]),
        ("reviewed-source-refusal-controls", [REGISTRY_AUTHOR.replace("integrate_source.py", "source_controls.py"),
                                              "--historical-fixture", str(fixture / "MANIFEST.json")]),
        ("arm-source-qualification-controls", ["tests/test_hia_arm64_github_qualification.py", "-v"]),
        ("arm-exporter-controls", ["tests/test_hia_arm64_subject_export.py", "-v"]),
    ]
    run_source_control_commands(root, output, commands, deadline)
    create(output / "SOURCE_CONTROLS.json", encoded({
        "status": "SELECTED_ORIGINAL_SOURCE_CONTROLS_COMPLETED",
        "commands": [label for label, _ in commands],
        "outer_control_counts": {label: CONTROL_COUNTS[label] for label, _ in commands},
        "historical_predecessor_controls": 16,
        "native_or_mcp_qualified": False, "final_tuple": None}))

def emit_generation_originals(root, output, report, files, deadline):
    """Return complete selected originals; keep the full archive as an artifact."""
    selected = []
    for name in ("REPORT.json", "GENERATION.json", "CONTROLS.json", "SOURCE_CONTROLS.json",
                 "PUBLICATION.json", "PIN_PROJECTIONS.json", "ERROR.txt"):
        path = output / name
        if path.exists():
            selected.append((name, path, None))
    for name in ("commands", "steps", "logs", "owners"):
        directory = output / name
        if directory.exists():
            for path in sorted(directory.rglob("*")):
                if path.is_file() or path.is_symlink():
                    selected.append((path.relative_to(output).as_posix(), path, None))
    for row in files:
        selected.append(("payload/" + row["path"], root / row["path"], row["after"]))
    require(len(selected) <= 2048 and len({name for name, _, _ in selected}) == len(selected),
            "original console file domain exceeds its bound or duplicates")
    total, records = 0, []
    for name, path, expected in selected:
        remaining(deadline, 30)
        before = physical(path.lstat())
        require(path.resolve(strict=True) == path and not path.is_symlink()
                and stat.S_ISREG(before[2]) and before[3] == 1
                and 0 <= before[6] <= 8 << 20,
                "complete original regular file identity or byte bound differs")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            require(physical(os.fstat(descriptor)) == before, "original descriptor differs")
            parts, count = [], 0
            while True:
                block = os.read(descriptor, 1 << 20)
                if not block:
                    break
                count += len(block)
                require(count <= before[6], "original grew during console capture")
                parts.append(block)
            raw = b"".join(parts)
            require(len(raw) == before[6]
                    and physical(os.fstat(descriptor)) == physical(path.lstat()) == before,
                    "complete original changed during console capture")
        finally:
            os.close(descriptor)
        reference = pin(raw)
        if expected is not None:
            require(reference == {key: expected[key] for key in ("bytes", "sha256")}
                    and blob(raw) == expected["git_blob"], "generated payload original differs")
        total += len(raw)
        require(total <= 32 << 20, "complete console original byte bound exceeded")
        record = {"path": name, **reference}
        print("HIA_P1_PAIR_ORIGINAL_BEGIN " + json.dumps(record, sort_keys=True), flush=True)
        data = base64.b64encode(raw).decode("ascii")
        for offset in range(0, len(data), 4096):
            remaining(deadline, 30)
            print("HIA_P1_PAIR_ORIGINAL_CHUNK " + str(offset) + " " + data[offset:offset+4096],
                  flush=True)
        print("HIA_P1_PAIR_ORIGINAL_END", flush=True)
        records.append(record)
    remaining(deadline, 30)
    print("HIA_P1_PAIR_ORIGINALS_TERMINAL " + json.dumps({
        "status": report["status"], "runtime": report["input_runtime"], "core": CORE,
        "files": records, "total_bytes": total,
        "complete_source_snapshots_retained_in_artifact": True,
        "source_generation_only": True, "native_or_mcp_qualified": False, "final_tuple": None,
    }, sort_keys=True), flush=True)

def original_source_check(root, scripts):
    code = ("import json,sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
            "import local_qualification as q; p=Path(sys.argv[2]); "
            "q.assert_no_executable_checkout_config(p); "
            "print(json.dumps(q.check_source_bytes(p)))")
    result = subprocess.run([sys.executable,"-I","-B","-S","-c",code,str(scripts),str(root)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45,
        env={"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"})
    require(result.returncode == 0,"complete original source boundary refused: "+result.stderr.decode(errors="replace")[:2000])
    return json.loads(result.stdout)

def outer(args):
    started = time.monotonic(); whole_deadline = started + 570
    root, core, output = (Path(v).resolve(strict=True) for v in (args.runtime,args.core,args.output_parent))
    output = output / "source-pair-generation"
    require(not output.exists(), "fresh cloud evidence directory required")
    output.mkdir(mode=0o700)
    for name in ("steps","logs"): (output / name).mkdir(mode=0o700)
    report = {"schema":"hepta.runtime.current-main-cloud-source-pair.v1","status":"FAIL",
        "base_runtime":BASE,"input_runtime":args.expected_runtime,"core_commit":CORE,"core_tree":CORE_TREE,
        "retained_23_author_gate_executed":False,"complete_201_17_installation_executed":False,
        "native_or_mcp_qualified":False,"ordinary_source19_qualified":False,"final_tuple":None,
        "owner_seconds":180,"cleanup_seconds":3,"whole_seconds":570,"owners":[],"closure":[],"error":None}
    before = core_before = frozen = None
    files = []
    original_head = original_core_head = None
    boundary = formal = local = None
    try:
        require(sys.version_info[:2] == (3,14) and sys.platform == "linux"
                and os.uname().machine == "x86_64", "Python3.14 Linux x86_64 required")
        require(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime"
                and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "private candidate branch differs")
        require(re.fullmatch("[0-9a-f]{40}", args.expected_runtime or "")
                and re.fullmatch("[0-9a-f]{40}", CORE)
                and re.fullmatch("[0-9a-f]{40}", CORE_TREE),
                "exact Runtime event and selected Core commit/tree required")
        original_head = git(root,"rev-parse","HEAD").decode().strip()
        original_core_head = git(core,"rev-parse","HEAD").decode().strip()
        require(original_head == args.expected_runtime and original_core_head == CORE, "actual checkout identity differs")
        require(git(root,"show","-s","--format=%P","HEAD").decode().strip() == SEED_PARENT,
                "generation seed must have the exact reviewed predecessor as its sole parent")
        git(root, "merge-base", "--is-ancestor", BASE, "HEAD")
        require(git(core,"rev-parse","HEAD^{tree}").decode().strip() == CORE_TREE, "complete Core tree identity differs")
        sys.path.insert(0,str(root/"scripts"))
        import source_byte_boundary as boundary
        import local_qualification as local
        formal = load("_cloud_original_owner_caller",root/"scripts/hia_release_formal.py")
        report["runtime_source_before"] = original_source_check(root,root/"scripts")
        report["core_source_before"] = original_source_check(core,root/"scripts")
        before = snapshot(root,boundary,whole_deadline); core_before = snapshot(core,boundary,whole_deadline)
        create(output/"RUNTIME_BEFORE.json",encoded(before)); create(output/"CORE_BEFORE.json",encoded(core_before))
        permitted, _ = allowed(root)
        report["allowed_output_paths"] = sorted(permitted)
        for index, action in enumerate(("generate","controls","source-controls"),1):
            limit = min(time.monotonic()+180,whole_deadline)
            command = [sys.executable,"-I","-B",str(Path(__file__).resolve()),
                "--child",action,"--runtime",str(root),"--core",str(core),"--output-parent",str(output),
                "--deadline-ns",str(int(limit*1e9))]
            step = {"index":index,"name":"Prospective cloud "+action,
                    "run":"set -euo pipefail\n" + shlex.join(command) + "\n","env":{}}
            row = formal.execute_step(step,root,output,os.environ.copy(),CORE,output,
                                      os.environ.get("GITHUB_RUN_ATTEMPT","1"),limit)
            report["owners"].append(row)
            require(row["returncode"] == 0 and row["error"] is None and not row["interrupted"]
                    and row["leader_reaped"] and row["observed_echild"]
                    and row["group_remaining"] is False, "original bounded owner failed: " + action)
            current = snapshot(root,boundary,whole_deadline)
            require(set(current) == set(before), "source member set changed")
            if action == "generate":
                changed = sorted(name for name in before if current[name] != before[name])
                require(set(changed) <= permitted, "generator changed an undeclared source path")
                frozen = current
                create(output/"RUNTIME_GENERATED.json",encoded(frozen))
            else:
                require(current == frozen, "read-only control changed generated source bytes or physical identity")
        report["status"] = "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION"
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
        create(output/"ERROR.txt",traceback.format_exc().encode())
    finally:
        if before is not None and boundary is not None:
            try:
                after = snapshot(root,boundary,whole_deadline)
                create(output/"RUNTIME_AFTER.json",encoded(after))
                permitted, _ = allowed(root)
                require(set(after) == set(before), "final source member set differs")
                require(all(after[n] == before[n] for n in before if n not in permitted),
                        "immutable Runtime source closure differs")
                if frozen is not None: require(after == frozen, "generated Runtime tail closure differs")
                require(not git(root,"ls-files","--others","--exclude-standard","-z"), "new untracked Runtime source appeared")
                require(git(root,"rev-parse","HEAD").decode().strip() == original_head, "Runtime HEAD changed")
            except BaseException as error: report["closure"].append("runtime: "+str(error))
        if core_before is not None and boundary is not None:
            try:
                report["core_source_after"] = original_source_check(core,root/"scripts")
                core_after = snapshot(core,boundary,whole_deadline)
                create(output/"CORE_AFTER.json",encoded(core_after))
                require(core_after == core_before, "complete immutable Core source closure differs")
                require(git(core,"rev-parse","HEAD").decode().strip() == original_core_head, "Core HEAD changed")
            except BaseException as error: report["closure"].append("core: "+str(error))
        if report["closure"]: report["status"] = "FAIL"
        report["elapsed_seconds"] = time.monotonic()-started
        if report["elapsed_seconds"] > 570:
            report["closure"].append("whole570 exhausted"); report["status"]="FAIL"
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        try:
            changed = sorted(name for name in before if frozen[name] != before[name])
            require(set(JSON_PINS) | set(LITERALS) <= set(changed), "nine required active pin leaves were not all changed")
            files = []
            for name in changed:
                raw, mode = boundary.read_indexed_file(root,name.encode())
                require(pin(raw) == {k:frozen[name][k] for k in ("bytes","sha256")}, "publication output changed")
                files.append({"path":name,"mode":before[name]["mode"],
                    "before":{k:before[name][k] for k in ("bytes","sha256","git_blob")},
                    "after":{**pin(raw),"git_blob":blob(raw)}})
            publication = {"schema":"hepta.runtime.prospective-cloud-publication.v1",
                "generation_parent":original_head,"runtime_base":BASE,"core_commit":CORE,"core_tree":CORE_TREE,
                "source_generation_only":True,"final_tuple":None,"files":files,
                "before_rows":pin(encoded(before)),"after_rows":pin(encoded(frozen))}
            create(output/"PUBLICATION.json",encoded(publication))
            archive = output/"PUBLICATION_PAYLOAD.zip"
            with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as writer:
                writer.writestr("PUBLICATION.json",encoded(publication))
                for row in files:
                    raw, _ = boundary.read_indexed_file(root,row["path"].encode())
                    require(pin(raw) == {k:row["after"][k] for k in ("bytes","sha256")}, "payload changed before ZIP")
                    writer.writestr("payload/"+row["path"],raw)
            with zipfile.ZipFile(archive) as reader: require(reader.testzip() is None,"publication ZIP CRC differs")
            remaining(whole_deadline,30)
            report["publication_payload"] = {"path":str(archive),**pin(archive.read_bytes())}
            report["publication_file_count"] = len(files)
        except BaseException as error:
            report["status"]="FAIL"; report["closure"].append("publication: "+str(error))
    report["elapsed_seconds"]=time.monotonic()-started
    if report["elapsed_seconds"] > 570:
        report["closure"].append("whole570 exhausted while sealing publication"); report["status"]="FAIL"
    create(output/"REPORT.json",encoded(report))
    print(json.dumps({k:report[k] for k in ("schema","status","input_runtime","core_commit","elapsed_seconds","closure","error")},sort_keys=True))
    emit_generation_originals(root, output, report, files, whole_deadline)
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        remaining(whole_deadline, 30)
        return 0
    for row in report["owners"]:
        for name in ("stdout","stderr"):
            path=output/row[name]
            if path.exists(): print(path.name+":\n"+path.read_text(errors="replace")[-8000:])
    return 1
def outer_refresh_same_core(args):
    started = time.monotonic(); whole_deadline = started + 570
    root, core, output = (Path(v).resolve(strict=True) for v in (args.runtime,args.core,args.output_parent))
    output = output / "source-pair-generation"
    require(not output.exists(), "fresh cloud evidence directory required")
    output.mkdir(mode=0o700)
    for name in ("steps","logs"): (output / name).mkdir(mode=0o700)
    report = {"schema":"hepta.runtime.current-main-cloud-source-pair.v1","status":"FAIL",
        "base_runtime":BASE,"input_runtime":args.expected_runtime,"core_commit":CORE,"core_tree":CORE_TREE,
        "retained_23_author_gate_executed":False,"complete_201_17_installation_executed":False,
        "native_or_mcp_qualified":False,"ordinary_source19_qualified":False,"final_tuple":None,
        "owner_seconds":180,"cleanup_seconds":3,"whole_seconds":570,"owners":[],"closure":[],"error":None,
        "generation_mode":SAME_CORE_MODE,"same_core_source":SAME_CORE_SOURCE}
    before = core_before = frozen = None
    files = []
    original_head = original_core_head = None
    boundary = formal = local = None
    try:
        require(sys.version_info[:2] == (3,14) and sys.platform == "linux"
                and os.uname().machine == "x86_64", "Python3.14 Linux x86_64 required")
        require(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime"
                and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "private candidate branch differs")
        require(re.fullmatch("[0-9a-f]{40}", args.expected_runtime or "")
                and re.fullmatch("[0-9a-f]{40}", CORE)
                and re.fullmatch("[0-9a-f]{40}", CORE_TREE),
                "exact Runtime event and selected Core commit/tree required")
        original_head = git(root,"rev-parse","HEAD").decode().strip()
        original_core_head = git(core,"rev-parse","HEAD").decode().strip()
        require(original_head == args.expected_runtime and original_core_head == CORE, "actual checkout identity differs")
        require(git(root,"show","-s","--format=%P","HEAD").decode().strip() == SEED_PARENT,
                "generation seed must have the exact reviewed predecessor as its sole parent")
        git(root, "merge-base", "--is-ancestor", BASE, "HEAD")
        require(git(core,"rev-parse","HEAD^{tree}").decode().strip() == CORE_TREE, "complete Core tree identity differs")
        sys.path.insert(0,str(root/"scripts"))
        import source_byte_boundary as boundary
        import local_qualification as local
        formal = load("_cloud_original_owner_caller",root/"scripts/hia_release_formal.py")
        report["runtime_source_before"] = original_source_check(root,root/"scripts")
        report["core_source_before"] = original_source_check(core,root/"scripts")
        before = snapshot(root,boundary,whole_deadline); core_before = snapshot(core,boundary,whole_deadline)
        create(output/"RUNTIME_BEFORE.json",encoded(before)); create(output/"CORE_BEFORE.json",encoded(core_before))
        permitted, _ = allowed_refresh(root)
        report["allowed_output_paths"] = sorted(permitted)
        for index, action in enumerate(("generate","controls","source-controls"),1):
            limit = min(time.monotonic()+180,whole_deadline)
            command = [sys.executable,"-I","-B",str(Path(__file__).resolve()),
                "--child",action,"--runtime",str(root),"--core",str(core),"--output-parent",str(output),
                "--deadline-ns",str(int(limit*1e9)),"--refresh-same-core"]
            step = {"index":index,"name":"Prospective cloud "+action,
                    "run":"set -euo pipefail\n" + shlex.join(command) + "\n","env":{}}
            row = formal.execute_step(step,root,output,os.environ.copy(),CORE,output,
                                      os.environ.get("GITHUB_RUN_ATTEMPT","1"),limit)
            report["owners"].append(row)
            require(row["returncode"] == 0 and row["error"] is None and not row["interrupted"]
                    and row["leader_reaped"] and row["observed_echild"]
                    and row["group_remaining"] is False, "original bounded owner failed: " + action)
            current = snapshot(root,boundary,whole_deadline)
            require(set(current) == set(before), "source member set changed")
            if action == "generate":
                changed = sorted(name for name in before if current[name] != before[name])
                require(set(changed) <= permitted, "generator changed an undeclared source path")
                frozen = current
                create(output/"RUNTIME_GENERATED.json",encoded(frozen))
            else:
                require(current == frozen, "read-only control changed generated source bytes or physical identity")
        report["status"] = "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION"
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
        create(output/"ERROR.txt",traceback.format_exc().encode())
    finally:
        if before is not None and boundary is not None:
            try:
                after = snapshot(root,boundary,whole_deadline)
                create(output/"RUNTIME_AFTER.json",encoded(after))
                permitted, _ = allowed_refresh(root)
                require(set(after) == set(before), "final source member set differs")
                require(all(after[n] == before[n] for n in before if n not in permitted),
                        "immutable Runtime source closure differs")
                if frozen is not None: require(after == frozen, "generated Runtime tail closure differs")
                require(not git(root,"ls-files","--others","--exclude-standard","-z"), "new untracked Runtime source appeared")
                require(git(root,"rev-parse","HEAD").decode().strip() == original_head, "Runtime HEAD changed")
            except BaseException as error: report["closure"].append("runtime: "+str(error))
        if core_before is not None and boundary is not None:
            try:
                report["core_source_after"] = original_source_check(core,root/"scripts")
                core_after = snapshot(core,boundary,whole_deadline)
                create(output/"CORE_AFTER.json",encoded(core_after))
                require(core_after == core_before, "complete immutable Core source closure differs")
                require(git(core,"rev-parse","HEAD").decode().strip() == original_core_head, "Core HEAD changed")
            except BaseException as error: report["closure"].append("core: "+str(error))
        if report["closure"]: report["status"] = "FAIL"
        report["elapsed_seconds"] = time.monotonic()-started
        if report["elapsed_seconds"] > 570:
            report["closure"].append("whole570 exhausted"); report["status"]="FAIL"
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        try:
            changed = sorted(name for name in before if frozen[name] != before[name])
            fixed_inputs = set(JSON_PINS) | set(LITERALS) | {
                ARM_EXPORTER, ARM_QUALIFICATION, REGISTRY_INPUTS, REGISTRY_AUTHOR}
            require(all({key: frozen[name][key] for key in ("bytes", "sha256", "git_blob", "actual_git_blob")}
                        == {key: before[name][key] for key in ("bytes", "sha256", "git_blob", "actual_git_blob")}
                        for name in fixed_inputs), "same-Core publication changed a fixed production input")
            files = []
            for name in changed:
                raw, mode = boundary.read_indexed_file(root,name.encode())
                require(pin(raw) == {k:frozen[name][k] for k in ("bytes","sha256")}, "publication output changed")
                files.append({"path":name,"mode":before[name]["mode"],
                    "before":{k:before[name][k] for k in ("bytes","sha256","git_blob")},
                    "after":{**pin(raw),"git_blob":blob(raw)}})
            publication = {"schema":"hepta.runtime.prospective-cloud-publication.v1",
                "generation_parent":original_head,"runtime_base":BASE,"core_commit":CORE,"core_tree":CORE_TREE,
                "source_generation_only":True,"final_tuple":None,"files":files,
                "before_rows":pin(encoded(before)),"after_rows":pin(encoded(frozen))}
            create(output/"PUBLICATION.json",encoded(publication))
            archive = output/"PUBLICATION_PAYLOAD.zip"
            with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as writer:
                writer.writestr("PUBLICATION.json",encoded(publication))
                for row in files:
                    raw, _ = boundary.read_indexed_file(root,row["path"].encode())
                    require(pin(raw) == {k:row["after"][k] for k in ("bytes","sha256")}, "payload changed before ZIP")
                    writer.writestr("payload/"+row["path"],raw)
            with zipfile.ZipFile(archive) as reader: require(reader.testzip() is None,"publication ZIP CRC differs")
            remaining(whole_deadline,30)
            report["publication_payload"] = {"path":str(archive),**pin(archive.read_bytes())}
            report["publication_file_count"] = len(files)
        except BaseException as error:
            report["status"]="FAIL"; report["closure"].append("publication: "+str(error))
    report["elapsed_seconds"]=time.monotonic()-started
    if report["elapsed_seconds"] > 570:
        report["closure"].append("whole570 exhausted while sealing publication"); report["status"]="FAIL"
    create(output/"REPORT.json",encoded(report))
    print(json.dumps({k:report[k] for k in ("schema","status","input_runtime","core_commit","elapsed_seconds","closure","error")},sort_keys=True))
    emit_generation_originals(root, output, report, files, whole_deadline)
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        remaining(whole_deadline, 30)
        return 0
    for row in report["owners"]:
        for name in ("stdout","stderr"):
            path=output/row[name]
            if path.exists(): print(path.name+":\n"+path.read_text(errors="replace")[-8000:])
    return 1

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",required=True); parser.add_argument("--core",required=True)
    parser.add_argument("--output-parent",required=True); parser.add_argument("--expected-runtime")
    parser.add_argument("--child",choices=("generate","controls","source-controls")); parser.add_argument("--deadline-ns",type=int)
    parser.add_argument("--refresh-same-core", action="store_true")
    args=parser.parse_args()
    require(args.refresh_same_core is True, "explicit same-Core refresh profile required")
    if args.child:
        require(args.deadline_ns is not None,"actual owner deadline required")
        root,core,output=(Path(v).resolve(strict=True) for v in (args.runtime,args.core,args.output_parent))
        {"generate": child_refresh_same_core, "controls": child_controls_refresh,
         "source-controls": child_source_controls}[args.child](root, core, output, args.deadline_ns/1e9)
        return 0
    return outer_refresh_same_core(args)
if __name__=="__main__": raise SystemExit(main())
