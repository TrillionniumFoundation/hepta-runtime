# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct a complete reviewed product relation and execute original controls.

This is a source-only author/observer, not a native qualification. The original
assertions and their internal budgets remain unchanged. The reviewed fixture
and consumer successors have explicit whole-file inverse records. The enclosing
observer has a 300-second budget and 60 seconds per original module.
"""
from __future__ import annotations
from pathlib import Path
import argparse
import ast
import base64
import copy
import difflib
import gzip
import hashlib
import importlib.util
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback

INPUT = json.loads(r'''{"base_commit":"564ed860ddb3cd8561ce3255b3bc26050bbf7a12","base_names":[".agents/release.md",".github/hia-common-source-tuple.json",".github/hia-current-native-source-tuple.json",".github/scripts/hia_common_candidate.py",".github/scripts/hia_current_native_ci.py",".github/scripts/hia_current_native_run.py",".github/scripts/hia_current_native_summary.py",".github/scripts/hia_fusion_relation_pages.py",".github/scripts/hia_native_collector_transport.py",".github/scripts/hia_native_collector_workflow.py",".github/scripts/hia_native_filesystem_hex_profile.py",".github/scripts/hia_native_observer_pipeline.py",".github/scripts/hia_native_prepare.py",".github/scripts/hia_native_prepare_projection.json",".github/scripts/hia_native_prepare_transport.py",".github/scripts/hia_native_single_working_source.py",".github/scripts/hia_native_trace_environment.py",".github/scripts/hia_native_view_fixture_profile.py",".github/scripts/hia_runtime_fusion_source_relation.json",".github/scripts/hia_runtime_fusion_source_relation.pages/0000.json",".github/scripts/hia_runtime_fusion_source_relation.pages/0001.json",".github/scripts/hia_runtime_helper_source_relation.json",".github/scripts/hia_runtime_product_source_relation.json",".github/scripts/hia_shell_process_observer_pipeline.py",".github/scripts/hia_shell_process_observer_profile.py",".github/scripts/test_hia_current_native_ci.py",".github/scripts/test_hia_fusion_relation_integration.py",".github/scripts/test_hia_fusion_relation_pages.py",".github/scripts/test_hia_native_collector_transport.py",".github/scripts/test_hia_native_collector_workflow.py",".github/scripts/test_hia_native_filesystem_hex_profile.py",".github/scripts/test_hia_native_observer_pipeline.py",".github/scripts/test_hia_native_prepare.py",".github/scripts/test_hia_native_prepare_transport.py",".github/scripts/test_hia_native_single_working_source.py",".github/scripts/test_hia_native_view_fixture_profile.py",".github/scripts/test_hia_shell_process_observer_pipeline.py",".github/scripts/test_hia_shell_process_observer_profile.py",".github/workflows/ci.yml",".github/workflows/hia-common-native-integration.yml",".github/workflows/hia-current-native-integration.yml",".github/workflows/hia-current-native-original-runtime.yml",".github/workflows/hia-current-native-original-shard.yml",".github/workflows/hia-historical-source-custody.yml",".github/workflows/hia-history99-inspect.yml",".github/workflows/hia-history99-pending-controls.yml",".github/workflows/hia-local-text-body-native.yml",".github/workflows/hia-public-current.yml",".github/workflows/hia-runtime-native.yml",".github/workflows/hia-runtime-original-shard.yml",".github/workflows/hia-runtime-shell-process.yml",".github/workflows/hia-runtime-shell.yml","README.md","docs/PERSISTENT_TERMINALS.md","docs/PTY_AUDIT_EXECUTOR.md","docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md","docs/hia-current-native-ci.md","docs/hia-current-native-installed-acceptance.md","docs/hia-current-native-installed-jobs-v1.md","docs/rea-native/compatibility/REA_6_8_0_LEDGER.json","native/migration.json","native/migration_target.json","scripts/hia_native_bellman_qualification.py","src/bin/hepta-effect-ownerctl.rs","src/jobctl_tests.rs","src/main.rs","src/mcp/hia_provider.rs","src/mcp/hia_provider_tests.rs","src/mcp/hia_scoped_proof_fixture.json","src/mcp/hia_tool_catalog.json","src/mcp/mod.rs","src/mcp/rea_evidence_checkpoint_order_tests.rs","src/mcp/runtime/config.rs","src/mcp/runtime/config_identity_tests.rs","src/mcp/runtime/config_inventory_owner_tests.rs","src/mcp/runtime/effect_owner_fence.rs","src/mcp/runtime/effect_owner_fence_acquisition_tests.rs","src/mcp/runtime/effect_owner_fence_tests.rs","src/mcp/runtime/jobs.rs","src/mcp/runtime/jobs_inventory_cache.rs","src/mcp/runtime/jobs_inventory_cache_tests.rs","src/mcp/runtime/jobs_inventory_capture.rs","src/mcp/runtime/jobs_inventory_capture_tests.rs","src/mcp/runtime/jobs_inventory_fence_retry_tests.rs","src/mcp/runtime/jobs_inventory_full_walk_tests.rs","src/mcp/runtime/jobs_inventory_lease_tests.rs","src/mcp/runtime/jobs_inventory_parallel.rs","src/mcp/runtime/jobs_inventory_parallel_tests.rs","src/mcp/runtime/jobs_inventory_pending.rs","src/mcp/runtime/jobs_inventory_pending_tests.rs","src/mcp/runtime/jobs_inventory_progress.rs","src/mcp/runtime/jobs_inventory_progress_tests.rs","src/mcp/runtime/jobs_inventory_source.rs","src/mcp/runtime/jobs_inventory_source_tests.rs","src/mcp/runtime/jobs_pagination_tests.rs","src/mcp/runtime/jobs_pty_audit_tests.rs","src/mcp/runtime/jobs_security_tests.rs","src/mcp/runtime/operation_async_tests.rs","src/mcp/runtime/pty.rs","src/mcp/runtime/pty_inventory.rs","src/mcp/runtime/pty_pagination_tests.rs","src/mcp/runtime/request_archive_content.rs","src/mcp/runtime/request_archive_content_parallel_tests.rs","src/mcp/runtime/request_archive_content_tests.rs","src/mcp/runtime/request_archive_darwin_pins.rs","src/mcp/runtime/request_archive_darwin_pins_tests.rs","src/mcp/runtime/request_archive_directory.rs","src/mcp/runtime/request_archive_index.rs","src/mcp/runtime/request_archive_store.rs","src/mcp/runtime/request_archive_store_tests.rs","src/mcp/runtime/request_async_tests.rs","src/mcp/runtime/request_audit.rs","src/mcp/runtime/request_audit_batch.rs","src/mcp/runtime/request_audit_batch_tests.rs","src/mcp/runtime/request_audit_lookup_tests.rs","src/mcp/runtime/request_audit_trace.rs","src/mcp/runtime/request_audit_trace_tests.rs","src/mcp/runtime/request_results.rs","src/mcp/runtime/request_results_growth_tests.rs","src/mcp/runtime/request_results_read_workers_tests.rs","src/mcp/runtime/request_results_tests.rs","src/mcp/runtime/ssh_tests.rs","src/mcp/runtime/terminal.rs","src/mcp/runtime/terminal_host.py","src/mcp/runtime/terminal_tests.rs","src/mcp/server.rs","src/mcp_logging.rs","src/mcp_logging_tests.rs","tests/check_hia_operator_acceptance_config.py","tests/check_mcp_diagnostic_backpressure.py","tests/hia_current_native_acceptance.py","tests/hia_current_native_jobs_v1.py","tests/hia_installed_public_jobs_integration.py","tests/hia_native_bootstrap_distribution.py","tests/hia_native_current_distribution.py","tests/hia_native_current_release.py","tests/hia_native_execution_chain.py","tests/hia_native_execution_trace.py","tests/hia_native_helper_mcp_integration.py","tests/hia_native_language_coverage.py","tests/terminal_host_tests.py","tests/test_hia_current_native_acceptance.py","tests/test_hia_current_native_jobs_v1.py","tests/test_hia_native_current_distribution.py","tests/test_hia_native_current_release.py","tests/test_hia_native_execution_trace.py","tests/test_hia_native_helper_mcp_integration.py"],"base_tree":"0990e794f31d498b961ec57f283923fbbed9caf1","composed_boundary_independent_controls":{"actual_seconds":5.278591628004506,"actual_tests":19,"complete_packet_git":"ef3e3987c2c0d4797d88fce224a5bc7c341db261","does_not_replace_the_original_195":true,"module_limit_seconds":60,"report_git":"7ba56d12a0f589060e7fcf07ede74a12768fd201","source_git":"07265cc21d3646659222abc06b208facfa91a571"},"current_tuple":{"repository":"TrillionniumFoundation/Hepta","F":"f407afdc6c19bc08ad8d87441ebac761e1fffa55","F_tree":"3cb3819ecf0c6a6255078c6a1a0b5e3f1ce6805c","D":"fc526f913dc38bbeca037711df48863363449f92","D_tree":"bea3c131e7079da80d20b5f0e21592bcccc9447e","D_sole_parent":"f407afdc6c19bc08ad8d87441ebac761e1fffa55"},"expected":{"deleted":57,"derived":6,"excluded":8,"old_paths":126,"paths":133,"selected":125,"source_files":152,"unchanged":115},"functional_consumer_successor":{"after":{"bytes":73634,"git_blob":"fe49aab5dc2a44b47b27887d9f3079d70e328c5e","sha256":"c3fdfd0bd4974f354776fa3af26142d9f203757d6d2676630b39923b5e81d147"},"before":{"bytes":67738,"git_blob":"9fef6b4b10c98b4c6cae42fdf8e8f51c96b35971","sha256":"4c1e71db2f1b23149a59996645a75586614a855c1004342b06f07f8fbab6ddec"},"complete_native_or_historical_workflow_tuple_required":true,"exact_edits":[["def fusion_projection(source):\n","def fusion_projected_workflows(source, selected, inputs, actual):\n    \"\"\"Verify one complete native or historical workflow tuple after projection.\n\n    The historical mapping is itself a full native491 member of the frozen\n    fusion relation. Its exact native bytes determine all nine workflows and\n    both directions of every transformation. Files cannot independently choose\n    a native or historical representation inside this projected boundary.\n    \"\"\"\n    mapping_input = inputs[MAP]\n    require(mapping_input is not None and selected[MAP][\"native\"] is not None\n            and actual[MAP] == selected[MAP][\"native\"],\n            \"projected workflow mapping differs from its complete native boundary\")\n    mapping = json.loads(mapping_input[0])\n    require(mapping[\"schema\"] == \"hepta.runtime.native-preparation-historical-input-map.v1\"\n            and mapping[\"historical_pass_relabelled\"] is False\n            and mapping[\"current_workflow_qualified\"] is False\n            and len(mapping[\"files\"]) == 9\n            and \".github/workflows/hia-runtime-native.yml\" in mapping[\"files\"],\n            \"projected workflow mapping scope changed\")\n    workflow_inputs, native_files, historical_files = {}, {}, {}\n    for name, record in mapping[\"files\"].items():\n        require(name.startswith(\".github/workflows/\") and name.endswith(\".yml\"),\n                \"only frozen workflow inputs may compose the projected boundary\")\n        value = inputs[name] if name in inputs else fusion_regular(source, name)\n        require(value is not None and value[1] == 0o644,\n                \"complete ordinary projected workflow required: \" + name)\n        workflow_inputs[name] = value\n        # Reconstruct native bytes from the completely pinned historical input,\n        # then verify both whole transformations. Each edit\n        # contains its complete preimage; no source text is accepted by prefix.\n        previous = value[0]\n        if pin(previous) != record[\"historical_input\"]:\n            for edit in reversed(record[\"edits\"]):\n                old, new = edit[\"old\"].encode(), edit[\"current\"].encode()\n                require(new and previous.count(new) == edit[\"count\"] and edit[\"count\"] > 0,\n                        \"projected native workflow inverse differs: \" + name)\n                previous = previous.replace(new, old)\n        require(pin(previous) == record[\"historical_input\"],\n                \"complete projected historical workflow differs: \" + name)\n        replay = previous\n        for edit in record[\"edits\"]:\n            old, new = edit[\"old\"].encode(), edit[\"current\"].encode()\n            require(old and replay.count(old) == edit[\"count\"] and edit[\"count\"] > 0,\n                    \"projected workflow forward edit differs: \" + name)\n            replay = replay.replace(old, new)\n        reverse = replay\n        for edit in reversed(record[\"edits\"]):\n            old, new = edit[\"old\"].encode(), edit[\"current\"].encode()\n            require(new and reverse.count(new) == edit[\"count\"] and edit[\"count\"] > 0,\n                    \"projected workflow reverse edit differs: \" + name)\n            reverse = reverse.replace(new, old)\n        require(reverse == previous,\n                \"complete projected workflow roundtrip differs: \" + name)\n        native_files[name] = {**pin(replay), \"mode\": 0o644}\n        historical_files[name] = {**pin(previous), \"mode\": 0o644}\n        if name in selected:\n            require(native_files[name] == selected[name][\"native\"],\n                    \"workflow composition changes the frozen native boundary: \" + name)\n    observed = {name: {**pin(value[0]), \"mode\": value[1]}\n                for name, value in workflow_inputs.items()}\n    native = observed == native_files\n    historical = observed == historical_files\n    require(sum((native, historical)) == 1,\n            \"projected workflow tuple is partial or differs from both complete boundaries\")\n    expected = {name: row[\"native\"] for name, row in selected.items() if name not in FUSION_CORE}\n    if historical:\n        expected.update({name: row for name, row in historical_files.items() if name in expected})\n    require(all(actual[name] == row for name, row in expected.items()),\n            \"fusion source tuple differs from its complete frozen boundary\")\n    require(fusion_regular(source, MAP) == mapping_input\n            and all(fusion_regular(source, name) == value for name, value in workflow_inputs.items()),\n            \"projected workflow inputs changed during complete admission\")\n    return {\n        \"schema\": \"hepta.runtime.projected-workflow-boundary.v1\",\n        \"profile\": \"complete-historical-workflows\" if historical else \"complete-native-workflows\",\n        \"mapping\": actual[MAP], \"workflow_count\": len(workflow_inputs),\n        \"observed_workflows\": observed, \"native_workflows\": native_files,\n        \"historical_workflows\": historical_files,\n        \"complete_workflow_forward_and_inverse_checked\": True,\n        \"current_workflow_qualified\": False, \"historical_pass_relabelled\": False,\n        \"production_activated\": False,\n    }\n\n\ndef fusion_projection(source):\n"],["        require(not any(documentation_present)\n                and all(actual[name] == row[\"native\"] for name, row in selected.items() if name not in FUSION_CORE),\n                \"fusion source tuple differs from its complete frozen boundary\")\n        inverse = {}\n        observed_names = sorted(selected)\n        profile = \"already-projected-native-members\"\n","        require(not any(documentation_present),\n                \"fusion source tuple differs from its complete frozen boundary\")\n        projected_workflows = None\n        if MAP in selected and \".github/workflows/hia-runtime-native.yml\" in selected:\n            projected_workflows = fusion_projected_workflows(source, selected, inputs, actual)\n        else:\n            require(all(actual[name] == row[\"native\"] for name, row in selected.items() if name not in FUSION_CORE),\n                    \"fusion source tuple differs from its complete frozen boundary\")\n        inverse = {}\n        observed_names = sorted(selected)\n        profile = (\"already-projected-historical-workflows-v1\"\n                   if projected_workflows is not None\n                   and projected_workflows[\"profile\"] == \"complete-historical-workflows\"\n                   else \"already-projected-native-members\")\n"],["    if relation_transport is not None:\n        receipt[\"relation_transport\"] = relation_transport\n    return inverse, receipt\n","    if relation_transport is not None:\n        receipt[\"relation_transport\"] = relation_transport\n    if not current and projected_workflows is not None:\n        receipt[\"projected_workflow_boundary\"] = projected_workflows\n    return inverse, receipt\n"],["        \"source_pair\": \"fusion-15878b4-via-native-491884\" if inverse else \"projected-native-members-via-original-core\",\n","        \"source_pair\": \"fusion-15878b4-via-native-491884\" if inverse\n        else (\"composed-historical-workflows-via-original-core\"\n              if fusion[\"profile\"] == \"already-projected-historical-workflows-v1\"\n              else \"projected-native-members-via-original-core\"),\n"]],"normalizer_and_source_map_verifier_whole_bytes_preserved":true,"path":".github/scripts/hia_native_prepare.py","review_git":"7255873e44117a9c9b504b76101141c319e2e2df","reviewed_single_working_functional_successor_preserved":true,"source_git":"fe49aab5dc2a44b47b27887d9f3079d70e328c5e","source_scope":"Explicit complete projected workflow boundary; no native or runtime qualification"},"native_commit":"491884d89956953e6d1cc279d14c2794f6056669","native_comparison":[{"path":".agents/release.md","status":"modified","git_blob":"83051d2765f0b4ddc76eb4c21e3f8028cf70b9e3"},{"path":".github/hia-common-source-tuple.json","status":"modified","git_blob":"9dcddabe881587bc7b69bb8323036dd8b93f3ecc"},{"path":".github/hia-current-native-source-tuple.json","status":"added","git_blob":"02d70ff52168d27616eb0e401a65f40d5bf2a08a"},{"path":".github/scripts/hia_current_native_ci.py","status":"added","git_blob":"728062d6a0035f2e3e84d26121bf476c52266f19"},{"path":".github/scripts/hia_current_native_run.py","status":"added","git_blob":"e2dbbcd15717815c36e65306a7886346924187b3"},{"path":".github/scripts/hia_current_native_summary.py","status":"added","git_blob":"81678bc46c1f13c8e40134ab2c1abb41291b5e68"},{"path":".github/scripts/hia_fusion_relation_pages.py","status":"added","git_blob":"7049421517ece18d7f1cecf9b779d5ec20ba6600"},{"path":".github/scripts/hia_native_collector_transport.py","status":"added","git_blob":"9a0caab9cc718e65ad45c0a2ec6b11f0b02d3060"},{"path":".github/scripts/hia_native_collector_workflow.py","status":"added","git_blob":"4412176f12896cd4278b3f47b6d0de5d556560c9"},{"path":".github/scripts/hia_native_filesystem_hex_profile.py","status":"added","git_blob":"bb489cce7476362a8c999c2c5c1cb777b7ea65f7"},{"path":".github/scripts/hia_native_observer_pipeline.py","status":"added","git_blob":"25353f4a07bb128bebae114eaf3c439e1f255487"},{"path":".github/scripts/hia_native_prepare_projection.json","status":"modified","git_blob":"c6aba478d4d3f9f1e63891ad9c35175809463fb8"},{"path":".github/scripts/hia_native_shell_real_os_pipeline.py","status":"added","git_blob":"4dc41140c9e35fa76a1628cafe0dabafb2efdb9a"},{"path":".github/scripts/hia_native_shell_real_os_profile.py","status":"added","git_blob":"77ae40ab5bf0a075fb44123172008b9df8c404f4"},{"path":".github/scripts/hia_native_single_working_source.py","status":"added","git_blob":"82e9ac835beeb436735350c389ca34faae0d115a"},{"path":".github/scripts/hia_native_trace_environment.py","status":"added","git_blob":"14488871a09e36e7e526d4510e97ba0181bd7ef2"},{"path":".github/scripts/hia_native_view_fixture_profile.py","status":"added","git_blob":"f0c14eb1f92dfa561ab63853679bb40a7954023f"},{"path":".github/scripts/hia_shell_process_observer_pipeline.py","status":"added","git_blob":"715b94d6428e14274fa2ad38f0969114833b8b6e"},{"path":".github/scripts/hia_shell_process_observer_profile.py","status":"added","git_blob":"418f35f35783e2a9b3881d0dd4f233ffceb0c329"},{"path":".github/scripts/test_hia_current_native_ci.py","status":"added","git_blob":"dd838aa6e27b785a5636b18f1cb4306d6e88b6c9"},{"path":".github/scripts/test_hia_fusion_relation_integration.py","status":"added","git_blob":"b8fa9813cfa830b8e84e12c61667dad94d8ea6cd"},{"path":".github/scripts/test_hia_fusion_relation_pages.py","status":"added","git_blob":"1b4e3eec973268db9ecdef3ae33618742b050b9c"},{"path":".github/scripts/test_hia_native_collector_transport.py","status":"added","git_blob":"1da57b8a982985ce24996b681ca4a3118cb46e35"},{"path":".github/scripts/test_hia_native_collector_workflow.py","status":"added","git_blob":"353736087ba71bb60fdccd47e0a14aad8d512e58"},{"path":".github/scripts/test_hia_native_filesystem_hex_profile.py","status":"added","git_blob":"58f4c9d7419ea071f9e1dc9ca4df3f3efae7f39a"},{"path":".github/scripts/test_hia_native_observer_pipeline.py","status":"added","git_blob":"b87a4f65dd57119ad6e6d8ec3d918285f5ffa4a9"},{"path":".github/scripts/test_hia_native_regular_materializer.py","status":"added","git_blob":"87dd65549fe01cf28e8a728978ebe1968c6035e9"},{"path":".github/scripts/test_hia_native_shell_real_os_pipeline.py","status":"added","git_blob":"2eb3c969f288bc8d2ded3cc979429918d346422a"},{"path":".github/scripts/test_hia_native_shell_real_os_profile.py","status":"added","git_blob":"4b58eda61fb553cda432bc13bd48539b678b0a53"},{"path":".github/scripts/test_hia_native_single_working_source.py","status":"added","git_blob":"5ed86f5ea3aa96e3944f19244ee1513e5d5cc8b2"},{"path":".github/scripts/test_hia_native_view_fixture_profile.py","status":"added","git_blob":"0a45d071308e189a8e0cd9223786a04e6c5f2a79"},{"path":".github/scripts/test_hia_shell_process_observer_pipeline.py","status":"added","git_blob":"1f0b6a39d03b8fe4e9ff39649f4f4a74ad84475b"},{"path":".github/scripts/test_hia_shell_process_observer_profile.py","status":"added","git_blob":"65a068c69acd9e7b6e6b0cfc074e5b48fc5290e5"},{"path":".github/workflows/ci.yml","status":"modified","git_blob":"1f6e824c442b818510f96676ec9050b3fd629298"},{"path":".github/workflows/hia-common-native-integration.yml","status":"modified","git_blob":"877e48c23dd8d4bb06b9861ebc5779b9d94b7ad2"},{"path":".github/workflows/hia-current-native-integration.yml","status":"added","git_blob":"703c9d0be55f7989f825daf5277def2dfa0ccd72"},{"path":".github/workflows/hia-current-native-original-runtime.yml","status":"added","git_blob":"2f52c54773ba0b49314348b6d21e370c19fd2dca"},{"path":".github/workflows/hia-current-native-original-shard.yml","status":"added","git_blob":"1eb4db2c6c59969fa4442ab027971e46c760057b"},{"path":".github/workflows/hia-runtime-native.yml","status":"modified","git_blob":"82483cceb92b4fe3b1525d4f08a838a465536e55"},{"path":"README.md","status":"modified","git_blob":"12141e3a2d6e7b789e4bb25885089713bd09930b"},{"path":"docs/PERSISTENT_TERMINALS.md","status":"modified","git_blob":"e633715499eb57cfd861d4ca1c29d7d3808cf3ee"},{"path":"docs/PTY_AUDIT_EXECUTOR.md","status":"added","git_blob":"fc6985b138f2fb99ac25920350a147bdfa8cb926"},{"path":"docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md","status":"added","git_blob":"e1e8cd98d2ab3b35653a789ea4acc5c64c3285de"},{"path":"docs/hia-current-native-ci.md","status":"added","git_blob":"afb154fc3df32563167a8b4807b7a4a87a46b9d3"},{"path":"docs/hia-current-native-installed-acceptance.md","status":"modified","git_blob":"7262791a14c7d1c8b166dc6b6fb2fbdd0b629a5b"},{"path":"docs/hia-current-native-installed-jobs-v1.md","status":"added","git_blob":"8982498446e45a544b4946e9a6c8d41284551913"},{"path":"docs/rea-native/compatibility/REA_6_8_0_LEDGER.json","status":"modified","git_blob":"76c58a01cf0698b87a0616cee1f2d5cca7c3ed14"},{"path":"native/migration.json","status":"modified","git_blob":"73df98485e92da75088e9a6265a9d408b14926ff"},{"path":"native/migration_target.json","status":"modified","git_blob":"73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7"},{"path":"scripts/hia_native_bellman_qualification.py","status":"modified","git_blob":"e7baa97879264f825f2e0e2485cfe6c6ba456617"},{"path":"src/bin/hepta-effect-ownerctl.rs","status":"modified","git_blob":"8cf23c96ab0c6c2e16937ca8adc0ec133c55dbb5"},{"path":"src/jobctl_tests.rs","status":"modified","git_blob":"6f84ddd64969a0e73c8477369cbdad0cefce633f"},{"path":"src/main.rs","status":"modified","git_blob":"3220b97e733bec0431e63805bd1cf0356aec3be7"},{"path":"src/mcp/hia_provider.rs","status":"modified","git_blob":"fc6b0052733e59e4096df518a6a8673f2511ea40"},{"path":"src/mcp/hia_provider_tests.rs","status":"modified","git_blob":"1cac4f06259140f1e21066fed162f7b4fc58e0b2"},{"path":"src/mcp/hia_scoped_proof_fixture.json","status":"modified","git_blob":"31c1c352b0880a51203d04706daf3b6cadbb0c2d"},{"path":"src/mcp/hia_tool_catalog.json","status":"modified","git_blob":"9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5"},{"path":"src/mcp/rea_evidence_checkpoint_order_tests.rs","status":"modified","git_blob":"512adac96ad6ce2b7e44c3dad6f5aa6003feee4a"},{"path":"src/mcp/runtime/config.rs","status":"modified","git_blob":"162aa759358b732a2c786e49882ee2cb7a440444"},{"path":"src/mcp/runtime/config_identity_tests.rs","status":"modified","git_blob":"a12bfd0a0f50aa18929f44f23bcac000856cc6cb"},{"path":"src/mcp/runtime/config_inventory_owner_tests.rs","status":"added","git_blob":"565e8deaf35c09465fb61fc9dce626105160f10b"},{"path":"src/mcp/runtime/effect_owner_fence.rs","status":"modified","git_blob":"cf6164d7b90b0ab9a097a9b21dd0699078121829"},{"path":"src/mcp/runtime/effect_owner_fence_acquisition_tests.rs","status":"modified","git_blob":"b06be1401a8529b714164f540421e8cbf712192a"},{"path":"src/mcp/runtime/effect_owner_fence_tests.rs","status":"modified","git_blob":"b39bc99b6b9d78cd0740dee4ea0488cafeb8fd86"},{"path":"src/mcp/runtime/jobs.rs","status":"modified","git_blob":"9ebe744822560c29012b87cd0cc3ee9cf6e64a6a"},{"path":"src/mcp/runtime/jobs_inventory_cache.rs","status":"modified","git_blob":"6fa95c6e46d831f64068b1fe6f3781a7d7f30d8f"},{"path":"src/mcp/runtime/jobs_inventory_cache_tests.rs","status":"modified","git_blob":"49642a05606d0ba9c92d692bdad2d579ef45c8c5"},{"path":"src/mcp/runtime/jobs_inventory_capture.rs","status":"added","git_blob":"d8186761f9175cc3192a3337496369acf7e0ef92"},{"path":"src/mcp/runtime/jobs_inventory_capture_tests.rs","status":"added","git_blob":"615f5544b2a3b3a4e777a452c15906015284b8b1"},{"path":"src/mcp/runtime/jobs_inventory_fence_retry_tests.rs","status":"added","git_blob":"3dfcebbe1aa08124644eb9fd8513ebe2f4e3e20a"},{"path":"src/mcp/runtime/jobs_inventory_full_walk_tests.rs","status":"added","git_blob":"ab381eceeeffeaaec7345b873851050c833150c2"},{"path":"src/mcp/runtime/jobs_inventory_lease_tests.rs","status":"added","git_blob":"b4f73d6adb24242df7c06079637a441f66b3d987"},{"path":"src/mcp/runtime/jobs_inventory_parallel.rs","status":"added","git_blob":"60ecef2a48eda6694660d90c531822a7931de642"},{"path":"src/mcp/runtime/jobs_inventory_parallel_tests.rs","status":"added","git_blob":"9c8708e47a69be867721787c72c0793b2e8884dc"},{"path":"src/mcp/runtime/jobs_inventory_pending.rs","status":"modified","git_blob":"5c7132a17f215ca45bf8006340adb882036ef493"},{"path":"src/mcp/runtime/jobs_inventory_pending_tests.rs","status":"modified","git_blob":"b2cbd1f96fc68968b35ee8119004684144eb1189"},{"path":"src/mcp/runtime/jobs_inventory_progress.rs","status":"modified","git_blob":"7ae8ec2bc6fc072c7ca414c26cb9b6c8b98f6fb3"},{"path":"src/mcp/runtime/jobs_inventory_progress_tests.rs","status":"added","git_blob":"dc7ff21c349b57732f4ebeba4fbfba9b237721ec"},{"path":"src/mcp/runtime/jobs_inventory_source.rs","status":"modified","git_blob":"5a59b6b9cdde82a2d2bd765733bec27baf33c44d"},{"path":"src/mcp/runtime/jobs_inventory_source_tests.rs","status":"modified","git_blob":"cad33663f35016a07335e88c6a3401f5d3fa5180"},{"path":"src/mcp/runtime/jobs_pagination_tests.rs","status":"modified","git_blob":"2aa74f5a1a99ee904dd472c447e498c77ba8899b"},{"path":"src/mcp/runtime/jobs_pty_audit_tests.rs","status":"added","git_blob":"187c05fc0eb9bf3b765be4e674f8478ec5ddc1b1"},{"path":"src/mcp/runtime/jobs_security_tests.rs","status":"modified","git_blob":"43d6caa764d51ffd6110afbbb096180bf033c549"},{"path":"src/mcp/runtime/operation_async_tests.rs","status":"modified","git_blob":"36875ecfffc987023e1dd47b3ec28afbb33bc469"},{"path":"src/mcp/runtime/pty.rs","status":"modified","git_blob":"1926aba037ef656d5fdd080cdfe15454074af255"},{"path":"src/mcp/runtime/pty_inventory.rs","status":"modified","git_blob":"a2a67cb76d3a1ea4112ac50bb72272d7726ba92e"},{"path":"src/mcp/runtime/pty_pagination_tests.rs","status":"added","git_blob":"41695973891e6b64a3750a47c5b4a66281c0e8d0"},{"path":"src/mcp/runtime/request_archive_content.rs","status":"modified","git_blob":"943b6839119a124ad8d5275411d75b26984db856"},{"path":"src/mcp/runtime/request_archive_content_parallel_tests.rs","status":"modified","git_blob":"1681ef30abf4abaccc5ec6bb0342d6007c6a0320"},{"path":"src/mcp/runtime/request_archive_content_tests.rs","status":"modified","git_blob":"a335c83ceb3bf52cae8b0212ad81b9dcd878c16f"},{"path":"src/mcp/runtime/request_archive_darwin_pins.rs","status":"added","git_blob":"04c041bdf6b2946dd62e19f09769a225dea120f7"},{"path":"src/mcp/runtime/request_archive_darwin_pins_tests.rs","status":"added","git_blob":"79abe9963f1ba86d302ed4dfe4a782da9c382779"},{"path":"src/mcp/runtime/request_archive_directory.rs","status":"modified","git_blob":"31d76413a0d9aada29f060a8e68ad9c9431ceccb"},{"path":"src/mcp/runtime/request_archive_index.rs","status":"modified","git_blob":"4f4d3f925821ca3755cf114c09e8db4ae238c9da"},{"path":"src/mcp/runtime/request_archive_store.rs","status":"modified","git_blob":"3dde8439971dd36ca981687cf5ff781e965094ae"},{"path":"src/mcp/runtime/request_archive_store_tests.rs","status":"modified","git_blob":"4c53cad4a8eb78e0aad626b09ae2cae160c7221c"},{"path":"src/mcp/runtime/request_async_tests.rs","status":"modified","git_blob":"7b78e5e426a9a2ff189a5f1be7a8caf80865c622"},{"path":"src/mcp/runtime/request_audit.rs","status":"modified","git_blob":"d18e6f4690debf2933e39fba2683f8202d0d988f"},{"path":"src/mcp/runtime/request_audit_batch.rs","status":"modified","git_blob":"9b55c6ab1f68fad297f878629ec89e5e6e6170c9"},{"path":"src/mcp/runtime/request_audit_batch_tests.rs","status":"modified","git_blob":"a6e08e11cb0fdf4d5fe371463c05c5c123a5851e"},{"path":"src/mcp/runtime/request_audit_lookup_tests.rs","status":"modified","git_blob":"9a24f163e9cf8ca9aea218d1fd27f1620d598599"},{"path":"src/mcp/runtime/request_audit_trace.rs","status":"modified","git_blob":"929f23d6d27007a150a4ad8ecc78b178045563cf"},{"path":"src/mcp/runtime/request_audit_trace_tests.rs","status":"added","git_blob":"3b1a0460229b2224602b200390aaaf4dcf2d0c9a"},{"path":"src/mcp/runtime/request_results.rs","status":"modified","git_blob":"b0326ed57ba8df935b977a70d6f0523ac8be2a5c"},{"path":"src/mcp/runtime/request_results_growth_tests.rs","status":"modified","git_blob":"62784d53abf7cbe6d74ce62c515dd0b05a1c554e"},{"path":"src/mcp/runtime/request_results_read_workers_tests.rs","status":"modified","git_blob":"ae19bae4fca4a8b7b8f6da6f3c0ceb5d042eddd7"},{"path":"src/mcp/runtime/request_results_tests.rs","status":"modified","git_blob":"ee4d1b49353e2302ae95053c42bde642da62a8bb"},{"path":"src/mcp/runtime/ssh_tests.rs","status":"modified","git_blob":"d6bfd22d3f8512c838b334bec3b83c2dccd12ddb"},{"path":"src/mcp/runtime/terminal.rs","status":"modified","git_blob":"38a0d31fa2dc79ab3a52b192196b0e6d5cddec8f"},{"path":"src/mcp/runtime/terminal_host.py","status":"modified","git_blob":"9ee1790f9c7f8c88b70ae5e2483245ed3e683dbd"},{"path":"src/mcp/runtime/terminal_tests.rs","status":"modified","git_blob":"7ae6fb1984e59e0b623255314ddcd7bec0f26140"},{"path":"src/mcp/server.rs","status":"modified","git_blob":"a4afe7bcd436698721a219a6e5330191a716791a"},{"path":"src/mcp_logging.rs","status":"added","git_blob":"bcd4922525b84f19a2bb9f1870142d429dc71bef"},{"path":"src/mcp_logging_tests.rs","status":"added","git_blob":"792a4a5bb641335d988ddd92ce8dc13708af6dc7"},{"path":"tests/check_hia_operator_acceptance_config.py","status":"added","git_blob":"a2e7eecc03984e6d43330c7b9fc67d9d71145f59"},{"path":"tests/check_mcp_diagnostic_backpressure.py","status":"added","git_blob":"5735fdbddd901abd3d1264ce0db48b4a3840c1ff"},{"path":"tests/hia_current_native_acceptance.py","status":"modified","git_blob":"6fece010820fc154475daaa3a760520269675646"},{"path":"tests/hia_current_native_jobs_v1.py","status":"added","git_blob":"707d8c0695be48f5fa206225361fe19a6912be39"},{"path":"tests/hia_installed_public_jobs_integration.py","status":"modified","git_blob":"6eb286ef2374c9ddd8a7fef159eefd87b5d8cc88"},{"path":"tests/hia_native_bootstrap_distribution.py","status":"modified","git_blob":"0f5a4543aea5f262ad194645587f45c0cf778766"},{"path":"tests/hia_native_current_distribution.py","status":"added","git_blob":"fe2f2d2278a67bf7639458a96fa693b19713e894"},{"path":"tests/hia_native_current_release.py","status":"added","git_blob":"fc165cc79a80f6c4ea9c7aa3b52c65affd5d71a2"},{"path":"tests/hia_native_execution_chain.py","status":"modified","git_blob":"4be9d6df84be93efd4c1d00d1810a6e3edb1450b"},{"path":"tests/hia_native_execution_trace.py","status":"modified","git_blob":"245c098c14373a08ee371106702a4e9d420cb02e"},{"path":"tests/hia_native_helper_mcp_integration.py","status":"modified","git_blob":"8bb5a47923867ee395ce3b8410bb2ed4ad263c6e"},{"path":"tests/hia_native_language_coverage.py","status":"modified","git_blob":"f436f9f72941a245ff2d65b40da3d99ec686cb34"},{"path":"tests/terminal_host_tests.py","status":"modified","git_blob":"ece266f9c6a88aa94ee62a094b141a8e3886f701"},{"path":"tests/test_hia_current_native_acceptance.py","status":"modified","git_blob":"5e470db22fb6271ee5a59b434a1c0c58979dbc17"},{"path":"tests/test_hia_current_native_jobs_v1.py","status":"added","git_blob":"4a2000ae4f48382488ecbacf8e255038870d048d"},{"path":"tests/test_hia_native_current_distribution.py","status":"added","git_blob":"8bc6ff2dc7767459dadecd60f084c3e1ab5bc04c"},{"path":"tests/test_hia_native_current_release.py","status":"added","git_blob":"1818c89f74c0185c901eaebed268a93222d023a8"},{"path":"tests/test_hia_native_execution_trace.py","status":"modified","git_blob":"69df74c955c14a9d9dcdb2fd5ac686f4f55be5a1"},{"path":"tests/test_hia_native_helper_mcp_integration.py","status":"modified","git_blob":"77f13097fc60e4c4cdf186e53e0fb51671583224"}],"native_tree":"8b90da0e6331d50e43175bccceff96da5ce7f915","new_control_counts":[21,12,26,8],"new_native_preimages":{".github/scripts/hia_native_prepare_projection.json":{"bytes":159372,"git_blob":"90abdd2d77187b5bea43b057568ff9c1cdf9bc20","mode":420,"sha256":"946faa30691b6176232989653b10f707b5d58f6d98cce8e55e66101bb9aecefd"},".github/workflows/hia-runtime-native.yml":{"bytes":48064,"git_blob":"6752e87258f5baf2c8ee76efffac4ea6c6ce2b38","mode":420,"sha256":"b4091144aa2af4400bf43140f94317d57f1d1aa76770b3f663dac5b626b9ba91"}},"old_logical_pin":{"bytes":1400175,"files":126,"sha256":"bd841cad107e844752b318d45e04a4bd5ee28e55b88be98b08075b6b7e6ca068"},"old_map_index_pin":{"bytes":1293,"git_blob":"bca44144f4f65cee8cb235e348f0b762d1644207","sha256":"5fb5e0144c7cd3be9581375a1a37ac92c1fcb0148140d80144229c9fed6bdd03"},"old_page_paths":[".github/scripts/hia_runtime_fusion_source_relation.pages/0000.json",".github/scripts/hia_runtime_fusion_source_relation.pages/0001.json"],"old_product_commit":"15878b433087e2a5163dd56d5508c1c135e060a8","old_product_tree":"e64fea9ff718c3bdec8685b705d891df29c66104","original_r6_source_failure_custody_git":"e7ead9291de70c44769510179481e984ba060f83","original_shell_38_component_report_git":"33116725c2e3f12606c084aaa33ae0ccf6dcf2ff","overlay":[{"path":".github/hia-common-source-tuple.json","status":"modified","git_blob":"9dcddabe881587bc7b69bb8323036dd8b93f3ecc"},{"path":".github/hia-current-native-source-tuple.json","status":"modified","git_blob":"02d70ff52168d27616eb0e401a65f40d5bf2a08a"},{"git_blob":"728062d6a0035f2e3e84d26121bf476c52266f19","path":".github/scripts/hia_current_native_ci.py","status":"modified"},{"git_blob":"4412176f12896cd4278b3f47b6d0de5d556560c9","path":".github/scripts/hia_native_collector_workflow.py","status":"modified"},{"git_blob":"25353f4a07bb128bebae114eaf3c439e1f255487","path":".github/scripts/hia_native_observer_pipeline.py","status":"modified"},{"git_blob":"c6aba478d4d3f9f1e63891ad9c35175809463fb8","path":".github/scripts/hia_native_prepare_projection.json","status":"modified"},{"git_blob":"4dc41140c9e35fa76a1628cafe0dabafb2efdb9a","path":".github/scripts/hia_native_shell_real_os_pipeline.py","status":"added"},{"git_blob":"77ae40ab5bf0a075fb44123172008b9df8c404f4","path":".github/scripts/hia_native_shell_real_os_profile.py","status":"added"},{"git_blob":"353736087ba71bb60fdccd47e0a14aad8d512e58","path":".github/scripts/test_hia_native_collector_workflow.py","status":"modified"},{"git_blob":"87dd65549fe01cf28e8a728978ebe1968c6035e9","path":".github/scripts/test_hia_native_regular_materializer.py","status":"added"},{"git_blob":"2eb3c969f288bc8d2ded3cc979429918d346422a","path":".github/scripts/test_hia_native_shell_real_os_pipeline.py","status":"added"},{"git_blob":"4b58eda61fb553cda432bc13bd48539b678b0a53","path":".github/scripts/test_hia_native_shell_real_os_profile.py","status":"added"},{"git_blob":"703c9d0be55f7989f825daf5277def2dfa0ccd72","path":".github/workflows/hia-current-native-integration.yml","status":"modified"},{"git_blob":"2f52c54773ba0b49314348b6d21e370c19fd2dca","path":".github/workflows/hia-current-native-original-runtime.yml","status":"modified"},{"git_blob":"1eb4db2c6c59969fa4442ab027971e46c760057b","path":".github/workflows/hia-current-native-original-shard.yml","status":"modified"},{"git_blob":"82483cceb92b4fe3b1525d4f08a838a465536e55","path":".github/workflows/hia-runtime-native.yml","status":"modified"},{"git_blob":"fc165cc79a80f6c4ea9c7aa3b52c65affd5d71a2","path":"tests/hia_native_current_release.py","status":"modified"},{"git_blob":"1818c89f74c0185c901eaebed268a93222d023a8","path":"tests/test_hia_native_current_release.py","status":"modified"}],"page_reader_pin":{"bytes":12174,"git_blob":"7049421517ece18d7f1cecf9b779d5ec20ba6600","mode":420,"sha256":"c89a362248a9539ca9ec7f3cda9be1d526107e5a7a85c307ce0dc635ffc55dba"},"previous_composed_boundary_failure_packet_git":"0bd8db7f1560b77a7f01a311674e4deb011f8241","previous_projection_fixture_failure_packet_git":"1c9873ed2e87e122b430c1861c75086f0e8b8588","prior_failed_source_control_packet_git":"c11ada556541425662c8e19e597c296be1b65e58","product_commit":"4274432adce2458e2f232a825019ecd1071f1f9f","product_parent":"a53a6a7692f5c129c5e897f90f3a5bdcaf84e571","product_tree":"7b13a080175187741f78ea22b2b10dc23be5fc0d","projection_successor_review_git":"990f157ed99da4893f93a5aeba8a4eb9e51810b4","reviewed_complete_handoffs":["0179782a5509ad024895d161eef07e9f7ee3a9bc","2874becfd8be1e3e52f677c3f5c71ae58d956268","73a294143899f9c38b0e33269dbf834cd746939d","990f157ed99da4893f93a5aeba8a4eb9e51810b4","8f5530fc05e8d4f082efdbaf4f2344f1b2bb39f3","7255873e44117a9c9b504b76101141c319e2e2df","e78a9d57d07d5c0e15367265d64e2a9976411f0a","ef3e3987c2c0d4797d88fce224a5bc7c341db261","f6134f4bbe02f999362241b9bf7037520f5bf354"],"schema":"hepta.runtime.r8-u16-final-relation-author-input.v6","shell_source_controls_report_git":"1c0c48ec62168d85b1dc35e806d13a211256d5d8","source_review_git":"73a294143899f9c38b0e33269dbf834cd746939d","test_fixture_successor":{"after":{"bytes":185402,"git_blob":"c42a7ed21064362b0367f3cc77bf1ff7f9d209b6","sha256":"2ef6ff4674b415fde2950fb6e84e2cb9be3f92f532087b3f0f1f7f3aaf441b9f"},"all_other_41_methods_whole_bytes_unchanged":true,"before":{"bytes":185323,"git_blob":"42dda04bd1027a4b8f206a4fc87ec6df251673cf","sha256":"4d659233e310ea37d483b38645ac8d6998c188aade3a3e40cabeff5d2680a8e3"},"exact_edits":[["        products, _ = prepare.historical_products(self.source)\n        output, evidence = self.base / \"historical\", self.base / \"evidence\"\n","        products, _ = prepare.historical_products(self.source)\n        projected = {**prepare.historical_workflows(self.source), **products}\n        output, evidence = self.base / \"historical\", self.base / \"evidence\"\n"],["                self.assertEqual(target.read_bytes(), products.get(name, previous))\n","                self.assertEqual(target.read_bytes(), projected.get(name, previous))\n"]],"expected_precedence":["fusion_previous_fallback","historical_workflows","historical_products"],"method":"test_complete_projection_removes_only_declared_new_files_in_private_output","original_assertion_is_still_full_byte_equality":true,"path":".github/scripts/test_hia_native_prepare.py","review_git":"8f5530fc05e8d4f082efdbaf4f2344f1b2bb39f3"},"previous_source_ready_handoff_git":"6e65723c493fd576a9011aeffbcc10a06ccb08be","current_delivery_root_review_blob":"0442eb42a5893a153ffb618978896633e8aceb18","current_tuple_handoff_blob":"f6134f4bbe02f999362241b9bf7037520f5bf354","historical_tuple_suggestion_blob":"f1ab432de6300ce80778926626732be32949217b"}''')
MAP = ".github/scripts/hia_runtime_fusion_source_relation.json"
READER = ".github/scripts/hia_native_prepare.py"
TEST = ".github/scripts/test_hia_native_prepare.py"
TRANSPORT = ".github/scripts/test_hia_native_prepare_transport.py"
PAGE_READER = ".github/scripts/hia_fusion_relation_pages.py"
INTEGRATION = ".github/scripts/test_hia_fusion_relation_integration.py"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def read(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "ordinary canonical input required")
    descriptors = []
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptors.append(directory)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            descriptors.append(child)
            require(stat.S_ISDIR(os.fstat(child).st_mode), "ordinary ancestor directory required")
            directory = child
        named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and stamp(before) == stamp(named), "ordinary single-link source required")
            raw = stream.read()
            require(len(raw) == before.st_size and stamp(os.fstat(stream.fileno())) == stamp(before)
                    and stamp(os.stat(path.name, dir_fd=directory, follow_symlinks=False)) == stamp(before),
                    "complete held source read changed")
        for index, child in enumerate(descriptors[1:], 1):
            parent = descriptors[index - 1]
            name = path.parts[index]
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            held = os.fstat(child)
            require(stat.S_ISDIR(current.st_mode)
                    and (held.st_dev, held.st_ino) == (current.st_dev, current.st_ino),
                    "ancestor binding changed")
        return raw, stat.S_IMODE(before.st_mode)
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def put(path, raw, *, replace=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_TRUNC if replace else os.O_EXCL)
    descriptor = os.open(path, flags, 0o644)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, 0o644, follow_symlinks=False)
    require(read(path) == (raw, 0o644), "authored full bytes or mode differ")


def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "source snapshot refuses symlink")
        if path.is_file():
            raw, mode = read(path)
            result[path.relative_to(root).as_posix()] = dict(pin(raw), mode=mode)
        else:
            require(path.is_dir(), "source snapshot refuses special entry")
    return result


def git(root, *argv):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *argv],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1"), timeout=30)


def tree(root, expected_commit, expected_tree):
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected_commit
            and git(root, "rev-parse", "HEAD^{tree}").decode().strip() == expected_tree,
            "checkout Git identity differs")
    values = {}
    for row in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not row:
            continue
        left, name = row.split(b"\t", 1)
        mode, kind, blob = left.decode().split()
        require(kind == "blob", "complete tree ordinary blob required")
        values[name.decode()] = {"git_blob": blob, "mode": int(mode, 8) & 0o777}
    return values


def load_module(path, name):
    raw, _ = read(path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def replace_assignment(text, name, value):
    matches = [n for n in ast.parse(text).body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
    require(len(matches) == 1, "unique exact assignment required: " + name)
    lines = text.splitlines(keepends=True)
    node = matches[0]
    lines[node.lineno - 1:node.end_lineno] = [name + " = " + repr(value) + "\n"]
    return "".join(lines)


def assignment_value(text, name):
    return next(ast.literal_eval(n.value) for n in ast.parse(text).body
                if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))


def replace_exact(text, changes):
    records = []
    for before, after in changes:
        count = text.count(before)
        require(count > 0 and before != after, "missing exact substitution")
        text = text.replace(before, after)
        records.append({"before": before, "after": after, "occurrences": count})
    return text, records


def ast_equal(left, right):
    return ast.dump(ast.parse(left), include_attributes=False) == ast.dump(ast.parse(right), include_attributes=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated unoptimized observer required")
    require(platform.system() == "Linux", "original pidfd controls require Linux")
    base, product, output = args.base.absolute(), args.product.absolute(), args.output.absolute()
    require(base.resolve(strict=True) == base and product.resolve(strict=True) == product
            and not output.exists(), "fresh owned output required")
    os.umask(0o022)
    output.mkdir(mode=0o700)
    start = time.monotonic()
    deadline = start + 300
    result = {"schema": "hepta.runtime.r8-shell-rebuild-regular-final-source-relation-controls.v6",
              "status": "HOLD", "input": INPUT,
              "observer_outer_seconds": 300, "observer_module_seconds": 60,
              "original_temporary_observer_byte_identity_claimed": False,
              "original_test_internal_budgets_or_assertions_changed": False,
              "rust_or_native_executed": False, "production_activated": False,
              "whole_reader_qualified": False, "python": sys.version,
              "platform": platform.platform(), "groups": []}
    derived = {}

    def remaining():
        left = deadline - time.monotonic()
        require(left > 0, "new source observer original absolute 300-second limit exceeded")
        return left

    def save():
        put(output / "report.json", encoded(result), replace=(output / "report.json").exists())

    def run_module(root, name, expected, label, extra=()):
        remaining()
        argv = [sys.executable, "-I", "-B", str(root / name), "-v", *extra]
        before = time.monotonic()
        proc = subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        timed_out = False
        try:
            out, err = proc.communicate(timeout=min(60, remaining()))
        except subprocess.TimeoutExpired:
            timed_out = True
            if proc.poll() is None and os.getpgid(proc.pid) == proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
            out, err = proc.communicate(timeout=min(3, max(0.001, deadline - time.monotonic())))
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        seconds = time.monotonic() - before
        put(output / (label + ".stdout"), out)
        put(output / (label + ".stderr"), err)
        text = err.decode("utf-8", "strict")
        cases = re.findall(r"^(test_[A-Za-z0-9_]+ \([^\r\n]+\)) \.\.\. ok$", text, re.M)
        summaries = re.findall(r"^Ran (\d+) tests? in [0-9.]+s$", text, re.M)
        ok = (proc.returncode == 0 and not timed_out and summaries == [str(expected)]
              and text.rstrip().endswith("OK") and len(cases) == len(set(cases)) == expected)
        group = {"label": label, "argv": argv, "expected_tests": expected,
                 "exit_code": proc.returncode, "timed_out": timed_out,
                 "seconds": seconds, "actual_unique_ok": len(set(cases)), "cases": cases,
                 "stdout": pin(out), "stderr": pin(err), "pass": ok}
        result["groups"].append(group)
        save()
        require(ok, "complete original module refused: " + label)
        remaining()

    try:
        original_tree = tree(base, INPUT["base_commit"], INPUT["base_tree"])
        product_tree = tree(product, INPUT["product_commit"], INPUT["product_tree"])
        source = output / "source"
        source.mkdir()
        original_inputs = {}
        for name in INPUT["base_names"]:
            raw, mode = read(base / name)
            require(original_tree[name] == {"git_blob": pin(raw)["git_blob"], "mode": mode}
                    and mode == 0o644, "base full Git bytes/mode differ: " + name)
            original_inputs[name] = dict(pin(raw), mode=mode)
            put(source / name, raw)
        old_reader_raw = read(source / READER)[0]
        old_test_raw = read(source / TEST)[0]
        old_transport = read(source / TRANSPORT)[0]
        successor = INPUT["functional_consumer_successor"]
        require(pin(old_reader_raw) == successor["before"],
                "exact pre-successor whole consumer differs")
        functional_reader, functional_substitutions = replace_exact(
            old_reader_raw.decode(), successor["exact_edits"])
        require(pin(functional_reader.encode()) == successor["after"],
                "exact reviewed functional successor whole file differs")
        recovered_functional = functional_reader
        for previous, current in reversed(successor["exact_edits"]):
            require(recovered_functional.count(current) == 1,
                    "functional successor inverse count differs")
            recovered_functional = recovered_functional.replace(current, previous)
        require(recovered_functional.encode() == old_reader_raw,
                "complete functional successor inverse differs")
        result["functional_consumer_successor"] = dict(
            successor, exact_forward_and_inverse_equal=True,
            identity_constants_derived_separately=True,
            metadata_only_change=False, new_functional_consumer_change=True)
        reader = load_module(source / READER, "before_exact_r7_prepare")
        logical_raw, old_receipt = reader.fusion_relation_payload(source)
        old = json.loads(logical_raw)
        require(reader.pin(read(source / MAP)[0]) == INPUT["old_map_index_pin"]
                and old_receipt["logical_relation"] == INPUT["old_logical_pin"]
                and old["current_product_source_commit"] == INPUT["old_product_commit"]
                and old["current_product_source_tree"] == INPUT["old_product_tree"]
                and old["native_input_commit"] == INPUT["native_commit"]
                and len(old["files"]) == 126,
                "exact prior full relation binding differs")
        old_bytes = {name: read(source / name)[0] for name in old["files"]}
        for name, row in old["files"].items():
            require(dict(pin(old_bytes[name]), mode=0o644) == row["current"],
                    "complete base source/map preimage differs: " + name)
        overlay_names = set()
        for row in INPUT["overlay"]:
            name = row["path"]
            raw, mode = read(product / name)
            require(mode == 0o644 and pin(raw)["git_blob"] == row["git_blob"]
                    and product_tree[name] == {"git_blob": row["git_blob"], "mode": mode},
                    "product full Git bytes/mode differ: " + name)
            put(source / name, raw, replace=(source / name).exists())
            overlay_names.add(name)
        require(len(overlay_names) == 18, "exact reviewed shell, rebuild, regular materializer, projection and U16 tuple product paths required")
        rows, unchanged = {}, []
        for compared in INPUT["native_comparison"]:
            name = compared["path"]
            current, mode = read(source / name)
            current_pin = dict(pin(current), mode=mode)
            require(current_pin["git_blob"] == compared["git_blob"] and mode == 0o644,
                    "fresh Git native comparison/current bytes differ: " + name)
            prior = old["files"].get(name)
            if prior is not None:
                restored = reader.fusion_replay(old_bytes[name], prior["native_to_current_edits"], reverse=True)
                native = restored if prior["native"] is not None else None
                native_pin = dict(pin(native), mode=0o644) if native is not None else None
                require(native_pin == prior["native"] and restored == (native or b""),
                        "complete original native byte inverse differs: " + name)
            elif name in INPUT["new_native_preimages"]:
                require(compared["status"] == "modified" and name in original_tree,
                        "newly mapped original native member must already exist")
                native, native_mode = read(base / name)
                native_pin = dict(pin(native), mode=native_mode)
                require(native_pin == INPUT["new_native_preimages"][name]
                        and original_tree[name] == {
                            "git_blob": native_pin["git_blob"], "mode": native_mode},
                        "complete fresh native preimage and original base Git binding differ")
            else:
                require(compared["status"] == "added" and name not in original_tree,
                        "new native absence must be explicit")
                native = native_pin = None
            if prior is not None and current_pin == prior["current"]:
                row = copy.deepcopy(prior)
                unchanged.append(name)
            else:
                left = (native or b"").decode().splitlines(keepends=True)
                right = current.decode().splitlines(keepends=True)
                edits = [{"native_lines": [a, b], "current_lines": [c, d],
                          "native_text": "".join(left[a:b]), "current_text": "".join(right[c:d])}
                         for kind, a, b, c, d in difflib.SequenceMatcher(a=left, b=right, autojunk=False).get_opcodes()
                         if kind != "equal"]
                row = {"current": current_pin, "native": native_pin,
                       "selected_by_original_historical_domain":
                           name in reader.ROOT_FILES or name.split("/", 1)[0] in reader.DIRECTORIES,
                       "native_to_current_edits": edits}
            require(reader.fusion_replay(current, row["native_to_current_edits"], reverse=True) == (native or b"")
                    and reader.fusion_replay(native or b"", row["native_to_current_edits"], reverse=False) == current,
                    "full native/current bidirectional replay differs: " + name)
            rows[name] = row
        selected = sorted(name for name, row in rows.items() if row["selected_by_original_historical_domain"])
        excluded = sorted(set(rows) - set(selected))
        deleted = sorted(name for name in selected if rows[name]["native"] is None)
        require(len(rows) == 133 and len(selected) == 125 and len(deleted) == 57
                and len(unchanged) == 115 and len(excluded) == 8
                and excluded == sorted(reader.FUSION_DOCS)
                and set(rows) - set(unchanged) == overlay_names,
                "complete new source relation cardinality/domain differs")
        mapping = dict(old, current_product_source_commit=INPUT["product_commit"],
                       current_product_source_tree=INPUT["product_tree"], files=rows)
        pages = load_module(source / PAGE_READER, "exact_original_pages_author")
        require(dict(pin(read(source / PAGE_READER)[0]), mode=0o644) == INPUT["page_reader_pin"],
                "original complete page helper changed")
        index_raw, physical, logical_pin = pages.paginate(mapping)
        require(len(physical) == 2 and len(index_raw) <= 1 << 20
                and all(len(raw) <= 1 << 20 for raw in physical.values()),
                "original physical one-MiB bounds exceeded")
        put(source / MAP, index_raw, replace=True)
        for name, raw in physical.items():
            put(source / name, raw, replace=(source / name).exists())
        new_reader = functional_reader
        assignments = {"FUSION_PRODUCT_MAP_PIN": pin(index_raw),
                       "FUSION_RELATION_LOGICAL_PIN": logical_pin,
                       "FUSION_RELATION_PAGE_PATHS": tuple(physical)}
        for name, value in assignments.items():
            new_reader = replace_assignment(new_reader, name, value)
        reader_changes = [
            (INPUT["old_product_commit"], INPUT["product_commit"]),
            (INPUT["old_product_tree"], INPUT["product_tree"]),
            ("fusion-15878b4-via-native-491884", "fusion-" + INPUT["product_commit"][:7] + "-via-native-491884"),
            ("all 126 changed paths", "all 133 changed paths"),
            ("all 118 selected paths", "all 125 selected paths"),
            ("len(files) == 126 and len(selected) == 118", "len(files) == 133 and len(selected) == 125"),
            ("complete-fusion-126", "complete-fusion-133"),
            ("original-domain-fusion-118", "original-domain-fusion-125"),
        ]
        new_reader, reader_substitutions = replace_exact(new_reader, reader_changes)
        normalized = new_reader
        for before, after in reversed(reader_changes):
            normalized = normalized.replace(after, before)
        for name in assignments:
            normalized = replace_assignment(normalized, name, assignment_value(functional_reader, name))
        require(ast_equal(normalized, functional_reader),
                "identity derivation changed the reviewed functional consumer AST")
        for previous, current in reversed(successor["exact_edits"]):
            require(normalized.count(current) == 1, "terminal functional inverse count differs")
            normalized = normalized.replace(current, previous)
        require(normalized.encode() == old_reader_raw
                and ast_equal(normalized, old_reader_raw.decode()),
                "entire original reader differs after the two explicit inverse layers")
        put(source / READER, new_reader.encode(), replace=True)
        test_changes = [
            ("fusion-15878b4-via-native-491884", "fusion-" + INPUT["product_commit"][:7] + "-via-native-491884"),
            ("test_complete_126_inverse", "test_complete_133_inverse"),
            ("test_original_118_domain", "test_original_125_domain"),
            ("len(inverse), 118", "len(inverse), 125"),
            ("complete-fusion-126", "complete-fusion-133"),
            ("original-domain-fusion-118", "original-domain-fusion-125"),
            ('receipt["observed_member_count"], 126', 'receipt["observed_member_count"], 133'),
            ('receipt["observed_member_count"], 118', 'receipt["observed_member_count"], 125'),
            ("sum(value is None for value in inverse.values()), 52", "sum(value is None for value in inverse.values()), 57"),
            ("len(before) - 52", "len(before) - 57"),
        ]
        test_fixture = INPUT["test_fixture_successor"]
        require(pin(old_test_raw) == test_fixture["before"], "complete original fixture test differs")
        functional_test = old_test_raw.decode()
        for previous, current in test_fixture["exact_edits"]:
            require(functional_test.count(previous) == 1, "fixture successor exact forward count differs")
            functional_test = functional_test.replace(previous, current)
        require(pin(functional_test.encode()) == test_fixture["after"],
                "complete reviewed workflow-composition fixture successor differs")
        new_test, test_substitutions = replace_exact(functional_test, test_changes)
        normalized = new_test
        for before, after in reversed(test_changes):
            normalized = normalized.replace(after, before)
        require(normalized == functional_test and ast_equal(normalized, functional_test),
                "test identity derivation changed the reviewed fixture successor")
        for previous, current in reversed(test_fixture["exact_edits"]):
            require(normalized.count(current) == 1, "fixture successor exact inverse count differs")
            normalized = normalized.replace(current, previous)
        require(normalized.encode() == old_test_raw and ast_equal(normalized, old_test_raw.decode()),
                "entire original test differs after the fixture and identity inverse layers")
        require(assignment_value(new_test, "FUSION_DOC_FIXTURES") == assignment_value(old_test_raw.decode(), "FUSION_DOC_FIXTURES"),
                "original eight complete compressed documentation fixtures changed")
        for name, encoded_doc in assignment_value(new_test, "FUSION_DOC_FIXTURES").items():
            require(gzip.decompress(base64.b64decode(encoded_doc, validate=True)) == read(source / name)[0],
                    "complete original documentation fixture mismatch")
        put(source / TEST, new_test.encode(), replace=True)
        require(read(source / TRANSPORT)[0] == old_transport, "original transport tests changed")
        derived_names = [MAP, READER, TEST, TRANSPORT, *physical]
        for name in derived_names:
            raw, mode = read(source / name)
            derived[name] = dict(pin(raw), mode=mode, text=raw.decode())
        consumer_patch = "".join("".join(difflib.unified_diff(
            read(base / name)[0].decode().splitlines(keepends=True),
            read(source / name)[0].decode().splitlines(keepends=True),
            fromfile="a/" + name, tofile="b/" + name)) for name in (READER, TEST, TRANSPORT))
        put(output / "derived-consumer.patch", consumer_patch.encode())
        full_before = snapshot(source)
        require(len(full_before) == 152, "complete source control member set differs")
        sparse = output / "sparse-source"
        sparse.mkdir()
        for name, entry in full_before.items():
            if name in excluded:
                continue
            put(sparse / name, read(source / name)[0])
        sparse_before = snapshot(sparse)
        require(set(sparse_before) == set(full_before) - set(excluded), "sparse original domain changed")
        result.update(product_commit=INPUT["product_commit"], product_tree=INPUT["product_tree"],
                      original_inputs=original_inputs, full_paths=133, original_domain_paths=125,
                      excluded_documentation=excluded, private_projection_deleted_paths=deleted,
                      unchanged_old_rows=unchanged, complete_forward_and_inverse_checked=True,
                      native_source_bytes_recovered_from_original_frozen_relation=True,
                      new_native_preimages_verified_from_fresh_git_pins=INPUT["new_native_preimages"],
                      original_reader_whole_AST_preserved=False,
                      original_reader_whole_AST_preserved_after_explicit_successor_inverse=True,
                      original_tests_whole_AST_preserved=False,
                      original_tests_whole_AST_preserved_after_explicit_fixture_inverse=True,
                      test_fixture_successor=test_fixture,
                      reader_substitutions=reader_substitutions, test_substitutions=test_substitutions,
                      map_index=pin(index_raw), logical_relation=logical_pin,
                      page_pins={name: pin(raw) for name, raw in physical.items()},
                      full_source_before=full_before, sparse_source_before=sparse_before,
                      derived_pins={name: {k: v for k, v in entry.items() if k != "text"} for name, entry in derived.items()},
                      consumer_patch=pin(consumer_patch.encode()))
        save()
        for root, label in [(source, "full"), (sparse, "sparse")]:
            run_module(root, TEST, 42, label + "-reader")
            run_module(root, TRANSPORT, 16, label + "-transport")
        run_module(source, INTEGRATION, 12, "paged-integration")
        run_module(source, ".github/scripts/test_hia_current_native_ci.py", 21, "current-ci")
        run_module(source, ".github/scripts/test_hia_native_collector_workflow.py", 12, "workflow-inverse")
        run_module(source, ".github/scripts/test_hia_native_single_working_source.py", 26,
                   "single-working", ("--original-prepare", str(source / READER)))
        run_module(source, ".github/scripts/test_hia_native_regular_materializer.py", 8, "regular-materializer")
        full_after, sparse_after = snapshot(source), snapshot(sparse)
        require(full_after == full_before and sparse_after == sparse_before,
                "complete control source changed during original tests")
        for name, expected in original_inputs.items():
            raw, mode = read(base / name)
            require(dict(pin(raw), mode=mode) == expected, "original frozen base input changed")
        for row in INPUT["overlay"]:
            raw, mode = read(product / row["path"])
            require(pin(raw)["git_blob"] == row["git_blob"] and mode == 0o644,
                    "original frozen product input changed")
        result.update(full_source_after=full_after, sparse_source_after=sparse_after,
                      all_128_controls_passed=True, original_116_passed=True,
                      paged_12_passed=True, additional_59_controls_passed=True, original_187_controls_passed=True,
                      regular_materializer_8_passed=True, tests_passed=195, status="PASS")
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error),
                           "traceback": traceback.format_exc()}
    result["seconds"] = time.monotonic() - start
    save()
    if time.monotonic() >= deadline:
        put(output / "report-before-late-save.json", read(output / "report.json")[0])
        result.update(status="HOLD", deadline_exceeded=True)
        save()
    members = {}
    for path in sorted(output.iterdir()):
        if path.is_file():
            raw, mode = read(path)
            members[path.name] = dict(pin(raw), mode=mode, text=raw.decode())
    packet = encoded({"schema": "hepta.runtime.r8-shell-rebuild-regular-final-relation-complete-packet.v6",
                      "report": result, "derived": derived, "files": members})
    put(output / "complete-packet.json", packet)
    chunks = [packet[index:index + 32768] for index in range(0, len(packet), 32768)]
    print("HIA_RELATION_PACKET_PIN " + json.dumps(pin(packet), sort_keys=True), flush=True)
    for index, chunk in enumerate(chunks):
        print("HIA_RELATION_PACKET_PART " + str(index) + " " + str(len(chunks)) + " "
              + base64.b64encode(chunk).decode(), flush=True)
    if time.monotonic() >= deadline:
        result.update(status="HOLD", deadline_exceeded_after_packet=True)
        save()
    print("HIA_RELATION_TERMINAL " + json.dumps({"status": result["status"],
          "seconds": time.monotonic() - start, "tests_passed": result.get("tests_passed", 0),
          "packet": pin(packet)}, sort_keys=True), flush=True)
    if time.monotonic() >= deadline:
        result.update(status="HOLD", deadline_exceeded_after_terminal_flush=True)
        save()
        return 1
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
