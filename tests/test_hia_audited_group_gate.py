#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline admission/refusal controls; these fixtures do not execute native code."""
from __future__ import annotations
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/hia_audited_group_gate.py"
gate = types.ModuleType("hia_audited_group_gate")
gate.__file__ = str(HELPER)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), gate.__dict__)
ORIGINAL_STAGE_SHA256 = {
    "Bind the original successful Agent fixture manifests for Typed MCP": "53e303152a31f7c01ddb83694ca315a7b7cf8f34accb16b8b1417636f2f998f1",
    "Build the exact Runtime candidate": "ffae6cd028ae1c3b3f22146dffb3dc7674d319eecdcd1ef51fef4367189c84af",
    "Checkout exact Runtime candidate": "2b1249e3adcf363875533020852fd18afc42181fb24b73b02b620f57efab295e",
    "Checkout the frozen Hepta candidate": "96944ac62783aef0c51cf0b5de2bd6f20b5ad0c7f8efe69ceda10029b9c109a3",
    "Complete source pipeline through actual MCP and original SSH owners": "6f98ca4c6e680ca2260f0511be0ce81baa3d024c111f35bab6f0218bcd61aed5",
    "Complete source pipeline through original isolated Agent workers": "1ae36f1675dcf1891ab9821fa976bc77de8afd1a3773baa122cf842546e0ed5f",
    "Complete source pipeline through the original public API and CLI": "42b609e9fed13cf466105f7303a40a5ebe8ca47c3194736169c1a8471ba2c09a",
    "Execute the reviewed MCP object through the same-source HIA linker": "693d831bf67beb1f0f27c60ecf009c65b7c0c30ba3b237a32dd6c6a313a2289a",
    "Install native prerequisites and real OpenSSH": "05d71083bf66190c87b4f15275d314d8367407715770a729e44f87cad50caea2",
    "Install pinned Runtime toolchain": "77a56d340579a2d87ef366ac8f5e31652cfd6855dc48e0b9a7d1e382ee6c1b26",
    "Install qualification Python": "b78fd5a6287eeae3850b4fb53e36f2ef2ee7ab36741facf8cfedf6eda3caa1d5",
    "Language qualification from the same Hepta source": "2bdcb9752830106c8cb191aac57a71b022b7779820159be0ba19a918a64801b2",
    "Original Typed Agent and installed worker controls from the same cold": "3c528f3b5e990fd06a4a22325dadd9445fb543d65682bd1164962e81da277cad",
    "Original Typed installed pipeline controls from the same cold": "2ef4bcfd3b10883b75db1dd72b2af4a6007eb752d4035ae8094be45316b544c2",
    "Original source-only cold replay with unchanged 180-second budget": "403983c190f22a1ec78857397e66152651b0b2dcc7c7559f1b57698078c8bc6f",
    "Preserve candidate source identities": "0327606129fd0bf1ff0f05b92eed44331d33e7470b7d4348a6bef68ba448d9c3",
    "Preserve complete source-pipeline custody and refusal controls": "32280d55d63f422f725313c8ef76dfb0861b38add324e4f3bc9d1f9179672150",
    "Require an exact Hepta source commit": "5d1b4623425651a19c9df26f359bb98b0684d5098554644e1202e1a8e34ada35",
    "Require the complete generated catalog from the exact Hepta checkout": "e86d5ebc6502edb8f9ab82f7ea4913b8e01a9196a58b4c70eea9719968f05d90",
    "Restore original reviewed catalog checker source": "a5f342e607ea5dc22d2de713f4dfa7174e08d7ba7ad2b144979f9b10fbdb0cae",
    "Retain raw qualification reports, source exports and MCP records": "6e1519f7c5852241f4def91c3a73e685ebf4ec3babec344f8cd3561b5c3f2719"
}
RUNTIME = "1" * 40
CORE = "2" * 40
SOURCES = {"runtime": {"commit": RUNTIME, "tree": "3" * 40},
           "hepta": {"commit": CORE, "tree": "4" * 40}}
RUN_ID = "12345"
ATTEMPT = "1"
PIN = {"bytes": 1, "sha256": "5" * 64}

def stage_values(route):
    omitted = {"integration"} if route == "complete-pipeline" else {
        "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
    return {name: "skipped" if name in omitted else "success" for name in gate.STAGES}

def stage_report(route):
    values = stage_values(route)
    return {"status": "PASS", "route": route,
            "runtime_source": RUNTIME, "hepta_source": CORE,
            "original_job_timeout_minutes": 60, "cold_wall_seconds": 180,
            "cold_cleanup_seconds": 3,
            "original_stage_outcomes": {k: v for k, v in values.items()
                                        if not k.startswith(("typed_", "complete_pipeline_"))},
            "typed_stage_outcomes": {k: v for k, v in values.items() if k.startswith("typed_")},
            "complete_pipeline_stage_outcomes": {
                k: v for k, v in values.items() if k.startswith("complete_pipeline_")}}

def report_fixture(route, consumer=False):
    checks = (gate.PIPELINE_CHECKS["consumer" if consumer else "mcp"]
              if route == "complete-pipeline" else gate.GROUPS[route]["checks"])
    result = {"status": "PASS", "cleanup_errors": [], "sources": copy.deepcopy(SOURCES),
              "sources_after": copy.deepcopy(SOURCES),
              "checks": {name: True for name in checks},
              "client_sha256": gate.NATIVE_SOURCE[2]}
    if consumer:
        result["external_object_consumer"] = {
            "status": "PASS", "generated_object_executed": True, "cases_passed": 3,
            "cases": [{"entry": entry, "execution_attempted": True,
                       "execution": {"status": "PASS", "returncode": code, "expected_exit": code,
                                     "wall_limit_seconds": 5, "executable_process_observed": True,
                                     "leader_reaped": True,
                                     "owned_process_group_cleanup_returned": True,
                                     "exact_sealed_bytes_before_and_after": True}}
                      for entry, code in zip(("probe_zero", "probe_five", "probe_eight"), (37, 47, 65))]}
    return result

def group_fixture(route):
    reports = [{"path": "hia-common-native/report.json", **PIN,
                "checks": gate.GROUPS[route]["checks"], "status": "PASS"}]
    if route == "complete-pipeline":
        reports = [{"path": "hia-complete-pipeline-mcp/report.json", **PIN,
                    "checks": gate.PIPELINE_CHECKS["mcp"], "status": "PASS"},
                   {"path": "hia-complete-pipeline-object-consumer/report.json", **PIN,
                    "checks": gate.PIPELINE_CHECKS["consumer"], "status": "PASS"}]
    return {"schema": gate.SCHEMA, "status": "PASS", "route": route,
            "runtime_commit": RUNTIME, "hepta_commit": CORE,
            "run_id": RUN_ID, "run_attempt": ATTEMPT,
            "budgets": copy.deepcopy(gate.BUDGETS), "native_flags": gate.GROUPS[route]["flags"],
            "sources": copy.deepcopy(SOURCES), "catalog_sha256": "6" * 64,
            "stage_report": copy.deepcopy(PIN), "stages": stage_values(route),
            "reports": copy.deepcopy(reports), "error": None,
            "single_original_native_sequence_qualified": False,
            "whole_worker_native": False, "production_activated": False}

def group_fixtures():
    return [group_fixture(route) for route in gate.GROUPS]

def validate(records):
    return gate.validate_records(records, RUNTIME, CORE, RUN_ID, ATTEMPT)

def json_file(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


# The current manifest selector is an explicit source migration. Map only its
# two exact reviewed steps back to the original bodies before checking every
# original step digest. No original digest or downstream assertion is replaced.
SOURCE_SELECTION_STEP_PROJECTION = (
    ("      - name: Select exact Hepta commit from the Runtime manifest\n        id: pair\n        env:\n          HIA_REQUESTED_HEPTA_SOURCE: ${{ inputs.hepta_source_sha }}\n        run: |\n          set -euo pipefail\n          python3 -I -B scripts/hia_current_module_core_ci.py source \\\n            --pair config/hia-source-pair.json --github-env \\\n            --hepta-source-sha \"$HIA_REQUESTED_HEPTA_SOURCE\" \\\n            --output \"$RUNNER_TEMP/hia-common-stage/source-pair-selection.json\"\n", "      - name: Require an exact Hepta source commit\n        shell: bash\n        run: |\n          set -euo pipefail\n          [[ \"$HEPTA_SOURCE_SHA\" =~ ^[0-9a-f]{40}$ ]]\n"),
    ("      - name: Checkout the frozen Hepta candidate\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          repository: TrillionniumFoundation/Hepta\n          ref: ${{ steps.pair.outputs.hepta_source_sha }}\n          path: hia-source\n          persist-credentials: false\n", "      - name: Checkout the frozen Hepta candidate\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          repository: TrillionniumFoundation/Hepta\n          ref: ${{ env.HEPTA_SOURCE_SHA }}\n          path: hia-source\n          persist-credentials: false\n"),
)

CURRENT_AGGREGATE_SOURCE_STEP = "      - name: Admit the complete same-source profile inventory\n        env:\n          RUNTIME_SOURCE_SHA: ${{ github.event.pull_request.head.sha || github.sha }}\n          HEPTA_SOURCE_SHA: ${{ needs.common-native.outputs.hepta_source_sha }}\n        run: |\n          set -euo pipefail\n          python3 -I -B scripts/hia_audited_group_gate.py verify \\\n            --records \"$RUNNER_TEMP/hia-audited-group-records\" \\\n            --output \"$RUNNER_TEMP/hia-audited-groups.json\" \\\n            --runtime-sha \"$RUNTIME_SOURCE_SHA\" --hepta-sha \"$HEPTA_SOURCE_SHA\" \\\n            --run-id \"$GITHUB_RUN_ID\" --attempt \"$GITHUB_RUN_ATTEMPT\"\n"

# Scheduling migration is inverted only for the five exact reviewed steps.
# Original step hashes, tests, branch guards, environments and outcomes remain.
PARALLEL_PREREQUISITE_STEP_PROJECTION = [
    [
        "      - name: Reject foreign cold sources and cached or hidden import substitutions\n        id: source_controls\n        run: |\n          set -euo pipefail\n          python -I -B tests/test_hia_native_helper_mcp_integration.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/source-admission-tests.log\"\n          python -I -B tests/test_hia_audited_group_gate.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/profile-group-controls.log\"\n          python -I -B tests/test_hia_audited_prerequisite_group.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/prerequisite-process-controls.log\"\n",
        "      - name: Reject foreign cold sources and cached or hidden import substitutions\n        id: source_controls\n        run: |\n          set -euo pipefail\n          python -I -B tests/test_hia_native_helper_mcp_integration.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/source-admission-tests.log\"\n          python -I -B tests/test_hia_audited_group_gate.py -v 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/profile-group-controls.log\"\n"
    ],
    [
        "      - name: Complete source pipeline through the original public API and CLI\n        id: complete_pipeline_api\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_COMPLETE_PIPELINE_SOURCE_EVIDENCE: ${{ runner.temp }}/hia-complete-pipeline-api\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B ../scripts/hia_audited_prerequisite_group.py run \\\n            --suite complete_pipeline_api --core \"$PWD\" --temporary \"$RUNNER_TEMP\"\n",
        "      - name: Complete source pipeline through the original public API and CLI\n        id: complete_pipeline_api\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_COMPLETE_PIPELINE_SOURCE_EVIDENCE: ${{ runner.temp }}/hia-complete-pipeline-api\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B tools/run_hia_unittest_gate.py tests.test_hia_complete_pipeline_source.CompletePipelineNativeTests 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/complete-pipeline-api.log\"\n"
    ],
    [
        "      - name: Complete source pipeline through original isolated Agent workers\n        id: complete_pipeline_agent\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_COMPLETE_PIPELINE_AGENT_EVIDENCE: ${{ runner.temp }}/hia-complete-pipeline-agent\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B ../scripts/hia_audited_prerequisite_group.py result \\\n            --suite complete_pipeline_agent --core \"$PWD\" --temporary \"$RUNNER_TEMP\" \\\n            --expected-report-sha256 \"${{ steps.complete_pipeline_api.outputs.prerequisites_sha256 }}\"\n",
        "      - name: Complete source pipeline through original isolated Agent workers\n        id: complete_pipeline_agent\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_COMPLETE_PIPELINE_AGENT_EVIDENCE: ${{ runner.temp }}/hia-complete-pipeline-agent\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B tools/run_hia_unittest_gate.py tests.test_hia_complete_pipeline_agent.CompletePipelineAgentNativeTests 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/complete-pipeline-agent.log\"\n"
    ],
    [
        "      - name: Original Typed installed pipeline controls from the same cold\n        id: typed_installed\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_FIXTURE_EVIDENCE: ${{ runner.temp }}/hia-typed-workspace-installed\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B ../scripts/hia_audited_prerequisite_group.py result \\\n            --suite typed_installed --core \"$PWD\" --temporary \"$RUNNER_TEMP\" \\\n            --expected-report-sha256 \"${{ steps.complete_pipeline_api.outputs.prerequisites_sha256 }}\"\n",
        "      - name: Original Typed installed pipeline controls from the same cold\n        id: typed_installed\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_TYPED_WORKSPACE_INSTALLED_FIXTURE_EVIDENCE: ${{ runner.temp }}/hia-typed-workspace-installed\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B tools/run_hia_unittest_gate.py tests.test_hia_typed_workspace_installed_pipeline.TypedWorkspaceInstalledNativeTests 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/typed-installed-tests.log\"\n"
    ],
    [
        "      - name: Original Typed Agent and installed worker controls from the same cold\n        id: typed_agent\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_TYPED_WORKSPACE_AGENT_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_TYPED_WORKSPACE_AGENT_FIXTURE_EVIDENCE: ${{ runner.temp }}/hia-typed-workspace-agent\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B ../scripts/hia_audited_prerequisite_group.py result \\\n            --suite typed_agent --core \"$PWD\" --temporary \"$RUNNER_TEMP\" \\\n            --expected-report-sha256 \"${{ steps.complete_pipeline_api.outputs.prerequisites_sha256 }}\"\n",
        "      - name: Original Typed Agent and installed worker controls from the same cold\n        id: typed_agent\n        if: ${{ !cancelled() && steps.dependencies.outcome == 'success' && steps.cold.outcome == 'success' }}\n        working-directory: hia-source\n        env:\n          HEPTA_HIA_TYPED_WORKSPACE_AGENT_COLD_REPORT: ${{ runner.temp }}/hia-common-cold.json\n          HEPTA_HIA_TYPED_WORKSPACE_AGENT_FIXTURE_EVIDENCE: ${{ runner.temp }}/hia-typed-workspace-agent\n        run: |\n          set -euo pipefail\n          umask 077\n          python -I -B tools/run_hia_unittest_gate.py tests.test_hia_typed_workspace_agent.TypedWorkspaceAgentNativeTests 2>&1 | tee \"$RUNNER_TEMP/hia-common-stage/typed-agent-tests.log\"\n"
    ]
]

PARALLEL_TRIGGER_PATH_PROJECTION = [
    [
        "  push:\n    branches:\n      - main\n      - 'audit/hia-audited-candidate-*'\n      - 'audit/runtime-current-main-typed-a6095'\n    paths:\n      # Shared transport, admission, process ownership and output observation\n      # are part of the HIA route even when no hia_* file changes.\n      - 'config/hia-source-pair.json'\n      - 'scripts/hia_current_module_core_ci.py'\n      - 'src/**'\n      - 'Cargo.toml'\n      - 'Cargo.lock'\n      - 'vendor/**'\n      - 'deploy/hia_mcp_catalog.py'\n      - 'deploy/mcp_tool_contract.py'\n      - 'deploy/contracts/hepta-hia-agent-native-v1.json'\n      - 'tests/hia_mcp_catalog_tests.py'\n      - 'tests/hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_native_helper_mcp_integration.py'\n      - 'scripts/hia_audited_group_gate.py'\n      - 'tests/test_hia_audited_group_gate.py'\n      - 'scripts/hia_audited_prerequisite_group.py'\n      - 'tests/test_hia_audited_prerequisite_group.py'\n      - 'docs/HIA_AUDITED_PROFILE_GROUPS.md'\n      - 'tests/hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_prepared_context.py'\n      - 'tests/test_hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_object_consumer.py'\n      - 'tests/test_hia_complete_pipeline_object_consumer.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_OBJECT_CONSUMER.md'\n      - 'tests/test_hia_existing_dev_ssh.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_MCP_QUALIFICATION.md'\n      - '.github/workflows/hia-audited-candidate-integration.yml'\n      - '.github/workflows/hia-source-pair-integration.yml'\n      - '.github/workflows/hia-explicit-product-integration.yml'\n      - 'tests/hia_scalar_call_mcp_integration.py'\n      - 'tests/test_hia_scalar_call_mcp_integration.py'\n",
        "  push:\n    branches:\n      - main\n      - 'audit/hia-audited-candidate-*'\n      - 'audit/runtime-current-main-typed-a6095'\n    paths:\n      # Shared transport, admission, process ownership and output observation\n      # are part of the HIA route even when no hia_* file changes.\n      - 'config/hia-source-pair.json'\n      - 'scripts/hia_current_module_core_ci.py'\n      - 'src/**'\n      - 'Cargo.toml'\n      - 'Cargo.lock'\n      - 'vendor/**'\n      - 'deploy/hia_mcp_catalog.py'\n      - 'deploy/mcp_tool_contract.py'\n      - 'deploy/contracts/hepta-hia-agent-native-v1.json'\n      - 'tests/hia_mcp_catalog_tests.py'\n      - 'tests/hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_native_helper_mcp_integration.py'\n      - 'scripts/hia_audited_group_gate.py'\n      - 'tests/test_hia_audited_group_gate.py'\n      - 'docs/HIA_AUDITED_PROFILE_GROUPS.md'\n      - 'tests/hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_prepared_context.py'\n      - 'tests/test_hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_object_consumer.py'\n      - 'tests/test_hia_complete_pipeline_object_consumer.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_OBJECT_CONSUMER.md'\n      - 'tests/test_hia_existing_dev_ssh.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_MCP_QUALIFICATION.md'\n      - '.github/workflows/hia-audited-candidate-integration.yml'\n      - '.github/workflows/hia-source-pair-integration.yml'\n      - '.github/workflows/hia-explicit-product-integration.yml'\n      - 'tests/hia_scalar_call_mcp_integration.py'\n      - 'tests/test_hia_scalar_call_mcp_integration.py'\n"
    ],
    [
        "  pull_request:\n    paths:\n      - 'config/hia-source-pair.json'\n      - 'scripts/hia_current_module_core_ci.py'\n      - 'src/**'\n      - 'Cargo.toml'\n      - 'Cargo.lock'\n      - 'vendor/**'\n      - 'deploy/hia_mcp_catalog.py'\n      - 'deploy/mcp_tool_contract.py'\n      - 'deploy/contracts/hepta-hia-agent-native-v1.json'\n      - 'tests/hia_mcp_catalog_tests.py'\n      - 'tests/hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_native_helper_mcp_integration.py'\n      - 'scripts/hia_audited_group_gate.py'\n      - 'tests/test_hia_audited_group_gate.py'\n      - 'scripts/hia_audited_prerequisite_group.py'\n      - 'tests/test_hia_audited_prerequisite_group.py'\n      - 'docs/HIA_AUDITED_PROFILE_GROUPS.md'\n      - 'tests/hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_prepared_context.py'\n      - 'tests/test_hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_object_consumer.py'\n      - 'tests/test_hia_complete_pipeline_object_consumer.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_OBJECT_CONSUMER.md'\n      - 'tests/test_hia_existing_dev_ssh.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_MCP_QUALIFICATION.md'\n      - '.github/workflows/hia-audited-candidate-integration.yml'\n      - '.github/workflows/hia-source-pair-integration.yml'\n      - '.github/workflows/hia-explicit-product-integration.yml'\n      - 'tests/hia_scalar_call_mcp_integration.py'\n      - 'tests/test_hia_scalar_call_mcp_integration.py'\n",
        "  pull_request:\n    paths:\n      - 'config/hia-source-pair.json'\n      - 'scripts/hia_current_module_core_ci.py'\n      - 'src/**'\n      - 'Cargo.toml'\n      - 'Cargo.lock'\n      - 'vendor/**'\n      - 'deploy/hia_mcp_catalog.py'\n      - 'deploy/mcp_tool_contract.py'\n      - 'deploy/contracts/hepta-hia-agent-native-v1.json'\n      - 'tests/hia_mcp_catalog_tests.py'\n      - 'tests/hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_native_helper_mcp_integration.py'\n      - 'scripts/hia_audited_group_gate.py'\n      - 'tests/test_hia_audited_group_gate.py'\n      - 'docs/HIA_AUDITED_PROFILE_GROUPS.md'\n      - 'tests/hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_prepared_context.py'\n      - 'tests/test_hia_complete_pipeline_mcp_integration.py'\n      - 'tests/hia_complete_pipeline_object_consumer.py'\n      - 'tests/test_hia_complete_pipeline_object_consumer.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_OBJECT_CONSUMER.md'\n      - 'tests/test_hia_existing_dev_ssh.py'\n      - 'docs/HIA_COMPLETE_PIPELINE_MCP_QUALIFICATION.md'\n      - '.github/workflows/hia-audited-candidate-integration.yml'\n      - '.github/workflows/hia-source-pair-integration.yml'\n      - '.github/workflows/hia-explicit-product-integration.yml'\n      - 'tests/hia_scalar_call_mcp_integration.py'\n      - 'tests/test_hia_scalar_call_mcp_integration.py'\n"
    ]
]

def original_parallel_prerequisite_projection(workflow):
    for current, original in PARALLEL_TRIGGER_PATH_PROJECTION:
        header = current.splitlines(keepends=True)[0]
        matches = list(re.finditer(r"(?m)^" + re.escape(header), workflow))
        if len(matches) != 1:
            raise ValueError("reviewed push and pull-request prerequisite paths differ")
        start, body = matches[0].start(), matches[0].end()
        following = re.search(r"(?m)^(?:\S|  \S)", workflow[body:])
        end = len(workflow) if following is None else body + following.start()
        if workflow[start:end] != current:
            raise ValueError("reviewed push and pull-request prerequisite paths differ")
        workflow = workflow[:start] + original + workflow[end:]
    observed = {}
    for part in re.split(r"(?m)(?=^      - name: )", workflow):
        if not part.startswith("      - name: "):
            continue
        part = re.split(r"\n  [a-z0-9-]+:", part, maxsplit=1)[0].rstrip() + "\n"
        name = part.splitlines()[0].split(": ", 1)[1]
        if name in observed:
            raise ValueError("duplicate prerequisite workflow step")
        observed[name] = part
    jobs = workflow.split("\n  common-native:\n")
    if len(jobs) != 2:
        raise ValueError("one original prerequisite job required")
    common = re.split(r"\n  [a-z0-9-]+:", jobs[1], maxsplit=1)[0]
    positions = []
    for current, original in PARALLEL_PREREQUISITE_STEP_PROJECTION:
        name = current.splitlines()[0].split(": ", 1)[1]
        if (observed.get(name) != current or workflow.count(current) != 1
                or common.count(current) != 1):
            raise ValueError("reviewed independent prerequisite scheduling differs")
        positions.append(workflow.index(current))
        workflow = workflow.replace(current, original, 1)
    if positions != sorted(positions) or len(set(positions)) != 5:
        raise ValueError("original prerequisite step ordering differs")
    return workflow

def original_audited_step_projection(workflow):
    workflow = original_parallel_prerequisite_projection(workflow)
    observed = {}
    for part in re.split(r"(?m)(?=^      - name: )", workflow):
        if not part.startswith("      - name: "):
            continue
        part = re.split(r"\n  [a-z0-9-]+:", part, maxsplit=1)[0]
        name = part.splitlines()[0].split(": ", 1)[1]
        if name in observed:
            raise ValueError("duplicate current workflow step")
        observed[name] = part.rstrip() + "\n"
    sections = workflow.split("\njobs:\n")
    if len(sections) != 2:
        raise ValueError("one workflow jobs section required")
    jobs = {}
    for part in re.split(r"(?m)(?=^  [a-z0-9-]+:\n)", sections[1]):
        match = re.match(r"  ([a-z0-9-]+):\n", part)
        if match is None:
            continue
        name = match.group(1)
        if name in jobs:
            raise ValueError("duplicate workflow job")
        jobs[name] = part
    common = jobs.get("common-native", "").split("\n    steps:\n", 1)
    aggregate = jobs.get("both-original-routes", "").split("\n    steps:\n", 1)
    if (len(common) != 2 or len(aggregate) != 2
            or common[0].count("\n    outputs:\n") != 1
            or re.findall(r"(?m)^      hepta_source_sha: (.+)$", common[0])
            != ["${{ steps.pair.outputs.hepta_source_sha }}"]
            or re.findall(r"(?m)^    needs: (.+)$", aggregate[0]) != ["common-native"]
            or observed.get("Admit the complete same-source profile inventory")
            != CURRENT_AGGREGATE_SOURCE_STEP
            or aggregate[1].count(CURRENT_AGGREGATE_SOURCE_STEP) != 1):
        raise ValueError("same selected Core must cross the job output boundary")
    positions = []
    for current, original in SOURCE_SELECTION_STEP_PROJECTION:
        current_name = current.splitlines()[0].split(": ", 1)[1]
        original_name = original.splitlines()[0].split(": ", 1)[1]
        if (observed.get(current_name) != current
                or workflow.count(current) != 1
                or common[1].count(current) != 1
                or (original_name != current_name and original_name in observed)):
            raise ValueError("reviewed manifest source selection differs")
        positions.append(workflow.index(current))
        workflow = workflow.replace(current, original, 1)
    if positions != sorted(positions) or len(set(positions)) != 2:
        raise ValueError("manifest selection must precede checkout")
    return workflow

class ProfileGroupTests(unittest.TestCase):
    def test_original_harness_and_flag_union_are_preserved(self):
        gate.assert_harness(ROOT)
        expected = {
            "--assembly-v2", "--native-slot-status", "--selfhost-object-producer",
            "--selfhost-scalar-shared-producer", "--selfhost-scalar-shared-execution",
            "--selfhost-scalar-leaf-execution", "--hosted-arm64-objects",
            "--hosted-arm64-object-proofs", "--hosted-arm64-native-owners",
            "--hosted-arm64-native-core-owners", "--hosted-arm64-native-json-core-owners"}
        scalar = set(gate.native_flags("native-scalar"))
        arm = set(gate.native_flags("native-arm64"))
        self.assertEqual(scalar | arm, expected)
        self.assertFalse(scalar & arm)
        self.assertTrue({"--assembly-v2", "--native-slot-status"} <= scalar)
        self.assertEqual(arm, {name for name in expected if name.startswith("--hosted-arm64")})
        for route in ("native", "unknown", "complete-pipeline"):
            with self.subTest(route=route), self.assertRaises(ValueError):
                gate.native_flags(route)
        a = set(gate.GROUPS["native-scalar"]["checks"])
        b = set(gate.GROUPS["native-arm64"]["checks"])
        self.assertEqual((len(a), len(b), len(a & b), len(a | b)), (47, 91, 15, 123))

    def test_every_unchanged_original_workflow_step_is_byte_bound(self):
        workflow = original_audited_step_projection(
            (ROOT / ".github/workflows/hia-audited-candidate-integration.yml").read_text())
        observed = {}
        for part in re.split(r"(?m)(?=^      - name: )", workflow):
            if not part.startswith("      - name: "):
                continue
            part = re.split(r"\n  [a-z0-9-]+:", part, maxsplit=1)[0]
            name = part.splitlines()[0].split(": ", 1)[1]
            self.assertNotIn(name, observed)
            observed[name] = hashlib.sha256((part.rstrip() + "\n").encode()).hexdigest()
        self.assertGreater(len(ORIGINAL_STAGE_SHA256), 15)
        for name, digest in ORIGINAL_STAGE_SHA256.items():
            with self.subTest(step=name):
                self.assertEqual(observed.get(name), digest)
        for fragment in ("route: [native-scalar, native-arm64, complete-pipeline]",
                         "    timeout-minutes: 60\n", "mapfile -t native_args",
                         "native_args[@]", "typed_workspace_args[@]",
                         "python -I -B tests/test_hia_native_helper_mcp_integration.py -v",
                         "python -I -B tests/test_hia_audited_group_gate.py -v",
                         'test "$ORIGINAL_ROUTE_RESULT" = success',
                         "pattern: hia-audited-group-*", "github.run_id", "github.run_attempt"):
            self.assertIn(fragment, workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertNotIn("cancel-in-progress: true", workflow)

    def test_manifest_source_selection_inverse_refuses_missing_or_changed_selector(self):
        workflow = (ROOT / ".github/workflows/hia-audited-candidate-integration.yml").read_text()
        selector = SOURCE_SELECTION_STEP_PROJECTION[0][0]
        mutations = (
            "",
            selector.replace("id: pair", "id: other"),
            selector.replace("config/hia-source-pair.json", "config/foreign-pair.json"),
            selector.replace("--github-env", "--unknown-output"),
            selector.replace("inputs.hepta_source_sha", "inputs.foreign_source_sha"),
            selector.replace('"$HIA_REQUESTED_HEPTA_SOURCE"', '"main"'),
            selector.replace("source-pair-selection.json", "unbound-selection.json"),
            selector + "          true # unreviewed command\n",
        )
        for changed in mutations:
            with self.subTest(selector=changed), self.assertRaises(ValueError):
                original_audited_step_projection(workflow.replace(selector, changed, 1))
        checkout = SOURCE_SELECTION_STEP_PROJECTION[1][0]
        late = workflow.replace(selector, "", 1).replace(checkout, checkout + selector, 1)
        with self.assertRaises(ValueError):
            original_audited_step_projection(late)
        for duplicate in (selector, SOURCE_SELECTION_STEP_PROJECTION[0][1]):
            with self.subTest(duplicate=duplicate), self.assertRaises(ValueError):
                original_audited_step_projection(workflow + "\n" + duplicate)

    def test_manifest_source_selection_inverse_refuses_foreign_checkout_or_duplicate(self):
        workflow = (ROOT / ".github/workflows/hia-audited-candidate-integration.yml").read_text()
        checkout = SOURCE_SELECTION_STEP_PROJECTION[1][0]
        for changed in (
            "",
            checkout.replace("steps.pair.outputs.hepta_source_sha", "env.HEPTA_SOURCE_SHA"),
            checkout.replace("steps.pair.outputs.hepta_source_sha", "needs.other.outputs.hepta_source_sha"),
            checkout.replace("steps.pair.outputs.hepta_source_sha", "steps.other.outputs.hepta_source_sha"),
            checkout.replace("TrillionniumFoundation/Hepta", "another/Core"),
            checkout.replace("path: hia-source", "path: unbound-source"),
            checkout.replace("persist-credentials: false", "persist-credentials: true"),
        ):
            with self.subTest(checkout=changed), self.assertRaises(ValueError):
                original_audited_step_projection(workflow.replace(checkout, changed, 1))
        with self.assertRaises(ValueError):
            original_audited_step_projection(workflow + "\n" + checkout)
        selection = SOURCE_SELECTION_STEP_PROJECTION[0][0]
        for moved in ((selection,), (checkout,), (selection, checkout)):
            altered = workflow
            for step in moved:
                self.assertEqual(altered.count(step), 1)
                altered = altered.replace(step, "", 1)
            altered += ("\n  unrelated-route:\n"
                        "    runs-on: ubuntu-latest\n"
                        "    steps:\n" + "".join(moved))
            with self.subTest(moved_to_foreign_job=len(moved)), self.assertRaises(ValueError):
                original_audited_step_projection(altered)
        bridge_changes = (
            ("    outputs:\n      hepta_source_sha: ${{ steps.pair.outputs.hepta_source_sha }}\n", ""),
            ("      hepta_source_sha: ${{ steps.pair.outputs.hepta_source_sha }}", "      hepta_source_sha: ${{ steps.other.outputs.hepta_source_sha }}"),
            ("    needs: common-native", "    needs: another-native"),
            ("          HEPTA_SOURCE_SHA: ${{ needs.common-native.outputs.hepta_source_sha }}", "          HEPTA_SOURCE_SHA: ${{ needs.other.outputs.hepta_source_sha }}"),
            ("          HEPTA_SOURCE_SHA: ${{ needs.common-native.outputs.hepta_source_sha }}\n", ""),
        )
        for before, after in bridge_changes:
            self.assertEqual(workflow.count(before), 1)
            with self.subTest(bridge=before), self.assertRaises(ValueError):
                original_audited_step_projection(workflow.replace(before, after, 1))
        changed = CURRENT_AGGREGATE_SOURCE_STEP.replace(
            '--runtime-sha "$RUNTIME_SOURCE_SHA" --hepta-sha "$HEPTA_SOURCE_SHA"',
            '--runtime-sha "$RUNTIME_SOURCE_SHA" --hepta-sha main', 1)
        self.assertNotEqual(changed, CURRENT_AGGREGATE_SOURCE_STEP)
        self.assertEqual(workflow.count(CURRENT_AGGREGATE_SOURCE_STEP), 1)
        with self.assertRaises(ValueError):
            original_audited_step_projection(workflow.replace(CURRENT_AGGREGATE_SOURCE_STEP, changed, 1))

    def test_all_original_stage_outcomes_required(self):
        for route in gate.GROUPS:
            good = stage_report(route)
            self.assertEqual(gate.validate_outcomes(route, good), stage_values(route))
            for group in ("original_stage_outcomes", "typed_stage_outcomes",
                          "complete_pipeline_stage_outcomes"):
                for stage in good[group]:
                    altered = copy.deepcopy(good)
                    altered[group][stage] = "skipped" if good[group][stage] == "success" else "success"
                    with self.subTest(route=route, stage=stage), self.assertRaises(ValueError):
                        gate.validate_outcomes(route, altered)
            for key in ("original_job_timeout_minutes", "cold_wall_seconds", "cold_cleanup_seconds"):
                altered = copy.deepcopy(good)
                altered[key] += 1
                with self.subTest(route=route, budget=key), self.assertRaises(ValueError):
                    gate.validate_outcomes(route, altered)

    def test_native_reports_require_all_checks_and_completed_source_custody(self):
        for route in ("native-scalar", "native-arm64"):
            good = report_fixture(route)
            self.assertEqual(gate.validate_report(good, SOURCES, route),
                             gate.GROUPS[route]["checks"])
            bads = []
            for key, value in (("status", "STARTED"), ("status", "HOLD"), ("status", None),
                               ("cleanup_errors", ["unreaped"]),
                               ("sources_after", {}), ("client_sha256", "0" * 64)):
                bad = copy.deepcopy(good)
                bad[key] = value
                bads.append(bad)
            bad = copy.deepcopy(good)
            bad["checks"].pop(next(iter(bad["checks"])))
            bads.append(bad)
            bad = copy.deepcopy(good)
            bad["checks"][next(iter(bad["checks"]))] = 1
            bads.append(bad)
            for bad in bads:
                with self.subTest(route=route, bad=bad.get("status")), self.assertRaises(ValueError):
                    gate.validate_report(bad, SOURCES, route)

    def test_complete_pipeline_checks_and_actual_execution_fields_required(self):
        for consumer in (False, True):
            good = report_fixture("complete-pipeline", consumer)
            self.assertTrue(gate.validate_report(good, SOURCES, "complete-pipeline", consumer=consumer))
            bad = copy.deepcopy(good)
            bad["checks"].pop(next(iter(bad["checks"])))
            with self.assertRaises(ValueError):
                gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=consumer)
        good = report_fixture("complete-pipeline", True)
        for index in range(3):
            for field, value in (("returncode", 99), ("expected_exit", 99), ("wall_limit_seconds", 6),
                                 ("leader_reaped", False), ("owned_process_group_cleanup_returned", False),
                                 ("executable_process_observed", False),
                                 ("exact_sealed_bytes_before_and_after", False), ("status", "STARTED")):
                bad = copy.deepcopy(good)
                bad["external_object_consumer"]["cases"][index]["execution"][field] = value
                with self.subTest(case=index, field=field), self.assertRaises(ValueError):
                    gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True)
        bad = copy.deepcopy(good)
        bad["external_object_consumer"]["cases"].reverse()
        with self.assertRaises(ValueError):
            gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True)

    def test_aggregate_complete_same_source_groups(self):
        result = validate(group_fixtures())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["original_native_checks"], 123)
        self.assertEqual(len(result["original_native_flags"]), 11)
        self.assertFalse(result["single_original_native_sequence_qualified"])
        self.assertFalse(result["whole_worker_native"])
        self.assertFalse(result["production_activated"])

    def test_aggregate_missing_duplicate_or_incomplete_group_refused(self):
        records = group_fixtures()
        for bad in (records[:2], records + records[:1], [records[0], records[0], records[2]]):
            with self.assertRaises(ValueError):
                validate(bad)
        for index in range(3):
            for state in ("HOLD", "STARTED", None):
                bad = copy.deepcopy(records)
                bad[index]["status"] = state
                with self.subTest(group=index, state=state), self.assertRaises(ValueError):
                    validate(bad)

    def test_aggregate_mixed_sources_catalog_run_and_attempt_refused(self):
        records = group_fixtures()
        for index in range(3):
            for field, value in (("runtime_commit", "a" * 40), ("hepta_commit", "b" * 40),
                                 ("run_id", "12346"), ("run_attempt", "2"),
                                 ("catalog_sha256", "c" * 64)):
                bad = copy.deepcopy(records)
                bad[index][field] = value
                with self.subTest(group=index, field=field), self.assertRaises(ValueError):
                    validate(bad)
            bad = copy.deepcopy(records)
            bad[index]["sources"]["runtime"]["tree"] = "d" * 40
            with self.assertRaises(ValueError):
                validate(bad)
        for runtime, core, run, attempt in (("short", CORE, RUN_ID, ATTEMPT),
                                           (RUNTIME, CORE, "0", ATTEMPT),
                                           (RUNTIME, CORE, RUN_ID, "0")):
            with self.assertRaises(ValueError):
                gate.validate_records(records, runtime, core, run, attempt)

    def test_aggregate_each_native_flag_and_check_is_required(self):
        for index in (0, 1):
            bad = copy.deepcopy(group_fixtures())
            bad[index]["native_flags"].pop()
            with self.assertRaises(ValueError):
                validate(bad)
            bad = copy.deepcopy(group_fixtures())
            bad[index]["reports"][0]["checks"].pop()
            with self.assertRaises(ValueError):
                validate(bad)
        for report_index in (0, 1):
            bad = copy.deepcopy(group_fixtures())
            bad[2]["reports"][report_index]["checks"].pop()
            with self.assertRaises(ValueError):
                validate(bad)

    def test_aggregate_original_stage_pins_budgets_and_scope_required(self):
        for index in range(3):
            for field in ("single_original_native_sequence_qualified",
                          "whole_worker_native", "production_activated"):
                bad = copy.deepcopy(group_fixtures())
                bad[index][field] = True
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    validate(bad)
            for key in gate.BUDGETS:
                bad = copy.deepcopy(group_fixtures())
                bad[index]["budgets"][key] += 1
                with self.assertRaises(ValueError):
                    validate(bad)
            for field in ("stage_report", "stages"):
                bad = copy.deepcopy(group_fixtures())
                bad[index][field] = {}
                with self.assertRaises(ValueError):
                    validate(bad)
            bad = copy.deepcopy(group_fixtures())
            bad[index]["reports"][0]["sha256"] = "short"
            with self.assertRaises(ValueError):
                validate(bad)

    def test_duplicate_keys_and_nonfinite_json_are_refused(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gate.decode(raw)

    def test_bounded_read_refuses_symlink_hardlink_and_overflow(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "original"
            path.write_bytes(b"abc")
            self.assertEqual(gate.read(path, 3), b"abc")
            with self.assertRaises(ValueError):
                gate.read(path, 2)
            link = root / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                gate.read(link)
            hard = root / "hard"
            os.link(path, hard)
            with self.assertRaises(ValueError):
                gate.read(path)
            with self.assertRaises(ValueError):
                gate.read(hard)

    def test_artifact_reader_accepts_exact_names_and_refuses_extras(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for row in group_fixtures():
                folder = "hia-audited-group-" + row["route"] + "-" + RUN_ID + "-" + ATTEMPT
                json_file(root / folder / "profile-group.json", row)
            self.assertEqual(validate(gate.read_records(root, RUN_ID, ATTEMPT))["status"], "PASS")
            (root / "foreign").mkdir()
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)
            (root / "foreign").rmdir()
            first = root / ("hia-audited-group-native-scalar-" + RUN_ID + "-" + ATTEMPT)
            (first / "extra").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)
            (first / "extra").unlink()
            original = first / "profile-group.json"
            target = first / "target"
            original.rename(target)
            original.symlink_to(target)
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)

    def test_group_recorder_and_aggregate_use_complete_fixture_files(self):
        # Synthetic fixtures exercise admission only. They are never native results.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            runtime = root / "Runtime"
            (runtime / "tests").mkdir(parents=True)
            (runtime / gate.NATIVE_SOURCE[0]).write_bytes((ROOT / gate.NATIVE_SOURCE[0]).read_bytes())
            catalog = b'{"offline_admission_fixture":true}\n'
            (runtime / "src/mcp").mkdir(parents=True)
            (runtime / "src/mcp/hia_tool_catalog.json").write_bytes(catalog)
            records = []
            for route in gate.GROUPS:
                parent = root / route
                stage = parent / "hia-common-stage"
                stage.mkdir(parents=True)
                for role in ("runtime", "hepta"):
                    for field in ("commit", "tree"):
                        (stage / (role + "-" + field + ".txt")).write_text(SOURCES[role][field] + "\n")
                json_file(stage / "stage-outcomes.json", stage_report(route))
                if route == "complete-pipeline":
                    for relative, consumer in (("hia-complete-pipeline-mcp", False),
                                               ("hia-complete-pipeline-object-consumer", True)):
                        report = report_fixture(route, consumer)
                        report["installation"] = {"catalog_sha256": hashlib.sha256(catalog).hexdigest()}
                        json_file(parent / relative / "report.json", report)
                else:
                    (stage / "native-profile-arguments.txt").write_text(
                        "".join(flag + "\n" for flag in gate.native_flags(route)))
                    report = report_fixture(route)
                    report["installation"] = {"catalog_sha256": hashlib.sha256(catalog).hexdigest()}
                    json_file(parent / "hia-common-native/report.json", report)
                args = argparse.Namespace(route=route, stage_dir=stage, runtime_source=runtime,
                                          runtime_sha=RUNTIME, hepta_sha=CORE,
                                          run_id=RUN_ID, attempt=ATTEMPT)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(gate.record_group(args), 0)
                records.append(gate.decode(gate.read(stage / "profile-group.json")))
                with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
                    gate.record_group(args)
            self.assertEqual(validate(records)["status"], "PASS")

    def test_missing_original_report_is_recorded_as_hold(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            args = argparse.Namespace(route="native-scalar", stage_dir=root, runtime_source=ROOT,
                                      runtime_sha=RUNTIME, hepta_sha=CORE,
                                      run_id=RUN_ID, attempt=ATTEMPT)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.record_group(args), 1)
            result = gate.decode(gate.read(root / "profile-group.json"))
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["error"]["type"], "FileNotFoundError")

    def test_flags_cli_uses_reviewed_harness_and_create_only_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "flags.txt"
            args = ["flags", "--route", "native-scalar", "--output", str(path)]
            self.assertEqual(gate.main(args), 0)
            self.assertEqual(path.read_text().splitlines(), gate.native_flags("native-scalar"))
            with self.assertRaises(FileExistsError):
                gate.main(args)

    def test_verify_cli_binds_current_run_artifacts_and_retains_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            records = root / "records"
            records.mkdir()
            for row in group_fixtures():
                folder = "hia-audited-group-" + row["route"] + "-" + RUN_ID + "-" + ATTEMPT
                json_file(records / folder / "profile-group.json", row)
            output = root / "aggregate.json"
            args = ["verify", "--records", str(records), "--output", str(output),
                    "--runtime-sha", RUNTIME, "--hepta-sha", CORE,
                    "--run-id", RUN_ID, "--attempt", ATTEMPT]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(args), 0)
            self.assertEqual(gate.decode(gate.read(output))["original_native_checks"], 123)
            with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
                gate.main(args)


# These synthetic retained files exercise the explicit local record contract.
# They do not establish an SSH listener, execute a Worker, or claim qualification.
from unittest import mock
import shlex

def local_invocation_fixture():
    return {"schema": "hepta.audit.local-product-invocation.v1", "namespace": "local-product-replay",
            "github_hosted": False, "numeric_GITHUB_fields_mean": "this real local invocation only; no GitHub run identity",
            "runtime_commit": RUNTIME, "core_commit": CORE, "uuid_hex": "%032x" % int(RUN_ID),
            "run_id": RUN_ID, "attempt": ATTEMPT, "uid": 1000,
            "boot_id": "01234567-89ab-cdef-0123-456789abcdef", "created_unix_ns": 123456789,
            "artifact_root": "/fixture/artifacts", "claim_root": "/fixture/claims"}

PRIVATE_ENVIRONMENT = "audited-private-local-ssh-v1"

class LocalGroupFixture:
    def __init__(self, root, environment_contract=gate.LOCAL_ENVIRONMENT):
        self.environment_contract = environment_contract
        self.root, self.runtime = root, root / "Runtime"
        native = self.runtime / gate.NATIVE_SOURCE[0]
        native.parent.mkdir(parents=True)
        native.write_bytes((ROOT / gate.NATIVE_SOURCE[0]).read_bytes())
        self.source_pins = {}
        for name in gate.LOCAL_SOURCE_PINS:
            path = self.runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = ((ROOT / name).read_bytes() if name == "tests/hia_private_local_ssh.py"
                   else ("synthetic-offline-source:" + name + "\n").encode())
            path.write_bytes(raw)
            p = gate.pin(raw)
            self.source_pins[name] = (p["bytes"], p["sha256"])
        self.catalog = b'{"offline_admission_fixture":true}\n'
        path = self.runtime / "src/mcp/hia_tool_catalog.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(self.catalog)
        self.catalog_sha = hashlib.sha256(self.catalog).hexdigest()
        self.invocation = local_invocation_fixture()
        self.invocation_path = root / "INVOCATION.json"
        json_file(self.invocation_path, self.invocation)
        self.invocation_pin = {"path": str(self.invocation_path), **gate.pin(self.invocation_path.read_bytes())}

    def make(self, route):
        stage = self.root / route / "hia-common-stage"
        stage.mkdir(parents=True)
        for role in ("runtime", "hepta"):
            for field in ("commit", "tree"):
                (stage / (role + "-" + field + ".txt")).write_text(SOURCES[role][field] + "\n")
        json_file(stage / "stage-outcomes.json", stage_report(route))
        if route != "complete-pipeline":
            (stage / "native-profile-arguments.txt").write_text(
                "".join(flag + "\n" for flag in gate.native_flags(route)))
        names = (("hia-complete-pipeline-mcp", False), ("hia-complete-pipeline-object-consumer", True)) \
            if route == "complete-pipeline" else (("hia-common-native", False),)
        for relative, consumer in names:
            self.report(stage.parent / relative, route, consumer)
        return argparse.Namespace(route=route, stage_dir=stage, runtime_source=self.runtime,
            runtime_sha=RUNTIME, hepta_sha=CORE, run_id=RUN_ID, attempt=ATTEMPT,
            environment_contract=self.environment_contract, local_invocation=self.invocation_path,
            local_invocation_sha256=self.invocation_pin["sha256"], output=stage / "profile-group.json")

    def report(self, directory, route, consumer):
        private = route != "complete-pipeline" or self.environment_contract == PRIVATE_ENVIRONMENT
        profile, extra = (gate.local_profile(route) if self.environment_contract == gate.LOCAL_ENVIRONMENT
                          else gate.local_profile(route, self.environment_contract))
        report = report_fixture(route, consumer)
        report.update(schema="hepta.runtime.complete-pipeline-source-mcp.v1" if route == "complete-pipeline"
                      else "hepta.runtime.hia-native-helper-integration.v1",
                      environment_profile=profile,
                      environment_observation={"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None},
                      original_github_qualification_inherited=False,
                      python={"executable": "/fixture/python", "version": "3.14.10"})
        report["checks"][extra] = True
        installation = {"worker_sha256": "7" * 64, "backend_sha256": "8" * 64,
                        "catalog_sha256": self.catalog_sha}
        if route != "complete-pipeline":
            installation["native_helpers_sha256"] = "9" * 64
            report["private_local_ssh_fixture_sha256"] = self.source_pins["tests/hia_private_local_ssh.py"][1]
        elif private:
            report.pop("original_github_qualification_inherited")
        report["installation"] = installation
        json_file(directory / "report.json", report)
        private_dir = Path(str(directory) + ".private")
        ssh_dir = private_dir / "ssh"
        ssh_dir.mkdir(parents=True)
        observed = {"uid": 1000, "platform": "linux", "machine": "x86_64", **report["python"],
                    "boot_sha256": hashlib.sha256((self.invocation["boot_id"] + "\n").encode()).hexdigest(),
                    "original_sha256": "a" * 64, "original_dev": 1, "original_ino": 2, "original_bytes": 32}
        observed["python"] = observed.pop("executable")
        target = "ssh://fixture@127.0.0.1:" + ("22222" if private else "22")
        unit = ("hia-private-local-probe-" if private else "hia-existing-dev-probe-") \
            + hashlib.sha256(str(ssh_dir if private else private_dir).encode()).hexdigest()[:24]
        identity = {"observed": observed, "ssh_target": target, "systemd_unit": unit, "scope": gate.LOCAL_SCOPE}
        if private:
            identity.update(schema="hepta.runtime.private-local-ssh.v1", profile=profile, rootless_daemon=True,
                            private_authentication_created=True, existing_system_or_user_ssh_configuration_changed=False,
                            existing_authentication_changed=False, github_qualification_inherited=False)
            json_file(directory / "private-local-ssh-cleanup.json", {
                "schema": "hepta.runtime.private-local-ssh-cleanup.v1", "original_daemon_pid": 123,
                "original_daemon_returncode": -15, "removed_private_credentials": ["client_key", "host_key", "authorized_keys"],
                "errors": [], "existing_ssh_configuration_restored_or_modified": False})
        else:
            identity.update(system_configuration_changed=False, authentication_changed=False)
        json_file(directory / ("private-local-ssh-identity.json" if private else "existing-dev-identity.json"), identity)
        host = {"ssh_target": target, "execution_mode": "operator", "platform": "linux", "allow_detached_fallback": False}
        if private:
            host["ssh_config_file"] = str(ssh_dir / "ssh_config")
        json_file(directory / "runtime-config.json", {"hosts": {"loopback": host},
            "hia_worker": {"host": "loopback", "python_executable": observed["python"], **installation}})
        labels = ("create-client_key", "create-host_key", "validate-daemon-config", "effective-policy",
                  "same-host-original", "existing-user-resource-controls", "policy-recheck") if private else (
                  "effective-policy", "policy-recheck", "same-host-original", "existing-user-resource-controls", "policy-recheck")
        events = []
        for index, label in enumerate(labels, 1):
            prefix = ("private-ssh-" if private else "dev-ssh-") + "%03d-" % index + label
            stdout = b""
            if label in ("create-client_key", "create-host_key", "validate-daemon-config"):
                argv = ["/synthetic/nonexecuted/prerequisite", label]
            else:
                argv = ["/usr/bin/ssh", *(["-G"] if label in ("effective-policy", "policy-recheck") else []),
                        *(["-F", str(ssh_dir / "ssh_config")] if private else []),
                        "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=yes",
                        "-o", "ForwardAgent=no", "-o", "UpdateHostKeys=no", target]
                if label in ("effective-policy", "policy-recheck"):
                    stdout = b"synthetic fixed effective policy\n"
                elif label == "same-host-original":
                    import ast
                    source = self.runtime / ("tests/hia_private_local_ssh.py" if private else gate.NATIVE_SOURCE[0])
                    cls, method = ("PrivateLocalSSH", "observe_same_host") if private else ("ExistingDevSSH", "start")
                    body = next(n.body for c in ast.parse(source.read_bytes()).body
                                if isinstance(c, ast.ClassDef) and c.name == cls
                                for n in c.body if isinstance(n, ast.FunctionDef) and n.name == method)
                    script = next(n.value.value for n in body if isinstance(n, ast.Assign)
                                  and any(isinstance(t, ast.Name) and t.id == "script" for t in n.targets))
                    marker = ssh_dir / "original-inode" if private else private_dir / "existing-dev-original"
                    argv.append(shlex.join([observed["python"], "-I", "-B", "-c", script, str(marker)]))
                    stdout = (json.dumps(observed, sort_keys=True) + "\n").encode()
                else:
                    argv.append(shlex.join(["/usr/bin/env", "XDG_RUNTIME_DIR=/run/user/1000",
                        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "/usr/bin/systemd-run",
                        "--user", "--quiet", "--collect", "--wait", "--unit=" + unit,
                        "--property=CPUQuota=100%", "--property=MemoryMax=67108864", "/usr/bin/true"]))
            streams = {"stdout": stdout, "stderr": b""}
            event = {"argv": argv, "label": label, "status": "COMPLETED", "capture_prefix": prefix, "returncode": 0,
                     **{k + "_sha256": hashlib.sha256(v).hexdigest() for k, v in streams.items()}}
            receipt = {"argv": argv, "status": "COMPLETED", "returncode": 0, "wall_limit_seconds": 30,
                       "wall_seconds": 0.01, "leader_reaped": True, "owned_process_group_cleanup_returned": True,
                       "stdout_limit_bytes": 131072, "stderr_limit_bytes": 65536,
                       "capture_source_sha256": self.source_pins["hia-source/hepta/clang_capture.py"][1],
                       "capture_implementation": "hepta.clang_capture.run_bounded",
                       "capture_scope": "owned_process_group_and_direct_leader", "detached_descendant_containment": False}
            for name, raw in streams.items():
                (directory / (prefix + "." + name)).write_bytes(raw)
                receipt[name] = {"path": prefix + "." + name, **gate.pin(raw)}
            json_file(directory / (prefix + ".json"), receipt)
            events.append(event)
        json_file(directory / ("private-local-ssh-commands.json" if private else "existing-dev-ssh.json"), events)

    def record(self, args):
        with mock.patch.object(gate, "LOCAL_SOURCE_PINS", self.source_pins), contextlib.redirect_stdout(io.StringIO()):
            rc = gate.record_group(args)
        return rc, gate.decode(gate.read(args.output))

    def all_records(self):
        result = []
        for route in gate.GROUPS:
            args = self.make(route)
            rc, row = self.record(args)
            if rc:
                raise AssertionError(row)
            result.append(row)
        return result

class LocalEnvironmentGroupTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return LocalGroupFixture(Path(temporary.name).resolve())

    def test_original_default_rejects_extra_checks_without_local_selection(self):
        for route in gate.GROUPS:
            f = self.fixture()
            args = f.make(route)
            args.environment_contract = gate.HOSTED_ENVIRONMENT
            args.local_invocation = args.local_invocation_sha256 = args.output = None
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.record_group(args), 1)
            row = gate.decode(gate.read(args.stage_dir / "profile-group.json"))
            self.assertEqual(row["schema"], gate.SCHEMA)
            self.assertEqual(row["status"], "HOLD")
            self.assertIn("check inventory differs", row["error"]["message"])
            self.assertNotIn("local_invocation", row)

    def test_explicit_local_record_retains_every_check_and_owner_capture(self):
        f = self.fixture()
        for row in f.all_records():
            self.assertEqual(row["status"], "PASS_LOCAL_GROUP")
            self.assertEqual(row["local_input_closure_errors"], [])
            self.assertFalse(row["hosted_qualified"])
            self.assertFalse(row["resource_enforcement_proved"])
            for index, report in enumerate(row["reports"]):
                self.assertEqual(report["checks"], gate.selected_checks(row["route"], index == 1,
                                 environment_contract=gate.LOCAL_ENVIRONMENT))
                self.assertGreaterEqual(len(report["local_environment"]["command_captures"]), 5)
            self.assertEqual(row["local_invocation"], f.invocation_pin)

    def test_local_cli_record_and_aggregate_are_explicit_and_default_verify_refuses(self):
        f = self.fixture()
        artifacts = f.root / "artifacts"
        artifacts.mkdir()
        common = ["--runtime-sha", RUNTIME, "--hepta-sha", CORE, "--run-id", RUN_ID, "--attempt", ATTEMPT]
        local = ["--environment-contract", gate.LOCAL_ENVIRONMENT, "--local-invocation", str(f.invocation_path),
                 "--local-invocation-sha256", f.invocation_pin["sha256"]]
        with mock.patch.object(gate, "LOCAL_SOURCE_PINS", f.source_pins), contextlib.redirect_stdout(io.StringIO()):
            for route in gate.GROUPS:
                args = f.make(route)
                folder = artifacts / ("hia-audited-group-" + route + "-" + RUN_ID + "-" + ATTEMPT)
                folder.mkdir()
                output = folder / "profile-group.json"
                self.assertEqual(gate.main(["record", "--route", route, "--stage-dir", str(args.stage_dir),
                    "--runtime-source", str(f.runtime), "--output", str(output), *common, *local]), 0)
            output = f.root / "aggregate.json"
            self.assertEqual(gate.main(["verify", "--records", str(artifacts), "--output", str(output),
                                        *common, *local]), 0)
            row = gate.decode(gate.read(output))
            self.assertEqual(row["status"], "PASS_LOCAL_GROUPS")
            self.assertEqual(row["original_native_checks"], 123)
            self.assertFalse(row["hosted_qualified"])
            with self.assertRaises(ValueError):
                gate.main(["verify", "--records", str(artifacts), "--output", str(f.root / "hosted.json"), *common])

    def test_local_invocation_is_closed_and_binds_source_attempt_uid_and_boot(self):
        good = local_invocation_fixture()
        for field, value in (("runtime_commit", "a" * 40), ("core_commit", "b" * 40),
                ("attempt", "2"), ("run_id", "42"), ("uuid_hex", "f" * 32), ("uid", 0),
                ("boot_id", "missing"), ("github_hosted", True), ("namespace", "github")):
            bad = copy.deepcopy(good)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.validate_local_invocation(bad, RUNTIME, CORE, RUN_ID, ATTEMPT)
        bad = dict(good, extra=True)
        with self.assertRaises(ValueError):
            gate.validate_local_invocation(bad, RUNTIME, CORE, RUN_ID, ATTEMPT)

    def test_local_missing_false_extra_or_unknown_checks_refused(self):
        for route in gate.GROUPS:
            good = report_fixture(route)
            good["checks"][gate.local_profile(route)[1]] = True
            variants = []
            for name in (next(iter(good["checks"])), gate.local_profile(route)[1]):
                bad = copy.deepcopy(good); del bad["checks"][name]; variants.append(bad)
            bad = copy.deepcopy(good); bad["checks"][gate.local_profile(route)[1]] = False; variants.append(bad)
            bad = copy.deepcopy(good); bad["checks"]["unknown"] = True; variants.append(bad)
            for bad in variants:
                with self.subTest(route=route), self.assertRaises(ValueError):
                    gate.validate_report(bad, SOURCES, route, environment_contract=gate.LOCAL_ENVIRONMENT)

    def test_same_source_consumer_execution_guards_remain_required_in_local_mode(self):
        good = report_fixture("complete-pipeline", True)
        good["checks"][gate.local_profile("complete-pipeline")[1]] = True
        for field, value in (("leader_reaped", False), ("returncode", 99),
                             ("wall_limit_seconds", 6), ("exact_sealed_bytes_before_and_after", False)):
            bad = copy.deepcopy(good); bad["external_object_consumer"]["cases"][0]["execution"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True,
                                     environment_contract=gate.LOCAL_ENVIRONMENT)

    def test_fake_environment_and_same_host_identity_refused(self):
        for private in (False, True):
            route = "native-scalar" if private else "complete-pipeline"
            for field, value in (("uid", 2000), ("boot_sha256", "f" * 64),
                                 ("python", "/other/python"), ("original_bytes", 0)):
                f = self.fixture(); args = f.make(route)
                directory = args.stage_dir.parent / ("hia-common-native" if private else "hia-complete-pipeline-mcp")
                path = directory / ("private-local-ssh-identity.json" if private else "existing-dev-identity.json")
                identity = json.loads(path.read_bytes()); identity["observed"][field] = value; json_file(path, identity)
                rc, row = f.record(args)
                self.assertEqual(rc, 1, row); self.assertEqual(row["status"], "HOLD")
            f = self.fixture(); args = f.make(route)
            path = args.stage_dir.parent / ("hia-common-native" if private else "hia-complete-pipeline-mcp") / "report.json"
            report = json.loads(path.read_bytes()); report["environment_profile"] = gate.HOSTED_ENVIRONMENT
            json_file(path, report)
            self.assertEqual(f.record(args)[0], 1)

    def test_private_original_cleanup_cannot_be_replaced_by_success_declaration(self):
        for field, value in (("removed_private_credentials", ["client_key"]), ("errors", ["live daemon"]),
                             ("original_daemon_returncode", None), ("original_daemon_pid", 0)):
            f = self.fixture(); args = f.make("native-scalar")
            path = args.stage_dir.parent / "hia-common-native/private-local-ssh-cleanup.json"
            cleanup = json.loads(path.read_bytes()); cleanup[field] = value; json_file(path, cleanup)
            with self.subTest(field=field):
                rc, row = f.record(args); self.assertEqual(rc, 1, row)

    def test_actual_configuration_and_fixture_source_are_bound(self):
        for changed in ("target", "installation", "source", "profile-pin"):
            f = self.fixture(); args = f.make("native-scalar")
            directory = args.stage_dir.parent / "hia-common-native"
            if changed == "source":
                path = f.runtime / "tests/hia_private_local_ssh.py"; path.write_bytes(b"different source\n")
            elif changed == "profile-pin":
                path = directory / "report.json"; value = json.loads(path.read_bytes())
                value["private_local_ssh_fixture_sha256"] = "0" * 64; json_file(path, value)
            else:
                path = directory / "runtime-config.json"; value = json.loads(path.read_bytes())
                if changed == "target": value["hosts"]["loopback"]["ssh_target"] = "ssh://fixture@127.0.0.1:22"
                else: value["hia_worker"]["worker_sha256"] = "0" * 64
                json_file(path, value)
            with self.subTest(changed=changed):
                rc, row = f.record(args); self.assertEqual(rc, 1, row)

    def test_real_command_receipt_stream_and_cleanup_are_required(self):
        for changed in ("stream", "leader", "deadline", "source", "argv", "missing"):
            f = self.fixture(); args = f.make("complete-pipeline")
            directory = args.stage_dir.parent / "hia-complete-pipeline-mcp"
            receipt_path = directory / "dev-ssh-003-same-host-original.json"
            if changed == "stream":
                (directory / "dev-ssh-003-same-host-original.stdout").write_bytes(b"changed\n")
            elif changed == "missing":
                receipt_path.unlink()
            else:
                value = json.loads(receipt_path.read_bytes())
                key, replacement = {"leader": ("leader_reaped", False), "deadline": ("wall_seconds", 31),
                    "source": ("capture_source_sha256", "0" * 64), "argv": ("argv", ["/bin/true"])}[changed]
                value[key] = replacement; json_file(receipt_path, value)
            with self.subTest(changed=changed):
                rc, row = f.record(args); self.assertEqual(rc, 1, row)

    def test_self_consistent_wrong_resource_command_is_refused(self):
        f = self.fixture(); args = f.make("complete-pipeline")
        directory = args.stage_dir.parent / "hia-complete-pipeline-mcp"
        commands_path = directory / "existing-dev-ssh.json"
        commands = json.loads(commands_path.read_bytes())
        commands[3]["argv"][-1] = commands[3]["argv"][-1].replace("MemoryMax=67108864", "MemoryMax=99999999")
        json_file(commands_path, commands)
        path = directory / "dev-ssh-004-existing-user-resource-controls.json"
        receipt = json.loads(path.read_bytes()); receipt["argv"] = commands[3]["argv"]; json_file(path, receipt)
        self.assertEqual(f.record(args)[0], 1)

    def test_self_consistent_nonobserving_remote_probe_is_refused(self):
        for private in (False, True):
            with self.subTest(private=private):
                f = self.fixture(); args = f.make("native-scalar" if private else "complete-pipeline")
                directory = args.stage_dir.parent / ("hia-common-native" if private else "hia-complete-pipeline-mcp")
                commands_path = directory / ("private-local-ssh-commands.json" if private else "existing-dev-ssh.json")
                commands = json.loads(commands_path.read_bytes())
                event = next(e for e in commands if e["label"] == "same-host-original")
                original_stdout = (directory / (event["capture_prefix"] + ".stdout")).read_bytes()
                # This command merely prints the preexisting JSON. It never reads
                # the original marker or observes a remote UID, boot or inode.
                event["argv"][-1] = shlex.join(["/fixture/python", "-I", "-B", "-c",
                                               "print(" + repr(original_stdout.decode().rstrip("\n")) + ")"])
                json_file(commands_path, commands)
                receipt_path = directory / (event["capture_prefix"] + ".json")
                receipt = json.loads(receipt_path.read_bytes())
                receipt["argv"] = event["argv"]; json_file(receipt_path, receipt)
                self.assertEqual(event["stdout_sha256"], hashlib.sha256(original_stdout).hexdigest())
                self.assertEqual(receipt["stdout"]["sha256"], event["stdout_sha256"])
                rc, row = f.record(args)
                self.assertEqual(rc, 1, "nonobserving probe must be refused")
                self.assertEqual(row["status"], "HOLD")

    def test_local_final_byte_and_inode_custody_are_required(self):
        f = self.fixture(); p = f.root / "identity"; p.write_bytes(b"same")
        inputs = gate.LocalInputs(); inputs.read(p)
        replacement = f.root / "replacement"; replacement.write_bytes(b"same"); os.replace(replacement, p)
        with self.assertRaises(ValueError):
            inputs.close()
        args = f.make("complete-pipeline")
        with mock.patch.object(gate.LocalInputs, "close", side_effect=ValueError("final identity changed")):
            rc, row = f.record(args)
        self.assertEqual(rc, 1); self.assertEqual(row["status"], "HOLD")
        self.assertTrue(row["local_input_closure_errors"])

    def test_local_aggregate_refuses_mixed_attempt_profile_or_incomplete_evidence(self):
        f = self.fixture(); records = f.all_records()
        def checked(rows, **kwargs):
            with mock.patch.object(gate, "LOCAL_SOURCE_PINS", f.source_pins):
                return gate.validate_records(rows, RUNTIME, CORE, RUN_ID, ATTEMPT,
                    environment_contract=gate.LOCAL_ENVIRONMENT, local_invocation=f.invocation_pin,
                    invocation_value=f.invocation, **kwargs)
        self.assertEqual(checked(records)["status"], "PASS_LOCAL_GROUPS")
        for changed in ("attempt", "invocation", "profile", "capture", "source", "uid", "scope"):
            bad = copy.deepcopy(records)
            if changed == "attempt": bad[0]["run_attempt"] = "2"
            elif changed == "invocation": bad[0]["local_invocation"]["sha256"] = "0" * 64
            else:
                e = bad[0]["reports"][0]["local_environment"]
                if changed == "profile": e["profile"] = gate.HOSTED_ENVIRONMENT
                elif changed == "capture": e["command_captures"].pop()
                elif changed == "source": e["source_pins"].pop(next(iter(e["source_pins"])))
                elif changed == "uid": e["uid"] = 2000
                elif changed == "scope": e["resource_enforcement_proved"] = True
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                checked(bad)
        for bad in (records[:2], [records[0], records[0], records[2]]):
            with self.assertRaises(ValueError):
                checked(bad)

    def test_local_selector_requires_exact_invocation_digest_and_create_only_output(self):
        f = self.fixture(); args = f.make("complete-pipeline")
        args.local_invocation_sha256 = "0" * 64
        self.assertEqual(f.record(args)[0], 1)
        with self.assertRaises(FileExistsError):
            f.record(args)
        f = self.fixture(); args = f.make("complete-pipeline")
        args.environment_contract = gate.HOSTED_ENVIRONMENT
        self.assertEqual(f.record(args)[0], 1)

class PrivateLocalGroupTests(unittest.TestCase):
    """Offline data controls for the explicit complete-pipeline private SSH contract."""

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return LocalGroupFixture(Path(temporary.name).resolve(), PRIVATE_ENVIRONMENT)

    def aggregate(self, fixture, records):
        with mock.patch.object(gate, "LOCAL_SOURCE_PINS", fixture.source_pins):
            return gate.validate_records(records, RUNTIME, CORE, RUN_ID, ATTEMPT,
                environment_contract=PRIVATE_ENVIRONMENT, local_invocation=fixture.invocation_pin,
                invocation_value=fixture.invocation)

    def test_complete_private_report_uses_its_actual_schema_and_three_installation_pins(self):
        f = self.fixture()
        args = f.make("complete-pipeline")
        original = gate.decode(gate.read(args.stage_dir.parent / "hia-complete-pipeline-mcp/report.json"))
        self.assertNotIn("native_helpers_sha256", original["installation"])
        self.assertNotIn("private_local_ssh_fixture_sha256", original)
        self.assertNotIn("original_github_qualification_inherited", original)
        rc, row = f.record(args)
        self.assertEqual(rc, 0, row)
        self.assertEqual(row["status"], "PASS_LOCAL_GROUP")
        self.assertEqual(row["environment_contract"], PRIVATE_ENVIRONMENT)
        for report in row["reports"]:
            evidence = report["local_environment"]
            self.assertEqual(evidence["profile"], "private-local-ssh-v1")
            self.assertEqual(set(evidence["source_pins"]), {
                "hia-source/hepta/clang_capture.py", "tests/hia_private_local_ssh.py",
                "tests/hia_complete_pipeline_mcp_integration.py"})
            self.assertIn("cleanup", evidence["files"])
            self.assertGreaterEqual(len(evidence["command_captures"]), 7)
        self.assertFalse(row["hosted_qualified"])
        self.assertFalse(row["resource_enforcement_proved"])

    def test_default_and_legacy_contracts_refuse_private_complete_reports(self):
        for environment in (gate.HOSTED_ENVIRONMENT, gate.LOCAL_ENVIRONMENT):
            f = self.fixture()
            args = f.make("complete-pipeline")
            args.environment_contract = environment
            if environment == gate.HOSTED_ENVIRONMENT:
                args.local_invocation = args.local_invocation_sha256 = args.output = None
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = gate.record_group(args)
                row = gate.decode(gate.read(args.stage_dir / "profile-group.json"))
            else:
                rc, row = f.record(args)
            self.assertEqual(rc, 1, row)
            self.assertEqual(row["status"], "HOLD")

    def test_private_complete_requires_each_original_and_environment_check(self):
        f = self.fixture()
        args = f.make("complete-pipeline")
        good = gate.decode(gate.read(args.stage_dir.parent / "hia-complete-pipeline-mcp/report.json"))
        variants = []
        for name in good["checks"]:
            bad = copy.deepcopy(good)
            del bad["checks"][name]
            variants.append(bad)
            bad = copy.deepcopy(good)
            bad["checks"][name] = False
            variants.append(bad)
        bad = copy.deepcopy(good)
        bad["checks"]["unknown_check"] = True
        variants.append(bad)
        for bad in variants:
            with self.assertRaises(ValueError):
                gate.validate_report(bad, SOURCES, "complete-pipeline",
                                     environment_contract=PRIVATE_ENVIRONMENT)

    def test_three_private_groups_aggregate_with_original_flags_and_no_hosted_authority(self):
        f = self.fixture()
        rows = f.all_records()
        result = self.aggregate(f, rows)
        self.assertEqual(result["status"], "PASS_LOCAL_GROUPS")
        self.assertEqual(result["environment_contract"], PRIVATE_ENVIRONMENT)
        self.assertEqual(result["original_native_checks"], 123)
        self.assertEqual(result["budgets"], gate.BUDGETS)
        self.assertFalse(result["hosted_qualified"])
        self.assertFalse(result["resource_enforcement_proved"])
        self.assertFalse(result["whole_worker_native"])
        for bad in (rows[:2], [rows[0], rows[0], rows[2]]):
            with self.assertRaises(ValueError):
                self.aggregate(f, bad)

    def test_mixed_local_contract_cannot_relabel_identical_native_report_checks(self):
        f = self.fixture()
        rows = f.all_records()
        for route in gate.GROUPS:
            bad = copy.deepcopy(rows)
            row = next(value for value in bad if value["route"] == route)
            row["environment_contract"] = gate.LOCAL_ENVIRONMENT
            with self.subTest(route=route), self.assertRaises(ValueError):
                self.aggregate(f, bad)

    def test_complete_private_binds_both_fixture_and_pipeline_sources(self):
        for name in ("tests/hia_private_local_ssh.py", "tests/hia_complete_pipeline_mcp_integration.py"):
            f = self.fixture()
            args = f.make("complete-pipeline")
            (f.runtime / name).write_bytes(b"changed source\n")
            rc, row = f.record(args)
            self.assertEqual(rc, 1, row)
            self.assertEqual(row["status"], "HOLD")

    def test_private_transport_cannot_substitute_the_other_route_schema(self):
        for route in gate.GROUPS:
            f = self.fixture()
            args = f.make(route)
            dirname = "hia-complete-pipeline-mcp" if route == "complete-pipeline" else "hia-common-native"
            path = args.stage_dir.parent / dirname / "report.json"
            report = gate.decode(gate.read(path))
            report["schema"] = ("hepta.runtime.hia-native-helper-integration.v1" if route == "complete-pipeline"
                                else "hepta.runtime.complete-pipeline-source-mcp.v1")
            json_file(path, report)
            rc, row = f.record(args)
            self.assertEqual(rc, 1, row)

    def test_private_native_routes_still_require_native_helper_installation_pin(self):
        for route in ("native-scalar", "native-arm64"):
            f = self.fixture()
            args = f.make(route)
            path = args.stage_dir.parent / "hia-common-native/report.json"
            report = gate.decode(gate.read(path))
            del report["installation"]["native_helpers_sha256"]
            json_file(path, report)
            rc, row = f.record(args)
            self.assertEqual(rc, 1, row)

    def test_private_complete_retains_original_cleanup_and_command_stream_requirements(self):
        for changed in ("cleanup", "capture", "identity", "ssh-policy"):
            f = self.fixture()
            args = f.make("complete-pipeline")
            directory = args.stage_dir.parent / "hia-complete-pipeline-mcp"
            if changed == "cleanup":
                path = directory / "private-local-ssh-cleanup.json"
                value = gate.decode(gate.read(path))
                value["errors"] = ["original daemon not closed"]
            elif changed == "identity":
                path = directory / "private-local-ssh-identity.json"
                value = gate.decode(gate.read(path))
                value["github_qualification_inherited"] = True
            elif changed == "ssh-policy":
                path = directory / "runtime-config.json"
                value = gate.decode(gate.read(path))
                del value["hosts"]["loopback"]["ssh_config_file"]
            else:
                (directory / "private-ssh-005-same-host-original.stdout").write_bytes(b"changed\n")
                path = value = None
            if path is not None:
                json_file(path, value)
            rc, row = f.record(args)
            self.assertEqual(rc, 1, row)
            self.assertEqual(row["status"], "HOLD")

    def test_private_complete_original_consumer_execution_limits_remain_exact(self):
        f = self.fixture()
        args = f.make("complete-pipeline")
        good = gate.decode(gate.read(args.stage_dir.parent / "hia-complete-pipeline-object-consumer/report.json"))
        gate.validate_report(good, SOURCES, "complete-pipeline", consumer=True,
                             environment_contract=PRIVATE_ENVIRONMENT)
        for name, value in (("leader_reaped", False), ("returncode", 0), ("wall_limit_seconds", 6),
                            ("exact_sealed_bytes_before_and_after", False),
                            ("owned_process_group_cleanup_returned", False)):
            bad = copy.deepcopy(good)
            bad["external_object_consumer"]["cases"][0]["execution"][name] = value
            with self.subTest(field=name), self.assertRaises(ValueError):
                gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True,
                                     environment_contract=PRIVATE_ENVIRONMENT)

    def test_private_cli_aggregate_requires_the_exact_explicit_contract(self):
        f = self.fixture()
        artifacts = f.root / "artifacts"
        artifacts.mkdir()
        common = ["--runtime-sha", RUNTIME, "--hepta-sha", CORE, "--run-id", RUN_ID, "--attempt", ATTEMPT]
        selection = ["--environment-contract", PRIVATE_ENVIRONMENT, "--local-invocation", str(f.invocation_path),
                     "--local-invocation-sha256", f.invocation_pin["sha256"]]
        with mock.patch.object(gate, "LOCAL_SOURCE_PINS", f.source_pins), contextlib.redirect_stdout(io.StringIO()):
            for route in gate.GROUPS:
                args = f.make(route)
                directory = artifacts / ("hia-audited-group-" + route + "-" + RUN_ID + "-" + ATTEMPT)
                directory.mkdir()
                self.assertEqual(gate.main(["record", "--route", route, "--stage-dir", str(args.stage_dir),
                    "--runtime-source", str(f.runtime), "--output", str(directory / "profile-group.json"),
                    *common, *selection]), 0)
            output = f.root / "private-aggregate.json"
            self.assertEqual(gate.main(["verify", "--records", str(artifacts), "--output", str(output),
                                       *common, *selection]), 0)
            value = gate.decode(gate.read(output))
            self.assertEqual(value["environment_contract"], PRIVATE_ENVIRONMENT)
            self.assertEqual(value["status"], "PASS_LOCAL_GROUPS")
            legacy = list(selection)
            legacy[1] = gate.LOCAL_ENVIRONMENT
            with self.assertRaises(ValueError):
                gate.main(["verify", "--records", str(artifacts), "--output", str(f.root / "legacy.json"),
                           *common, *legacy])

    def test_private_record_requires_original_invocation_and_create_only_output(self):
        f = self.fixture()
        args = f.make("complete-pipeline")
        args.local_invocation_sha256 = "0" * 64
        rc, row = f.record(args)
        self.assertEqual(rc, 1, row)
        self.assertEqual(row["status"], "HOLD")
        with self.assertRaises(FileExistsError):
            f.record(args)

    def test_private_group_closure_failure_cannot_publish_pass(self):
        f = self.fixture()
        args = f.make("complete-pipeline")
        with mock.patch.object(gate.LocalInputs, "close", side_effect=ValueError("original input replaced")):
            rc, row = f.record(args)
        self.assertEqual(rc, 1, row)
        self.assertEqual(row["status"], "HOLD")
        self.assertTrue(row["local_input_closure_errors"])

class PrivateLocalInvocationTests(unittest.TestCase):
    def legacy_fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        fixture = LocalGroupFixture(Path(temporary.name).resolve(), PRIVATE_ENVIRONMENT)
        del fixture.invocation["numeric_GITHUB_fields_mean"]
        fixture.invocation["host"] = "ai395"
        json_file(fixture.invocation_path, fixture.invocation)
        fixture.invocation_pin = {"path": str(fixture.invocation_path),
                                  **gate.pin(fixture.invocation_path.read_bytes())}
        return fixture

    def test_explicit_private_legacy_invocation_keeps_original_bytes_and_identity(self):
        f = self.legacy_fixture()
        original = f.invocation_path.read_bytes()
        value = gate.validate_local_invocation(f.invocation, RUNTIME, CORE, RUN_ID, ATTEMPT,
                                               environment_contract=PRIVATE_ENVIRONMENT)
        self.assertIs(value, f.invocation)
        rows = f.all_records()
        with mock.patch.object(gate, "LOCAL_SOURCE_PINS", f.source_pins):
            result = gate.validate_records(rows, RUNTIME, CORE, RUN_ID, ATTEMPT,
                environment_contract=PRIVATE_ENVIRONMENT, local_invocation=f.invocation_pin,
                invocation_value=f.invocation)
        self.assertEqual(result["status"], "PASS_LOCAL_GROUPS")
        self.assertEqual(result["local_invocation"], f.invocation_pin)
        self.assertEqual(f.invocation_path.read_bytes(), original)
        self.assertFalse(result["hosted_qualified"])

    def test_legacy_invocation_requires_new_contract_closed_fields_and_original_subject(self):
        f = self.legacy_fixture()
        with self.assertRaises(ValueError):
            gate.validate_local_invocation(f.invocation, RUNTIME, CORE, RUN_ID, ATTEMPT)
        cases = []
        for field, value in (("host", ""), ("host", "../other"), ("host", False),
                             ("runtime_commit", "a" * 40), ("core_commit", "b" * 40),
                             ("uid", 0), ("boot_id", "missing"), ("github_hosted", True),
                             ("numeric_GITHUB_fields_mean", "this real local invocation only; no GitHub run identity"),
                             ("extra", True)):
            bad = copy.deepcopy(f.invocation)
            bad[field] = value
            cases.append(bad)
        bad = copy.deepcopy(f.invocation)
        del bad["host"]
        cases.append(bad)
        for value in cases:
            with self.assertRaises(ValueError):
                gate.validate_local_invocation(value, RUNTIME, CORE, RUN_ID, ATTEMPT,
                                               environment_contract=PRIVATE_ENVIRONMENT)


class ParallelPrerequisiteWorkflowTests(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-audited-candidate-integration.yml").read_text()

    def test_exact_inverse_is_complete_original_workflow(self):
        original = original_parallel_prerequisite_projection(self.workflow()).encode()
        self.assertEqual(len(original), 34495)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         "b7f456d23843b7dc33ef154d92582a37b26104d0239f017e6a5023301d620637")

    def test_each_original_step_has_only_its_reviewed_command_change(self):
        workflow = self.workflow()
        for current, original in PARALLEL_PREREQUISITE_STEP_PROJECTION:
            with self.subTest(step=current.splitlines()[0]):
                self.assertEqual(current.split("        run: |\n", 1)[0],
                                 original.split("        run: |\n", 1)[0])
                for mutated in (current.replace("python -I -B", "python -I", 1),
                                current.replace("set -euo pipefail", "set -eu", 1),
                                current.replace("        id: ", "        id: changed_", 1)):
                    with self.assertRaises(ValueError):
                        original_parallel_prerequisite_projection(workflow.replace(current, mutated, 1))

    def test_receipt_route_and_suite_are_not_interchangeable(self):
        workflow = self.workflow()
        for current, _ in PARALLEL_PREREQUISITE_STEP_PROJECTION[1:]:
            for old, new in (("../scripts/hia_audited_prerequisite_group.py", "../scripts/other.py"),
                             ("--core ", "--foreign-core "), ("--suite ", "--suite other "),
                             ("$RUNNER_TEMP", "$HOME")):
                with self.subTest(step=current.splitlines()[0], fragment=old), self.assertRaises(ValueError):
                    original_parallel_prerequisite_projection(workflow.replace(current, current.replace(old, new, 1), 1))
        for current, _ in PARALLEL_PREREQUISITE_STEP_PROJECTION[2:]:
            with self.assertRaises(ValueError):
                original_parallel_prerequisite_projection(workflow.replace(current, current.replace(
                    "steps.complete_pipeline_api.outputs.prerequisites_sha256",
                    "steps.cold.outputs.prerequisites_sha256", 1), 1))

    def test_missing_duplicate_reordered_or_foreign_job_steps_refused(self):
        workflow = self.workflow()
        for current, _ in PARALLEL_PREREQUISITE_STEP_PROJECTION:
            for changed in (workflow.replace(current, "", 1), workflow + "\n" + current,
                            workflow.replace(current, "", 1) + "\n  foreign:\n    steps:\n" + current):
                with self.subTest(step=current.splitlines()[0]), self.assertRaises(ValueError):
                    original_parallel_prerequisite_projection(changed)
        first = PARALLEL_PREREQUISITE_STEP_PROJECTION[1][0]
        second = PARALLEL_PREREQUISITE_STEP_PROJECTION[2][0]
        changed = workflow.replace(first, "UNIQUE_FIRST", 1).replace(second, first, 1).replace("UNIQUE_FIRST", second, 1)
        with self.assertRaises(ValueError):
            original_parallel_prerequisite_projection(changed)

    def test_new_controls_cannot_be_omitted_or_duplicated(self):
        workflow = self.workflow()
        current, _ = PARALLEL_PREREQUISITE_STEP_PROJECTION[0]
        line = next(x for x in current.splitlines(keepends=True) if "test_hia_audited_prerequisite_group.py" in x)
        for changed in (current.replace(line, "", 1), current + line):
            with self.assertRaises(ValueError):
                original_parallel_prerequisite_projection(workflow.replace(current, changed, 1))

    def test_both_original_events_keep_the_exact_new_helper_and_test_paths(self):
        workflow = self.workflow()
        paths = ("      - 'scripts/hia_audited_prerequisite_group.py'\n",
                 "      - 'tests/test_hia_audited_prerequisite_group.py'\n")
        for current, original in PARALLEL_TRIGGER_PATH_PROJECTION:
            self.assertEqual(current.replace(paths[0], "", 1).replace(paths[1], "", 1), original)
            for line in paths:
                self.assertEqual(current.count(line), 1)
                for changed in (current.replace(line, "", 1), current + line,
                                current.replace(line, line.replace("prerequisite", "foreign"), 1)):
                    with self.subTest(event=current.splitlines()[0], path=line), self.assertRaises(ValueError):
                        original_parallel_prerequisite_projection(workflow.replace(current, changed, 1))
            with self.assertRaises(ValueError):
                original_parallel_prerequisite_projection(workflow.replace(current, "", 1))

if __name__ == "__main__":
    unittest.main()
