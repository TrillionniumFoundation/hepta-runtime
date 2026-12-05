#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit Runtime execution-source closure for the current native consumers.

The complete Git tree is metadata. Only SELECTED_PATHS are physical inputs.
This is an observation of those files, not an entire-checkout attestation or a
filesystem lock. Legacy source readers and the Hepta source domain are unchanged.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

SCHEMA = "hepta.runtime.current-runtime-source-scope.v1"
PROFILE = "current-native-workspace-artifact-execution-closure-v1"
SELF = "tests/hia_current_runtime_source_scope.py"
CORE_MODULES = (
    "hia_current_runtime_source_scope.py",
    "hia_native_helper_mcp_integration.py",
    "hia_installed_public_jobs_integration.py",
    "hia_current_native_campaign.py",
    "hia_current_native_acceptance.py",
    "hia_current_native_lifecycle.py",
    "hia_current_rust_native_campaign.py",
    "hia_current_rust_native_acceptance.py",
    "hia_current_bootstrap_distribution.py",
)
WORKSPACE_MODULES = (
    "hia_workspace_artifact_namespace.py",
    "hia_workspace_artifact_transport.py",
    "hia_workspace_artifact_profile.py",
)
WORKSPACE_RAW_MODULES = ("hia_workspace_artifact_transport.py", "hia_workspace_artifact_profile.py")
MODULES = CORE_MODULES + WORKSPACE_MODULES
# The added observer closure has full, independently reviewed bodies. These
# exact hashes grant only the named loaders below, never an open-ended import.
WORKSPACE_MODULE_SHA256 = {
    "hia_workspace_artifact_namespace.py": "7c0394e4c4992dbc9b3519bede8a22e6aed22daf020ff3209b10c2dfbaf5ce13",
    "hia_workspace_artifact_transport.py": "dd6ec47484625a44edca76b1d89899422a7cc124d90389c70ac17bb225b2f3a0",
    "hia_workspace_artifact_profile.py": "a886b6fa55a3ddb28260847d81b6712734d1aab852c717012e88dc1d4161dcec"
}
DEPLOY_MODULES = ("mcp_tool_contract.py", "hia_mcp_catalog.py")
DEPLOY_FILES = ('deploy/README.md', 'deploy/activate_dc_parity_v4.py', 'deploy/build_tunnel_client.py', 'deploy/chatgpt/hepta-chatgpt-bridge.service', 'deploy/chatgpt/hepta-chatgpt-tunnel-bind', 'deploy/chatgpt/hepta-chatgpt.yaml', 'deploy/chatgpt/hepta-openai-tunnel.service', 'deploy/chatgpt_computer_http.py', 'deploy/chatgpt_computer_operator.py', 'deploy/chatgpt_full_operator.py', 'deploy/chatgpt_mcp_bridge.py', 'deploy/chatgpt_support_snapshot.py', 'deploy/chatgpt_v10_dual_read.py', 'deploy/chatgpt_v11_layered_read.py', 'deploy/cloud_gateway_https.py', 'deploy/cloud_gateway_jwt_verifier.py', 'deploy/cloud_gateway_mcp_catalog.py', 'deploy/cloud_gateway_mtls.py', 'deploy/cloud_gateway_policy.py', 'deploy/configure-document-worker.py', 'deploy/contracts/hepta-computer-operator-contract.json', 'deploy/contracts/hepta-hia-agent-native-v1.json', 'deploy/contracts/hepta-runtime-full-operator-v1.json', 'deploy/contracts/hepta-runtime-full-operator-v10.json', 'deploy/contracts/hepta-runtime-full-operator-v11.json', 'deploy/contracts/hepta-runtime-full-operator-v12.json', 'deploy/contracts/hepta-runtime-full-operator-v2.json', 'deploy/contracts/hepta-runtime-full-operator-v3.json', 'deploy/contracts/hepta-runtime-full-operator-v4.json', 'deploy/contracts/hepta-runtime-full-operator-v5.json', 'deploy/contracts/hepta-runtime-full-operator-v6.json', 'deploy/contracts/hepta-runtime-full-operator-v7.json', 'deploy/contracts/hepta-runtime-full-operator-v8.json', 'deploy/contracts/hepta-runtime-full-operator-v9.json', 'deploy/dc_compat/__init__.py', 'deploy/dc_compat/catalog.json', 'deploy/dc_compat/chromium_capture.py', 'deploy/dc_compat/chromium_pdf.py', 'deploy/dc_compat/clipboard_transaction.py', 'deploy/dc_compat/computer.py', 'deploy/dc_compat/computer_eis.py', 'deploy/dc_compat/configuration.py', 'deploy/dc_compat/engine.py', 'deploy/dc_compat/filesystem.py', 'deploy/dc_compat/filesystem_document_helper.py', 'deploy/dc_compat/gnome_window_extension/extension.js', 'deploy/dc_compat/gnome_window_extension/logic.js', 'deploy/dc_compat/gnome_window_extension/metadata.json', 'deploy/dc_compat/gnome_window_extension/service.js', 'deploy/dc_compat/gnome_window_install.py', 'deploy/dc_compat/gnome_window_provider.py', 'deploy/dc_compat/http_server.py', 'deploy/dc_compat/input_context.py', 'deploy/dc_compat/journal.py', 'deploy/dc_compat/maintenance.py', 'deploy/dc_compat/processes.py', 'deploy/dc_compat/registry.py', 'deploy/dc_compat/searches.py', 'deploy/dc_compat/server.py', 'deploy/dc_compat/x11_keyboard.py', 'deploy/dc_compat/x11_selection.py', 'deploy/dc_handoff_owner.py', 'deploy/dc_readonly_inventory.py', 'deploy/dc_replacement_gate.py', 'deploy/dc_successor_inventory.py', 'deploy/effect_owner_enrollment.py', 'deploy/hepta-runtime-tunnel.service', 'deploy/hepta-runtime.service', 'deploy/hepta_browser_capture.py', 'deploy/hepta_computer_client.py', 'deploy/hepta_computer_operator.py', 'deploy/hia_mcp_catalog.py', 'deploy/independent_observer.py', 'deploy/install-controller.sh', 'deploy/install-jobctl.sh', 'deploy/install-operator-user.py', 'deploy/install-target.sh', 'deploy/install-tunnel-client.sh', 'deploy/install_local_scope_canary.py', 'deploy/inventory_host_readonly.py', 'deploy/mac_hia_activation.py', 'deploy/maintenance_20261017/README.md', 'deploy/maintenance_20261017/actual_job_fields_fixture.json', 'deploy/maintenance_20261017/native_benchmark.py', 'deploy/maintenance_20261017/native_rollout.py', 'deploy/maintenance_20261017/native_rollout_tests.py', 'deploy/maintenance_20261017/pager_acceptance.py', 'deploy/maintenance_20261017/recover_control_channel.py', 'deploy/maintenance_20261017/recover_control_channel_tests.py', 'deploy/maintenance_20261017/source-manifest.json', 'deploy/maintenance_inventory.py', 'deploy/maintenance_readiness.py', 'deploy/mcp_tool_contract.py', 'deploy/operator-call.py', 'deploy/patches/tunnel-client-v0.0.19-unbounded.patch', 'deploy/preflight_dc_successor.py', 'deploy/probe_state_upgrade.py', 'deploy/provision-tunnel.py', 'deploy/readonly-bridge/bridge.py', 'deploy/requirements-cloud-gateway-verifier.txt', 'deploy/requirements-documents.txt', 'deploy/rollback_dc_parity_v4.py', 'deploy/runtime_capacity.py', 'deploy/runtime_http_probe.py', 'deploy/runtime_registry_page.py', 'deploy/runtime_workflow_owner.py', 'deploy/ssh_config.example', 'deploy/stage_dc_parity_v4.py', 'deploy/stage_dc_successor.py', 'deploy/stream_handoff.py', 'deploy/sudoers.example', 'deploy/tunnel-client-source.json', 'deploy/tunnel.env.example', 'deploy/upgrade-operator-user.py')
DATA_FILES = (
    ".github/hia-common-source-tuple.json",
    ".github/hia-current-native-candidate.json",
    "src/mcp/hia_tool_catalog.json",
    "Cargo.lock",
)
SELECTED_PATHS = tuple(sorted({*("tests/" + name for name in MODULES), *DATA_FILES, *DEPLOY_FILES}))
# These modules retain their old, separately selected legacy entry points.
# Their full source, including dormant legacy dynamic-loader functions, is fixed.
# Current callers invoke only the reviewed module APIs; they never run main().
LEGACY_MODULE_SHA256 = {
    "hia_native_helper_mcp_integration.py": "776672041617fc64198997cad7ff0d269a3cbd694051afc4be31025acdf13dc7",
    "hia_installed_public_jobs_integration.py": "bdbe61b7f7a5c427d0cef140582a9e6c04b857031909d3086d4fe6757301abec",
}
BOOTSTRAP_SHA256 = "a8205097e420a72e02cf49a4c8011f21ceb595aadd30e0304cc2fb70f3960b6d"
IMPORT_STATEMENTS = {'hia_current_native_campaign.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='signal')])", "Import(names=[alias(name='subprocess')])", "Import(names=[alias(name='sys')])", "Import(names=[alias(name='traceback')])"], 'hia_current_native_acceptance.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "ImportFrom(module='collections', names=[alias(name='Counter')], level=0)", "Import(names=[alias(name='fcntl')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='shlex')])", "Import(names=[alias(name='signal')])", "Import(names=[alias(name='struct')])", "Import(names=[alias(name='subprocess')])", "Import(names=[alias(name='sys')])", "Import(names=[alias(name='time')])", "Import(names=[alias(name='traceback')])", "ImportFrom(module='tools', names=[alias(name='build_hia_native_distribution', asname='adapter')], level=0)", "ImportFrom(module='tools', names=[alias(name='qualify_hia_native_default_distribution', asname='defaults')], level=0)", "ImportFrom(module='tools.hia_cold_compiler', names=[alias(name='read_cold_build_inputs')], level=0)", "ImportFrom(module='tools.hia_native_cold_chain', names=[alias(name='collection_members')], level=0)", "ImportFrom(module='tools.hia_agent_native_qualification', names=[alias(name='ToolClient'), alias(name='Session'), alias(name='scripted_loop'), alias(name='campaign_binding')], level=0)", "ImportFrom(module='tools.hia_agent_native_transport', names=[alias(name='MCPStdio')], level=0)"], 'hia_current_native_lifecycle.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "ImportFrom(module='collections', names=[alias(name='Counter')], level=0)", "Import(names=[alias(name='copy')])", "Import(names=[alias(name='fcntl')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='select')])", "Import(names=[alias(name='signal')])", "Import(names=[alias(name='stat')])", "Import(names=[alias(name='subprocess')])", "Import(names=[alias(name='sys')])", "Import(names=[alias(name='time')])", "Import(names=[alias(name='traceback')])", "ImportFrom(module='tools.hia_native_cold_chain', names=[alias(name='collection_members')], level=0)", "ImportFrom(module='tools.hia_agent_native_transport', names=[alias(name='MCPStdio')], level=0)", "ImportFrom(module='tools.hia_agent_native_qualification', names=[alias(name='Session'), alias(name='ToolClient')], level=0)", "ImportFrom(module='tools.qualify_hia_mcp_service_owner', names=[alias(name='bridge_child')], level=0)"], 'hia_current_rust_native_campaign.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='io')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path'), alias(name='PurePosixPath')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='signal')])", "Import(names=[alias(name='stat')])", "Import(names=[alias(name='subprocess')])", "Import(names=[alias(name='sys')])", "Import(names=[alias(name='tarfile')])", "Import(names=[alias(name='traceback')])"], 'hia_current_rust_native_acceptance.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "Import(names=[alias(name='copy')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='shlex')])", "Import(names=[alias(name='signal')])", "Import(names=[alias(name='stat')])", "Import(names=[alias(name='subprocess')])", "Import(names=[alias(name='sys')])", "Import(names=[alias(name='time')])", "Import(names=[alias(name='traceback')])", "ImportFrom(module='tools.hia_agent_native_transport', names=[alias(name='MCPStdio')], level=0)", "ImportFrom(module='tools.hia_agent_native_qualification', names=[alias(name='ToolClient'), alias(name='Session'), alias(name='scripted_loop'), alias(name='campaign_binding')], level=0)", "ImportFrom(module='tools.hia_cold_compiler', names=[alias(name='read_cold_build_inputs')], level=0)", "ImportFrom(module='tools.hia_native_cold_chain', names=[alias(name='collection_members')], level=0)"], 'hia_current_bootstrap_distribution.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "ImportFrom(module='hashlib', names=[alias(name='sha1'), alias(name='sha256')], level=0)", "Import(names=[alias(name='importlib.util')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "ImportFrom(module='pathlib', names=[alias(name='Path'), alias(name='PurePosixPath')], level=0)", "Import(names=[alias(name='re')])", "Import(names=[alias(name='stat')])", "Import(names=[alias(name='struct')])", "Import(names=[alias(name='subprocess')])"], 'hia_mcp_catalog.py': ["ImportFrom(module='__future__', names=[alias(name='annotations')], level=0)", "Import(names=[alias(name='argparse')])", "Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='json')])", "ImportFrom(module='pathlib', names=[alias(name='Path')], level=0)", "ImportFrom(module='mcp_tool_contract', names=[alias(name='ANNOTATIONS'), alias(name='ToolContract'), alias(name='canonical'), alias(name='make_contract')], level=0)"], 'mcp_tool_contract.py': ["Import(names=[alias(name='hashlib')])", "Import(names=[alias(name='json')])", "Import(names=[alias(name='os')])", "Import(names=[alias(name='pathlib')])", "Import(names=[alias(name='re')])", "Import(names=[alias(name='stat')])"]}
MAX_FILE_BYTES = 64 << 20


class ScopeError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ScopeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def ordinary_name(name):
    require(type(name) is str and name and not name.startswith("/")
            and "\\" not in name and not any(ord(ch) < 32 for ch in name)
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "noncanonical Git source name")
    return name


def _git(root, *arguments):
    # No status, diff, checkout, index refresh, or worktree traversal here.
    require(arguments == ("rev-parse", "HEAD")
            or (len(arguments) == 2 and arguments[0] == "rev-parse"
                and re.fullmatch("[0-9a-f]{40}\\^\\{tree\\}", arguments[1]))
            or (len(arguments) == 4 and arguments[:3] == ("ls-tree", "-r", "-z")
                and re.fullmatch("[0-9a-f]{40}", arguments[3])),
            "Git operation is outside the closed Runtime metadata reader")
    environment = dict(os.environ)
    environment.update(GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *arguments],
                                   env=environment, timeout=20)


def metadata(root, expected):
    require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected)
            and expected != "0" * 40, "complete Runtime commit required")
    actual = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
    tree = _git(root, "rev-parse", expected + "^{tree}").decode("ascii").strip()
    require(actual == expected and re.fullmatch("[0-9a-f]{40}", tree),
            "Runtime Git identity differs")
    listing = _git(root, "ls-tree", "-r", "-z", expected)
    entries = {}
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = header.decode("ascii").split(" ")
        name = ordinary_name(raw_name.decode("utf-8"))
        require(name not in entries and re.fullmatch("[0-9a-f]{40}", blob)
                and kind in ("blob", "commit"), "invalid Git metadata entry")
        entries[name] = {"mode": mode, "kind": kind, "blob": blob}
    require(entries, "empty Runtime metadata tree")
    return {"commit": actual, "tree": tree}, entries, pin(listing)


def validate_workspace_program(name, raw):
    require(name in WORKSPACE_MODULE_SHA256
            and pin(raw)["sha256"] == WORKSPACE_MODULE_SHA256[name],
            "workspace observer body differs from the complete reviewed source")
    tree = ast.parse(raw.decode("utf-8"), filename=name)
    loaders = {"hia_workspace_artifact_transport.py": {"load_protocol"},
               "hia_workspace_artifact_namespace.py": {"load_workspace_profile"},
               "hia_workspace_artifact_profile.py": set()}[name]
    permitted = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in loaders:
            permitted.update(map(id, ast.walk(node)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                require(name == "hia_workspace_artifact_profile.py" and node.level == 1
                        and node.module == "hia_workspace_artifact_transport",
                        "workspace relative import is outside the private observer namespace")
                imported = []
            else:
                require(node.module is not None, "workspace import module is absent")
                imported = [node.module]
        else:
            imported = []
        for item in imported:
            require(item.split(".", 1)[0] in sys.stdlib_module_names
                    or item == "__future__"
                    or (name == "hia_workspace_artifact_profile.py" and item == "hepta.hia_program_native"),
                    "workspace observer import is outside its reviewed source closure")
        if isinstance(node, ast.Name):
            require(node.id not in {"__import__", "__builtins__"},
                    "workspace observer has an opaque builtin execution reference")
        if isinstance(node, ast.Call):
            final = ast.unparse(node.func).rsplit(".", 1)[-1]
            if final in {"__import__", "import_module", "spec_from_file_location", "exec_module",
                         "load_module", "SourceFileLoader", "SourcelessFileLoader", "run_path", "run_module",
                         "find_spec", "module_from_spec", "eval", "exec", "compile"}:
                require(final in {"exec", "compile"} and id(node) in permitted,
                        "workspace dynamic execution is outside the two exact captured-byte loaders")


def validate_program(name, raw):
    require(name in (*MODULES, *DEPLOY_MODULES), "Runtime module is outside the explicit execution closure")
    if name == Path(SELF).name:
        return  # Captured Git bytes already executed by the fixed bootstrap.
    if name in WORKSPACE_MODULE_SHA256:
        validate_workspace_program(name, raw)
        return
    if name in LEGACY_MODULE_SHA256:
        require(pin(raw)["sha256"] == LEGACY_MODULE_SHA256[name],
                "legacy module changed outside the explicit current profile")
        return
    text = raw.decode("utf-8")
    tree = ast.parse(text, filename=name)
    actual_imports = [ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                      if isinstance(node, (ast.Import, ast.ImportFrom))]
    require(actual_imports == IMPORT_STATEMENTS[name],
            "Runtime imports differ from the reviewed explicit module table")
    approved_bootstrap_nodes = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "capture_current_runtime":
            require(hashlib.sha256(ast.get_source_segment(text, node).encode()).hexdigest()
                    == BOOTSTRAP_SHA256, "current bootstrap is not the reviewed captured-byte loader")
            approved_bootstrap_nodes.update(map(id, ast.walk(node)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and id(node) not in approved_bootstrap_nodes:
            require(node.id not in {"__import__", "__builtins__"},
                    "opaque builtin import or execution reference is not authorized")
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            require(node.level == 0 and node.module is not None, "relative Runtime import is not authorized")
            names = [node.module]
        else:
            names = []
        for imported in names:
            first = imported.split(".", 1)[0]
            require(first in sys.stdlib_module_names or first == "__future__"
                    or imported.startswith(("tools.", "hepta.")) or imported in ("tools", "hepta")
                    or (name == "hia_mcp_catalog.py" and imported == "mcp_tool_contract"),
                    "unselected Runtime import: " + imported)
        if not isinstance(node, ast.Call) or id(node) in approved_bootstrap_nodes:
            continue
        function = ast.unparse(node.func)
        final = function.rsplit(".", 1)[-1]
        require(final not in {"__import__", "import_module", "spec_from_file_location", "exec_module",
                              "load_module", "SourceFileLoader", "SourcelessFileLoader", "run_path", "run_module",
                              "find_spec", "module_from_spec", "eval", "exec", "compile"},
                "opaque dynamic Runtime import or execution is not authorized: " + function)
        if final == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
            require(node.args[1].value not in {"__import__", "import_module", "exec", "eval", "compile"},
                    "indirect dynamic Runtime execution is not authorized")
        if final == "getattr" and node.args:
            require(ast.unparse(node.args[0]).split(".", 1)[0] not in {"builtins", "importlib", "__builtins__"},
                    "opaque dynamic import-loader attribute is not authorized")


def _parent(root, name, directories):
    """Open only ancestors of one selected path, never enumerate a source tree."""
    descriptors = []
    try:
        # Resolve no absolute-path ancestor implicitly. This also detects a
        # root redirect after capture's initial canonical-path observation.
        descriptors.append(os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        prefix = ""
        for component in root.parts[1:]:
            prefix += "/" + component
            descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                       dir_fd=descriptors[-1]))
            info = os.fstat(descriptors[-1])
            # Sibling output creation may change ancestor times; ancestor
            # identity is dev/inode/mode/owner only. Selected root and its own
            # descendants below retain the complete nine-field stamp.
            current = [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
            key = "ancestor:" + prefix
            require(key not in directories or directories[key] == current,
                    "Runtime root ancestor changed: " + prefix)
            directories[key] = current
        pieces = name.split("/")[:-1]
        prefix = ""
        for component in [None, *pieces]:
            if component is not None:
                descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                           dir_fd=descriptors[-1]))
                prefix = component if not prefix else prefix + "/" + component
            current = stamp(os.fstat(descriptors[-1]))
            require(prefix not in directories or directories[prefix] == current,
                    "selected Runtime ancestor changed: " + prefix)
            directories[prefix] = current
        return descriptors
    except BaseException:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        raise


def read_selected(root, name, row, directories):
    require(name in SELECTED_PATHS, "physical read is outside the selected Runtime closure")
    require(row["kind"] == "blob" and row["mode"] in ("100644", "100755"),
            "selected source is not an ordinary Git file")
    descriptors = _parent(root, name, directories)
    try:
        parent = descriptors[-1]
        descriptors.append(os.open(name.rsplit("/", 1)[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                   dir_fd=parent))
        descriptor = descriptors[-1]
        before = os.fstat(descriptor)
        mode = 0o755 if row["mode"] == "100755" else 0o644
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == mode
                and before.st_nlink == 1 and 0 <= before.st_size <= MAX_FILE_BYTES,
                "selected Runtime file type, mode, link count or size differs: " + name)
        data = bytearray()
        while len(data) <= before.st_size:
            part = os.read(descriptor, min(65536, before.st_size + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        raw = bytes(data)
        after = os.fstat(descriptor)
        current = os.stat(name.rsplit("/", 1)[-1], dir_fd=parent, follow_symlinks=False)
        require(len(raw) == before.st_size and stamp(before) == stamp(after) == stamp(current),
                "selected Runtime bytes or physical identity changed while reading: " + name)
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(blob == row["blob"], "selected Runtime bytes differ from immutable Git blob: " + name)
        identity = {**pin(raw), "git_blob": blob, "mode": mode, "physical": stamp(before),
                    "device": before.st_dev, "inode": before.st_ino,
                    "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns}
        return raw, identity
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _snapshot(root, expected):
    identity, entries, listing = metadata(root, expected)
    require({name for name in entries if name.startswith("deploy/")} == set(DEPLOY_FILES),
            "private-release deployment names changed outside the fixed closure")
    require(set(SELECTED_PATHS) <= entries.keys(), "selected Runtime dependency is missing")
    directories, files, sources = {}, {}, {}
    for name in SELECTED_PATHS:
        raw, row = read_selected(root, name, entries[name], directories)
        files[name] = row
        if name.startswith("tests/") or name in {"deploy/" + item for item in DEPLOY_MODULES}:
            sources[name.rsplit("/", 1)[-1]] = raw
    require(metadata(root, expected) == (identity, entries, listing), "Runtime Git metadata changed during capture")
    # Seal every path again after the final full read, including early files.
    # The final Git metadata call precedes this physical path observation.
    for name in SELECTED_PATHS:
        descriptors = _parent(root, name, directories)
        try:
            current = os.stat(name.rsplit("/", 1)[-1], dir_fd=descriptors[-1], follow_symlinks=False)
            require(stamp(current) == files[name]["physical"], "selected Runtime file changed before capture completed")
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)
    for name, raw in sources.items():
        validate_program(name, raw)
    binding = {"schema": SCHEMA, "profile": PROFILE, "identity": identity,
               "git_metadata": {"tracked_entries": len(entries), "complete_tree_listing": listing},
               "physical_scope": "selected_execution_and_release_inputs_only",
               "whole_runtime_physical_inventory": False,
               "selection_sha256": hashlib.sha256(encoded(SELECTED_PATHS)).hexdigest(),
               "files": files, "directories": directories}
    return binding, sources


def source_root_boundary(runtime, sources, runtime_names=()):
    """Observe source-root identities without opening any source-file contents.

    Hepta checkouts may be children of Runtime, as in the existing workflow.
    They must not cover Runtime itself, its tracked names, or each other.
    This is a repeated no-follow observation, not a filesystem lock.
    """
    runtime = Path(runtime)
    require(type(sources) is tuple and 1 <= len(sources) <= 2,
            "one or two explicit Hepta source roots required")
    roots = (runtime, *(Path(value) for value in sources))
    for root in roots:
        require(root.is_absolute() and root.resolve(strict=True) == root,
                "original source root must be canonical")
    for source in roots[1:]:
        require(source != runtime and not runtime.is_relative_to(source),
                "Hepta source root must not equal or contain Runtime")
        if source.is_relative_to(runtime):
            relative = source.relative_to(runtime).as_posix()
            require(".git" not in source.relative_to(runtime).parts,
                    "Hepta source root must not enter Runtime Git metadata")
            require(not any(name == relative or name.startswith(relative + "/")
                            for name in runtime_names),
                    "Hepta source root covers tracked Runtime source")
    if len(roots) == 3:
        require(not roots[1].is_relative_to(roots[2])
                and not roots[2].is_relative_to(roots[1]),
                "Hepta F and D source roots must not overlap")
    observed = []
    for root in roots:
        descriptor = None
        chain = []
        try:
            descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            prefix = Path("/")
            for component in (None, *root.parts[1:]):
                if component is not None:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    dir_fd=descriptor)
                    os.close(descriptor)
                    descriptor = child
                    prefix = prefix / component
                info = os.fstat(descriptor)
                current = [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
                chain.append({"path": str(prefix), "identity": current})
            observed.append({"path": str(root), "identity": chain[-1]["identity"], "ancestors": chain})
        finally:
            if descriptor is not None:
                os.close(descriptor)
    require(len({tuple(row["identity"][:2]) for row in observed}) == len(roots),
            "source roots must have distinct device/inode identities")
    for index, row in enumerate(observed[1:], 1):
        require(tuple(row["identity"][:2]) not in
                {tuple(item["identity"][:2]) for item in observed[0]["ancestors"]},
                "Hepta source root physically aliases a Runtime ancestor")
        for other in range(1, len(observed)):
            if other != index:
                require(tuple(row["identity"][:2]) not in
                        {tuple(item["identity"][:2]) for item in observed[other]["ancestors"]},
                        "Hepta F and D roots physically overlap")
    return {"runtime": observed[0], "hepta": observed[1:]}


class SourceScope:
    @classmethod
    def capture(cls, root, expected):
        root = Path(root).absolute()
        require(root.resolve(strict=True) == root, "Runtime source root is not canonical")
        # Runtime is never an import search root. Repository Python imports below
        # are exclusively the original separately admitted Hepta source closure.
        for entry in sys.path:
            if entry:
                path = Path(entry).absolute()
                require(not path.is_relative_to(root), "Runtime source must not enter sys.path")
        binding, sources = _snapshot(root, expected)
        value = cls()
        value.root, value.expected = root, expected
        value._binding, value._sources = binding, sources
        return value

    @property
    def binding(self):
        return json.loads(encoded(self._binding))

    @property
    def identity(self):
        return dict(self._binding["identity"])

    @property
    def inventory(self):
        return json.loads(encoded(self._binding["files"]))

    def verify(self):
        current, sources = _snapshot(self.root, self.expected)
        require(current == self._binding and sources == self._sources,
                "selected Runtime closure changed since admission")
        return self.binding

    def admit_hepta(self, source, expected):
        """Guard the separately supplied Hepta label before any legacy read."""
        require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected)
                and expected != "0" * 40 and expected != self.expected,
                "Hepta and Runtime require distinct complete commits")
        source = Path(source)
        before = source_root_boundary(self.root, (source,))
        identity, entries, listing = metadata(self.root, self.expected)
        require(identity == self.identity
                and listing == self._binding["git_metadata"]["complete_tree_listing"]
                and len(entries) == self._binding["git_metadata"]["tracked_entries"],
                "Runtime metadata changed before Hepta root admission")
        after = source_root_boundary(self.root, (source,), entries)
        require(after == before
                and after["runtime"]["identity"] == self._binding["directories"][""][:5],
                "source root identity changed during Hepta admission")
        return {"schema": "hepta.runtime.hepta-source-root-boundary.v1",
                "runtime_source": self.identity, "hepta_commit": expected,
                "roots": after, "runtime_tracked_names_excluded": True}

    def load(self, name):
        require(name in MODULES and name != Path(SELF).name and name not in WORKSPACE_RAW_MODULES,
                "Runtime module requires its explicit captured namespace or is outside the execution closure")
        return self._load_file("tests/" + name, name.removesuffix(".py"))

    def _load_file(self, path_name, module_name):
        require(path_name in {"tests/" + item for item in MODULES
                              if "tests/" + item != SELF and item not in WORKSPACE_RAW_MODULES}
                or path_name in {"deploy/" + item for item in DEPLOY_MODULES},
                "Runtime executable file is outside the explicit execution closure")
        metadata_identity, entries, _ = metadata(self.root, self.expected)
        require(metadata_identity == self.identity, "Runtime metadata changed before module execution")
        name = path_name.rsplit("/", 1)[-1]
        directories = json.loads(encoded(self._binding["directories"]))
        raw, identity = read_selected(self.root, path_name, entries[path_name], directories)
        require(raw == self._sources[name] and identity == self._binding["files"][path_name],
                "Runtime module changed before captured-byte execution")
        validate_program(name, raw)
        path = self.root / path_name
        spec = importlib.util.spec_from_file_location(module_name, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), "exec"), module.__dict__)
        return module

    def load_catalog(self):
        """Load the exact two-module catalog closure without a Runtime sys.path."""
        require("mcp_tool_contract" not in sys.modules and "hia_mcp_catalog" not in sys.modules,
                "foreign Runtime catalog module was imported before captured-source admission")
        dependency = self._load_file("deploy/mcp_tool_contract.py", "mcp_tool_contract")
        sys.modules["mcp_tool_contract"] = dependency
        try:
            return self._load_file("deploy/hia_mcp_catalog.py", "hia_mcp_catalog")
        finally:
            require(sys.modules.get("mcp_tool_contract") is dependency,
                    "captured catalog dependency was replaced during execution")
            del sys.modules["mcp_tool_contract"]
