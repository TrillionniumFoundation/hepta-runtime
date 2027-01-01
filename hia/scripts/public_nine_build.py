"""Compile the fixed public HIA graph, link its boundary, then pack all images.

The HIA prefix linker and HIA image packer both execute their actual native
images. Python only supplies build inputs and checks the resulting bytes.
Every runtime source is relative to one checkout. No authoring tree is needed.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import types

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from hia_native_build import NativeBuild, json_bytes, write_new
from hia_native_runtime_mcp_adapter import combine
from runtime_mcp_publication_async import combine_async
from text_editor_create_private_pack import pack
from public_inode_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base
from public_full_catalog_build import source_paths as catalog_source_paths, build_image as build_catalog_image
from hia_native_current_catalog import (source_paths as current_catalog_source_paths,
    verify_current as verify_current_catalog, verify_prior as verify_prior_catalog_graph,
    build_prior_dependencies as build_prior_catalog_dependencies)
from hia_native_public_source import (source_paths as public_source_paths,
    verify_current as verify_public_source, verify_prior as verify_prior_public_source,
    build_prior_dependencies as build_prior_public_dependencies)
from public_hia_service_build import (extend_adapter, build_dependencies as build_public_dependencies,
    build_retained_fixture, SERVICE_COMPILER_PROFILE, SERVICE_EXTERNAL_SOURCES)
from public_process_list_build import extend_adapter as extend_process_list_adapter
from public_host_processes_build import (extend_adapter as extend_host_processes_adapter,
    build_dependencies as build_host_processes_dependencies)
from public_compact_dispatch_build import (extend_adapter as extend_observation_adapter,
    build_dependencies as build_observation_dependencies, extend_physical as extend_observation_physical,
    recheck_dependencies as recheck_observation_dependencies, pack as pack_observation)

sha = lambda raw: hashlib.sha256(raw).hexdigest()
BASE = 'scripts/config_mcp_grow_adapter.S'
BOUNDARIES = [
    'scripts/text_publication_callable.S',
    'scripts/publication_worker.S',
    'scripts/runtime_publication_body_bridge.S',
    'scripts/runtime_publication_install.S',
    'scripts/runtime_publication_scope_bridge.S',
    'scripts/runtime_extract_wait.S',
    'scripts/runtime_mcp_task_storage.S',
    'scripts/runtime_mcp_task_extract.S',
    'scripts/runtime_mcp_task_publication.S',
    'scripts/runtime_mcp_task_read.S',
    'scripts/runtime_mcp_task_health.S',
    'scripts/runtime_mcp_health_bridge.S',
    'asm/public_health_ssh.S',
    'scripts/runtime_mcp_read_bridge.S',
    'asm/public_inode_ssh.S',
    'asm/jobs_audit_pump.S',
    'asm/jobs_audit_canonical.S',
    'scripts/jobs_audit_public_bridge.S',
    'scripts/runtime_mcp_task_trace.S',
    'scripts/runtime_mcp_task_policy.S',
    'scripts/runtime_mcp_task_worker.S',
    'scripts/runtime_mcp_task_send.S',
    'scripts/runtime_mcp_task_teardown.S',
    'scripts/runtime_extract_body_bridge.S',
    'scripts/runtime_extract_cache_bridge.S',
    'scripts/runtime_extract_install.S',
    'scripts/local_extract_lines_callable.S',
    'scripts/runtime_batch_body_bridge.S',
    'scripts/runtime_batch_cache_bridge.S',
    'scripts/runtime_batch_install.S',
    'scripts/local_batch_body_callable.S',
    'scripts/runtime_mcp_extra_engine.S',
    'scripts/runtime_mcp_authority_bridge.S',
    'scripts/runtime_text_install.S',
    'scripts/runtime_text_create_bridge.S',
    'scripts/runtime_text_body_bridge.S',
    'scripts/local_text_body_callable.S',
    'scripts/local_create_spec_callable.S',
    'scripts/view_call_engine.S',
    'scripts/runtime_mcp_workdir_io_bridge.S',
    'scripts/runtime_mcp_canonical_bridge.S',
    'scripts/runtime_mcp_view_bridge.S',
    'scripts/view_call_read_bridge.S',
    'scripts/view_call_key_bridge.S',
    'scripts/view_call_scope_bridge.S',
    'scripts/view_call_regex_bridge.S',
    'scripts/runtime_mcp_execution_bridge.S',
    'scripts/runtime_mcp_filesystem_io_bridge.S',
    'scripts/runtime_mcp_filesystem_view_bridge.S',
    'scripts/runtime_mcp_filesystem_fence_native.S',
    'scripts/runtime_mcp_filesystem_fence_bridge.S',
]
FIXTURE_BOUNDARIES = ['scripts/runtime_publication_fixture.S',
                      'scripts/runtime_mcp_filesystem_fixture.S',
                      'scripts/runtime_text_body_observer.S',
                      'scripts/runtime_mcp_filesystem_observer.S',
                      'scripts/runtime_mcp_filesystem_front_fixture.S']
TRANSPORT = 'scripts/runtime_mcp_transport.S'
HELPERS = ['scripts/hia_native_runtime_mcp_build.py',
           'scripts/runtime_mcp_publication_async.py',
           'scripts/hia_native_runtime_mcp_adapter.py',
           'scripts/hia_native_runtime_mcp_pack.py',
           'scripts/public_nine_build.py',
           'scripts/text_editor_create_private_pack.py']
# These names are physical compiled images; selectors in either private engine
# are specified separately. The configuration Value ABI remains an actual,
# separately compiled dependency while the public Value interface uses spans.
MEMBERS = [
    ('owner', 'config_rea_profiles_owner_span', 'history.v1'),
    ('fs', 'config_fs_span', 'history.v1'),
    ('json', 'config_json_span_native_jobs', 'history.v1'),
    ('validation', 'public_observation_config_validation', 'history.v1'),
    ('identity', 'config_identity_native_jobs', 'history.v1'),
    ('config_mcp', 'config_mcp', 'history.v1'),
    ('execution', 'execution_controller', 'history.v1'),
    ('execution_json', 'execution_json', 'history.v1'),
    ('execution_core', 'execution_shadow', 'history.v1'),
    ('value', 'serde_json', 'history.v1'),
    ('publication', 'result_publication', 'history.v1'),
    ('regex_syntax', 'regex_syntax', 'history.v1'),
    ('regex_unicode_data', 'regex_unicode_data', 'history.v1'),
    ('regex_hir', 'regex_hir', 'history.v1'),
    ('regex_nfa', 'regex_nfa', 'history.v1'),
    ('regex_match', 'regex_match', 'history.v1'),
    ('regex_controller', 'regex_controller', 'history.v1'),
    ('catalog', 'runtime_mcp_catalog_ninth', 'history.v1'),
    ('admission', 'runtime_mcp_admission', 'history.v1'),
    ('gateway', 'view_gateway', 'history.v1'),
    ('client', 'client_context', 'history.v1'),
    ('params', 'view_params', 'history.v1'),
    ('session_context', 'session_context', 'history.v1'),
    ('session_state', 'session_workdir', 'history.v1'),
    ('policy', 'local_path_policy', 'history.v1'),
    ('canonical', 'canonical_path', 'history.v1'),
    ('path_source', 'path_source', 'history.v1'),
    ('wide_value', 'serde_json_span', 'history.v1'),
    ('workdir_gateway', 'workdir_gateway', 'history.v1'),
    ('workdir_params', 'workdir_params', 'history.v1'),
    ('workdir_io', 'workdir_io', 'history.v1'),
    ('workdir_render', 'workdir_render', 'history.v1'),
    ('view_error', 'view_error', 'history.v1'),
    ('mcp', 'public_dispatch_compact_frontend_v1', 'history.v1'),
    ('protocol', 'sdk_public_protocol', 'sdk-message-target.v1'),
    ('view', 'view_call', 'history.v1'),
    ('endpoint', 'line_endpoint', 'history.v1'),
    ('read', 'view_read', 'history.v1'),
    ('key', 'file_lock_key', 'history.v1'),
    ('scope', 'request_scope_lifecycle', 'history.v1'),
    ('lease', 'request_cache_lease', 'history.v1'),
    ('cache', 'view_cache', 'history.v1'),
    ('render', 'view_render', 'history.v1'),
    ('request_context', 'request_context', 'history.v1'),
    ('view_regex', 'view_regex', 'history.v1'),
    ('view_regex_diagnostic', 'view_regex_diagnostic', 'history.v1'),
    ('fs_gateway', 'filesystem_gateway', 'history.v1'),
    ('fs_params', 'filesystem_params', 'history.v1'),
    ('fs_caller', 'filesystem_call', 'history.v1'),
    ('fs_io', 'filesystem_parity', 'history.v1'),
    ('fs_render', 'filesystem_render', 'history.v1'),
    ('fs_guard', 'directory_move_guard', 'history.v1'),
    ('fs_fence', 'filesystem_fence', 'history.v1'),
    ('text_gateway', 'text_editor_gateway', 'history.v1'),
    ('text_params', 'text_editor_params', 'history.v1'),
    ('text_call', 'text_editor_call', 'history.v1'),
    ('lc_spec', 'local_create_spec', 'history.v1'),
    ('lc_read', 'local_read', 'history.v1'),
    ('lc_path', 'shell_capture_path', 'history.v1'),
    ('lc_mkdir', 'shell_capture_mkdir', 'history.v1'),
    ('lc_write', 'local_create_file', 'history.v1'),
    ('tb_adapter', 'text_editor_local_body', 'history.v1'),
    ('tb_body', 'local_text_body', 'history.v1'),
    ('tb_lock', 'file_lock_state', 'history.v1'),
    ('tb_edit', 'editable_content', 'history.v1'),
    ('tb_match', 'text_replace_match', 'history.v1'),
    ('tb_history', 'history', 'history.v1'),
    ('tb_atomic', 'atomic_write', 'history.v1'),
    ('tb_render', 'text_replace_render', 'history.v1'),
    ('tb_unlink', 'shell_capture_file', 'history.v1'),
    ('target_message', 'sdk_message_target', 'sdk-message-target.v1'),
    ('target_request', 'sdk_request_target', 'serde-json.v1'),
    ('target_bridge', 'sdk_frontend_bridge_target', 'sdk-message-target.v1'),
    ('historical_protocol', 'runtime_mcp_protocol', 'history.v1'),
    ('text_constructor', 'text_result_constructor', 'history.v1'),
    ('current_get_info', 'current_get_info', 'standard'),
    ('target_shutdown', 'sdk_shutdown_target', 'standard'),
    ('target_connection', 'sdk_connection_target', 'history.v1'),
    ('authority', 'caller_authority', 'standard'),
    ('authority_record', 'operation_record', 'standard'),
    ('authority_kdf', 'operation_kdf', 'standard'),
    ('authority_aead', 'operation_aead', 'standard'),
    ('authority_nonce', 'operation_nonce', 'standard'),
    ('authority_scope', 'operation_scope', 'standard'),
    ('authority_entropy', 'entropy_policy', 'standard'),
    ('authority_loader', 'authority_loader', 'standard'),
    ('batch_body', 'batch_write', 'batch-write.v1'),
    ('batch_lock', 'file_lock_service', 'batch-plan.v1'),
    ('batch_plan', 'batch_plan', 'batch-plan.v1'),
    ('batch_verify', 'line_verify', 'batch-plan.v1'),
    ('batch_apply', 'batch_apply', 'batch-plan.v1'),
    ('batch_render', 'batch_render', 'batch-write.v1'),
    ('batch_input', 'batch_plan_input', 'history.v1'),
    ('batch_params', 'batch_params', 'history.v1'),
    ('batch_gateway', 'batch_gateway', 'history.v1'),
    ('batch_call', 'batch_call', 'history.v1'),
    ('batch_adapter', 'batch_body_adapter', 'history.v1'),
    ('request_tasks', 'sdk_request_task_registry', 'history.v1'),
    ('extract_gateway', 'extract_gateway', 'history.v1'),
    ('extract_params', 'extract_params', 'history.v1'),
    ('extract_call', 'extract_call', 'history.v1'),
    ('extract_adapter', 'extract_body_adapter', 'history.v1'),
    ('extract_body', 'extract_body', 'history.v1'),
    ('extract_data', 'extract_data', 'history.v1'),
    ('extract_line_verify', 'extract_line_verify', 'history.v1'),
    ('publisher_gateway', 'text_publication_gateway', 'history.v1'),
    ('publisher_params', 'text_file_write_params', 'history.v1'),
    ('publisher_call', 'text_publication_call', 'history.v1'),
    ('publisher_body', 'text_file_publication', 'history.v1'),
    ('publisher_errno', 'directory_errno', 'history.v1'),
    ('publisher_worker', 'publication_worker', 'history.v1'),
    ('binary_write_params', 'binary_write_params', 'history.v1'),
    ('binary_call_plan', 'binary_call_plan', 'history.v1'),
    ('file_info_params', 'file_info_params', 'history.v1'),
    ('binary_read_params', 'binary_read_params', 'history.v1'),
    ('read_gateway', 'public_upload_io_gateway', 'history.v1'),
    ('multi_read_params', 'multi_read_params', 'history.v1'),
    ('multi_read_plan', 'multi_read_call_plan', 'history.v1'),
    ('read_result', 'public_read_transport_result', 'history.v1'),
    ('read_wire', 'public_inode_wire', 'history.v1'),
    ('read_bootstrap', 'public_read_bootstrap', 'history.v1'),
    ('read_serde_error', 'serde_error', 'history.v1'),
    ('jobs_audit', 'jobs_audit_inode_append_intent', 'history.v1'),
    ('jobs_audit_namespace', 'jobs_audit_namespace', 'history.v1'),
    ('jobs_audit_canonical', 'local_canonical', 'history.v1'),
    ('health_gateway', 'public_health_gateway', 'history.v1'),
    ('health_params', 'host_health_params', 'history.v1'),
    ('health_command', 'host_health_command', 'history.v1'),
    ('health_result', 'host_health_probe_result', 'history.v1'),
    ('health_value', 'host_health_value', 'history.v1'),
    ('weight_profiles_gateway', 'public_weight_profiles_gateway', 'history.v1'),
    ('weight_profiles_value', 'weight_profiles_value', 'history.v1'),
    ('weight_profiles_params', 'weight_profiles_params', 'history.v1'),
    ('rea_profiles_gateway', 'public_rea_profiles_gateway', 'history.v1'),
    ('rea_profiles_value', 'rea_profiles_value_native_jobs', 'history.v1'),
    ('binary_upload_params', 'binary_upload_params', 'history.v1'),
    ('binary_patch_inode_params', 'binary_patch_inode_params', 'history.v1'),
    ('inode_gateway', 'public_inode_gateway', 'history.v1'),
    ('inode_selector', 'public_inode_selector', 'history.v1'),
    ('hia_gateway', 'public_hia_worker_gateway_v1', 'history.v1'),
    ('hia_result', 'public_hia_worker_result_v1', 'history.v1'),
    ('hia_config_digest', 'public_hia_raw_config_digest_v1', 'history.v1'),
    ('service_gateway', 'public_service_gateway', 'history.v1'),
    ('service_params', 'public_service_params', 'history.v1'),
    ('service_wire', 'public_service_wire', 'history.v1'),
    ('service_pretty', 'public_service_pretty', 'history.v1'),
    ('process_list_gateway', 'public_process_list_gateway_v1', 'history.v1'),
    ('process_list_registry', 'public_process_list_registry_v1', 'history.v1'),
    ('process_params', 'public_process_params_v1', 'history.v1'),
    ('process_record_io', 'public_process_record_io_v1', 'history.v1'),
    ('process_record', 'public_process_record_v1', 'history.v1'),
    ('process_list_rows', 'public_process_list_rows_v1', 'history.v1'),
    ('process_errno', 'public_process_original_errno_v1', 'history.v1'),
    ('host_processes_gateway', 'host_processes_call', 'history.v1'),
    ('host_processes_params', 'host_processes_params', 'history.v1'),
    ('host_processes_config', 'public_host_processes_config_v1', 'history.v1'),
    ('host_processes_wire', 'host_processes_wire', 'history.v1'),
    ('host_processes_result', 'host_processes_result', 'history.v1'),
    ('host_processes_error', 'host_processes_result_error', 'history.v1'),
    ('host_processes_pretty', 'host_processes_result_pretty', 'history.v1'),
    ('observation_gateway', 'public_process_wait_gateway_v1', 'history.v1'),
    ('rf_owner', 'effect_owner_fence', 'standard'),
    ('rf_fs', 'effect_fence_fs', 'standard'),
    ('rf_json', 'fence_json', 'standard'),
    ('rf_sha', 'binary_codec', 'standard'),
    ('rf_manager', 'effect_fence_manager', 'standard'),
]
FENCE = ['rf_owner', 'rf_fs', 'rf_json', 'rf_sha', 'rf_manager']
CONFIG = ['owner', 'fs', 'json', 'validation', 'identity', 'config_mcp',
          'execution', 'execution_json', 'execution_core', 'value', 'publication',
          'regex_syntax', 'regex_unicode_data', 'regex_hir', 'regex_nfa',
          'regex_match', 'regex_controller']
CONFIG_SYMBOLS = ['owner', 'fs', 'json', 'validation', 'identity', 'mcp',
                  'execution', 'execution_json', 'execution_core', 'value',
                  'publication', 'regex_syntax', 'regex_unicode_data',
                  'regex_hir', 'regex_nfa', 'regex_match', 'regex_controller']
EXTRA = [
    'catalog',
    'admission',
    'gateway',
    'client',
    'params',
    'session_context',
    'session_state',
    'policy',
    'canonical',
    'path_source',
    'wide_value',
    'owner',
    None,
    'workdir_gateway',
    'workdir_params',
    'workdir_io',
    'workdir_render',
    'view_error',
    'mcp',
    'protocol',
    'execution',
    'fs_gateway',
    'fs_params',
    'fs_caller',
    'fs_io',
    'fs_render',
    'fs_guard',
    'fs_fence',
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    'text_call',
    None,
    'text_gateway',
    'text_params',
    'tb_adapter',
    None,
    None,
    'target_message',
    'target_request',
    'target_bridge',
    'historical_protocol',
    'text_constructor',
    'batch_gateway',
    'batch_params',
    'batch_call',
    'batch_adapter',
    'batch_input',
    None,
    'target_shutdown',
    'current_get_info',
    'target_connection',
    None,
]
VIEW = ['view', 'read', 'read', 'read', 'endpoint', 'key', 'scope', 'lease',
        'cache', 'render', 'request_context', 'view_error', 'view_regex',
        'regex_syntax', 'regex_hir', 'regex_nfa', 'regex_match',
        'regex_unicode_data', 'view_regex_diagnostic']
FALSE_FLAGS = ['complete_sdk_frontend', 'whole_view_replaced', 'whole_runtime_replaced',
               'unconstrained_regex_resources_closed', 'full_http_dispatcher_replaced',
               'complete_original_tool_catalog', 'config_execution_capacity_closed',
               'fresh_cold_qualified']

EXTRA.extend([None, 'request_tasks'])
EXTRA.extend(['extract_gateway', 'extract_params', 'extract_call', 'extract_adapter', None])
EXTRA.extend(['publisher_gateway', 'publisher_params', 'publisher_call', None, None])
EXTRA.extend(['binary_write_params', 'binary_call_plan'])
EXTRA.extend(['file_info_params', 'binary_read_params'])
EXTRA.extend(['read_gateway','read_ssh','multi_read_params','multi_read_plan','read_result','read_wire','read_bootstrap','read_helpers','read_serde_error'])
EXTRA.append('jobs_audit')
EXTRA.extend(['health_gateway','health_ssh','health_params','health_command','health_result','health_value',
              'weight_profiles_gateway','weight_profiles_value','weight_profiles_params'])
EXTRA.extend(['rea_profiles_gateway','rea_profiles_value'])
EXTRA.append('binary_upload_params')
EXTRA.extend(['binary_patch_inode_params', 'inode_gateway', 'inode_selector'])
if len(EXTRA) != 98:
    raise ValueError('complete preceding global domain differs')
EXTRA.extend(['hia_gateway', None, 'hia_result'])
EXTRA.extend([None] * 19)  # 101..119 belong to separate process/request owners.
EXTRA.extend(['service_gateway', 'read_ssh', 'service_params', 'service_wire',
              'service_helpers', 'service_pretty', 'host_processes_gateway', 'read_ssh'])
if len(EXTRA) != 128 or any(EXTRA[slot] is not None for slot in range(101, 120)):
    raise ValueError('public HIA/service global domains overlap')
EXTRA.extend(['process_list_gateway', 'process_list_registry', 'process_params', 'process_record_io', 'process_record', 'process_list_rows', 'process_errno'])
if len(EXTRA) != 135 or EXTRA[128:135] != ['process_list_gateway', 'process_list_registry', 'process_params', 'process_record_io', 'process_record', 'process_list_rows', 'process_errno']:
    raise ValueError('native process_list fixed global domain differs')
EXTRA.extend(['host_processes_params', 'host_processes_config', 'host_processes_wire',
              'host_processes_result', 'host_processes_error', 'host_processes_pretty', 'host_processes_helpers'])
if len(EXTRA) != 142 or EXTRA[126:128] != ['host_processes_gateway', 'read_ssh']:
    raise ValueError('native host_processes fixed global domain differs')
EXTRA.extend(['observation_gateway', None])
if len(EXTRA) != 144 or EXTRA[142:] != ['observation_gateway', None]:
    raise ValueError('native process observation fixed global domain differs')
PORT_PACKAGE_SHA256 = '2563acb466285cc6d9fbf3f91508b1ea0785904230263bcdea5866c30f801bb1'


def audit_intent_module(root, binding=None):
    """Load the mechanically composed owner from the admitted source bytes."""
    if binding is None:
        verify_public_source(root)
        binding = json.loads((root / 'native/runtime_mcp_sources.json').read_bytes())
    name = 'scripts/hia_native_audit_intent.py'
    path = root / name
    raw = path.read_bytes()
    if binding['sources'].get(name) != {'bytes': len(raw), 'sha256': sha(raw)}:
        raise ValueError('paired audit helper differs from its source binding')
    module = types.ModuleType('current_paired_audit_builder')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    if path.read_bytes() != raw:
        raise ValueError('paired audit helper changed during source execution')
    return module


def extend_audit_intent(root, previous):
    return audit_intent_module(root).extend_adapter(root, previous)


def source_check(root: Path) -> dict:
    public_source = verify_public_source(root)
    current_catalog, _ = verify_prior_public_source(root, lambda old: (
        verify_current_catalog(old), verify_prior_catalog_graph(old, verify_public_base)))
    path = root / 'native/runtime_mcp_sources.json'
    raw = path.read_bytes()
    binding = json.loads(raw)
    if binding.get('schema') != 'hepta.runtime.public-source-closure.v2':
        raise ValueError('public source-closure schema differs')
    if type(binding.get('sources')) is not dict:
        raise ValueError('public source list must be an object')
    required = {BASE, TRANSPORT, *BOUNDARIES, *FIXTURE_BOUNDARIES, *HELPERS, *read_source_paths(root), *catalog_source_paths(root), *current_catalog_source_paths(), *public_source_paths(root),
                *audit_intent_module(root, binding).source_paths(),
                'native/runtime_mcp_image_packer.hepta',
                *('native/' + source + '.hepta' for _, source, _ in MEMBERS)}
    if not required <= binding['sources'].keys():
        raise ValueError('public source-closure omits an actual build input')
    for name, expected in binding['sources'].items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts or str(relative) != name:
            raise ValueError('public source path escaped checkout')
        source = root / relative
        if any(part.is_symlink() for part in [source, *source.parents] if part != root.parent):
            raise ValueError('public source must not be a symlink')
        if not stat.S_ISREG(source.stat().st_mode):
            raise ValueError('public source must be a regular file')
        data = source.read_bytes()
        if expected != {'bytes': len(data), 'sha256': sha(data)}:
            raise ValueError('public source identity differs: ' + name)
    return {'manifest_sha256': sha(raw), 'files': binding['sources'],
            'current_hia_catalog': current_catalog, 'public_hia_service_source': public_source}


def _prior_adapter_source(root: Path, images=None, *, private_fixture=False,
                   private_pump_fixture=False, private_pump_trace=False,
                   private_publication_trace=False) -> str:
    # images is accepted for older evidence-reader callers; this prefix embeds
    # no image bytes. All fixed addresses are filled by the executed HIA packer.
    if private_fixture:
        if private_pump_fixture or private_pump_trace or private_publication_trace:
            raise ValueError('private instance carrier cannot expose pump observation descriptors')
        transport = '\n'.join((root / name).read_text() for name in FIXTURE_BOUNDARIES)
        fixed = combine((root / BASE).read_text(), transport)
        carrier = [name for name in BOUNDARIES if not name.startswith('scripts/runtime_mcp_task_')]
        source = '\n'.join((root / name).read_text() for name in carrier) + '\n' + fixed
    else:
        if private_publication_trace and not private_pump_trace:
            raise ValueError('publisher observation requires the exact FD3/4 trace entry')
        if private_pump_trace and not private_pump_fixture:
            raise ValueError('fixed trace entry requires the fixed journal fixture')
        transport = (root / TRANSPORT).read_text()
        fixed = combine_async(combine((root / BASE).read_text(), transport))
        if fixed.count('\n_start:\n') != 1:
            raise ValueError('private fixture capability entry anchor differs')
        fixed = fixed.replace('\n_start:\n',
            '\n_start:\n.if PM_FIXED_FIXTURE_FDS\n    call pump_fixture_preflight\n.endif\n', 1)
        source = ('.equ PM_FIXED_FIXTURE_FDS,' + str(int(private_pump_fixture)) + '\n'
                  + '.equ PM_FIXED_TRACE_FD,' + str(int(private_pump_trace)) + '\n'
                  + '\n'.join((root / name).read_text() for name in BOUNDARIES) + '\n' + fixed)
    source = ('.equ PM_FIXED_PUBLICATION_TRACE,' + str(int(private_publication_trace)) + '\n'
              + '.equ RUNTIME_LOCK_WAKE_HOOK,1\n' + read_constants(root) + source)
    for name in re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$', source, re.M):
        if name == '_start':
            continue
        alias = name + '_flat'
        if '\n' + alias + ':' not in source:
            source = source.replace('\n' + name + ':', '\n' + name + ':\n' + alias + ':')
        source = re.sub(r'\b(call|jmp) ' + re.escape(name) + r'\b',
                        lambda match: match[1] + ' ' + alias, source)
        source = source.replace('[rip + ' + name + ']', '[rip + ' + alias + ']')
    return source


def adapter_source(root: Path, images=None, *, private_fixture=False,
                   private_pump_fixture=False, private_pump_trace=False,
                   private_publication_trace=False) -> str:
    previous = verify_prior_public_source(root, lambda old: _prior_adapter_source(
        old, images, private_fixture=private_fixture, private_pump_fixture=private_pump_fixture,
        private_pump_trace=private_pump_trace, private_publication_trace=private_publication_trace))
    if private_fixture or private_pump_fixture or private_pump_trace or private_publication_trace:
        return previous
    return extend_observation_adapter(root, extend_host_processes_adapter(root,
        extend_audit_intent(root, extend_process_list_adapter(root, extend_adapter(root, previous)))))


def checked_member(build, root, name, source, profile, manifest):
    raw = manifest.read_bytes()
    data = json.loads(raw)
    current = getattr(build, '_v2', False)
    if current:
        # The current owner rechecks the complete source and original producer
        # directory. A matching image hash alone cannot admit a G3 projection.
        if data != build.admit_member(manifest) or 'compiler_sha256' in data:
            raise ValueError('actual current public member ownership differs: ' + name)
    image = manifest.parent / data['image']
    source_raw = (root / 'native' / (source + '.hepta')).read_bytes()
    expected_schema = ('hepta.runtime.native-module.v2' if current else
                       'hepta.runtime.native-module.v1')
    if (data.get('schema') != expected_schema
        or (manifest.parent / data['source']).read_bytes() != source_raw
        or sha(source_raw) != data['source_sha256']
        or sha(image.read_bytes()) != data['image_sha256']
        or data['compiler_commit'] != build.identity['commit']
        or (not current and data['compiler_sha256'] != build.compiler_sha256)
        or data.get('buffer_profile', 'standard') != profile
        or data.get('standalone') is not None):
        raise ValueError('actual public member differs: ' + name)
    row = {'name': name, 'source': 'native/' + source + '.hepta',
           'source_sha256': sha(source_raw), 'manifest': str(manifest),
           'manifest_sha256': sha(raw), 'image_sha256': data['image_sha256'],
           'image_bytes': image.stat().st_size, 'buffer_profile': profile}
    if current:
        row.update(compiler_custody_sha256=data['compiler_custody_sha256'],
                   producer_path=data['producer_path'],
                   producer_receipts=data['producer_receipts'])
    return row, image


def compiler_report(build, bootstrap):
    """Preserve a single-image owner or the actual complete B3/G3 custody."""
    if not getattr(build, '_v2', False):
        return {'compiler_commit': build.identity['commit'],
                'compiler_image_sha256': build.compiler_sha256}
    from public_current_member_compiler import CURRENT_MODE
    current = build.bootstrap()
    if (type(current) is not dict or current != bootstrap
            or set(current) != {'schema', 'record', 'pin'}
            or current['schema'] != 'hepta.runtime.current-service-compiler-bootstrap.v2'
            or type(current['record']) is not str or not Path(current['record']).is_absolute()
            or type(current['pin']) is not dict or set(current['pin']) != {'bytes', 'sha256'}
            or current['pin'] != build.identity.get('admission')
            or current['pin']['sha256'] != build.identity.get('compiler_custody_sha256')
            or build.identity.get('mode') != CURRENT_MODE):
        raise ValueError('actual current public compiler custody differs')
    return {'compiler_commit': build.identity['commit'], 'compiler_tree': build.identity['tree'],
            'compiler_mode': CURRENT_MODE, 'compiler_custody': current,
            'compiler_custody_sha256': current['pin']['sha256']}


def verify_paired_native_build(root, build, images, members, public_build, *,
                               service_compiler_profile=SERVICE_COMPILER_PROFILE):
    """Bind both freshly compiled inner roles to the selected outer image."""
    helper = audit_intent_module(root)
    require = helper.require
    identity = helper.identity
    read = helper.read_regular
    service = public_build['embedded_hia_service']
    pair = service.get('paired_audit_intent', {})
    require(pair.get('schema') == 'hepta.runtime.current-paired-audit-inner-build.v1'
            and pair.get('fresh_compile_count') == 2
            and set(pair.get('roles', {})) == {'audit', 'registry'}
            and pair.get('outer_pair_required') is True
            and pair.get('paired_native_execution_qualified') is False,
            'both freshly compiled paired inner roles are required before pack')
    require(service['fresh_compile_count'] == 64 and service['reused_native_images'] == 0,
            'complete service must be freshly constructed before paired pack')
    from public_hia_service_compiler import selected_profile_path
    profile_path = selected_profile_path(root, service_compiler_profile)
    profile_raw = read(profile_path)
    profile = json.loads(profile_raw, object_pairs_hook=helper.unique)
    if profile.get('schema') == 'hepta.runtime.public-hia-service-compiler.v2':
        from public_current_member_compiler import CurrentPublicCompiler
        require(type(build) is CurrentPublicCompiler and build._v2 is True,
                'paired current profile requires its admitted multi-owner compiler')
        build._recheck()
        adapter_path = root / 'scripts/public_current_paired_audit.py'
        adapter_raw = read(adapter_path)
        require(identity(adapter_raw) == build.binding['sources'].get('scripts/public_current_paired_audit.py'),
                'paired current adapter is outside the complete bound Runtime source')
        module = types.ModuleType('public_current_paired_audit_captured')
        module.__file__ = str(adapter_path)
        exec(compile(adapter_raw, str(adapter_path), 'exec', dont_inherit=True), module.__dict__)
        result = module.verify(root, build, images, members, public_build, helper=helper,
            checked_member=checked_member, profile_path=profile_path, profile_raw=profile_raw)
        require(read(adapter_path) == adapter_raw, 'paired current adapter changed')
        build._recheck()
        return result
    current = service['compiler_dependency']
    require(current['commit'] == profile['source_commit']
            and current['tree'] == profile['source_tree']
            and service['compiler'] == profile['compiler']
            and pair['hepta_source'] == {key: current[key] for key in ('commit', 'tree')}
            and service['source_compiler_relation']['source_identity'] == pair['hepta_source']
            and service['source_compiler_relation']['all_original_sources_from_compiler_commit'] is True,
            'paired inner compiler or complete service source identity differs')
    executable = Path(images['hia_service_image'])
    executable_raw = read(executable)
    require(identity(executable_raw) == service['executable'],
            'actual embedded current service image differs before paired pack')
    construction = executable.parent.parent
    admission_raw = read(construction / 'COMPILER_ADMISSION.json')
    admission = json.loads(admission_raw, object_pairs_hook=helper.unique)
    require(identity(admission_raw) == current['admission']
            and admission['schema'] == 'hepta.runtime.current-service-compiler-admission.v1'
            and admission['original_complete_admission_executed'] is True
            and admission['source_bytes_executed_directly'] is True
            and admission['profile'] == identity(profile_raw)
            and admission['compiler'] == profile['compiler']
            and admission['source_identity'] ==
                {'commit': current['commit'], 'tree': current['tree'], 'tracked_status': ''}
            and admission['cold_receipt'] == identity(read(Path(public_build['service_cold_receipt']))),
            'paired current compiler admission changed before pack')
    author_ref = pair['author_receipt']
    author_raw = read(Path(author_ref['path']))
    require(identity(author_raw) == {key: author_ref[key] for key in ('bytes', 'sha256')},
            'paired current inner author receipt changed')
    author = json.loads(author_raw, object_pairs_hook=helper.unique)
    require(author['runtime_source'] == pair['runtime_source']
            and author['hepta_source'] == pair['hepta_source']
            and author['role_count'] == 2
            and author['complete_original_author_inverse_exact'] is True
            and author['all_original_native_role_outputs_byte_exact'] is True,
            'paired original inner source relation differs before pack')
    git = ['/usr/bin/git', '--no-replace-objects', '-C', str(root)]
    runtime_source = {
        'commit': subprocess.check_output(git + ['rev-parse', 'HEAD'], timeout=30).decode().strip(),
        'tree': subprocess.check_output(git + ['rev-parse', 'HEAD^{tree}'], timeout=30).decode().strip()}
    require(runtime_source == pair['runtime_source'], 'paired runtime commit/tree differs before pack')
    source_paths = {role: Path(row['source_path']) for role, row in pair['roles'].items()}
    source_pins = helper.verify_paired_sources(root, source_paths)
    require(source_pins == pair['source_pins'], 'paired physical source tuple changed')
    inner = {}
    for role, row in pair['roles'].items():
        require(row == {**service['images']['bridge-' + role], 'source_path': str(source_paths[role])},
                'paired role is not the actual compiled bridge member: ' + role)
        source_raw = read(source_paths[role])
        manifest_path = Path(row['manifest'])
        manifest_raw = read(manifest_path)
        require(identity(manifest_raw) == row['manifest_pin'],
                'paired actual native manifest changed: ' + role)
        manifest = json.loads(manifest_raw, object_pairs_hook=helper.unique)
        for key in ('source', 'image'):
            name = Path(manifest[key])
            require(not name.is_absolute() and name.name == str(name) and name.name not in ('.', '..'),
                    'paired native member escaped its compile directory')
        compiled_source = read(manifest_path.parent / manifest['source'])
        image_raw = read(manifest_path.parent / manifest['image'])
        require(manifest['schema'] == 'hepta.runtime.native-module.v1'
                and manifest['abi'] == 'hepta.runtime.borrowed-bytes.linux-x86_64.v1'
                and manifest['target'] == 'linux-x86_64'
                and manifest['standalone'] is None and manifest['buffer_profile'] == 'history.v1'
                and compiled_source == source_raw
                and identity(source_raw) == helper.INNER_PINS[role] == row['source_pin']
                and manifest['source_sha256'] == sha(source_raw)
                and manifest['image_sha256'] == sha(image_raw)
                and identity(image_raw) == row['image']
                and manifest['compiler_commit'] == current['commit']
                and manifest['compiler_sha256'] == profile['compiler']['sha256'],
                'paired actual source/image/compiler binding differs: ' + role)
        inner[role] = {'source': row['source_pin'], 'image': row['image'],
                       'manifest': row['manifest_pin']}
    bridge = service['composites']['bridge']
    bridge_raw = read(executable.parent / 'hia-mcp-job-bridge')
    require(identity(bridge_raw) == bridge['executable'],
            'actual composed inner bridge changed before pack')
    cursor = bridge['template']['bytes']
    for role in bridge['roles']:
        row = service['images']['bridge-' + role]
        piece = bridge_raw[cursor:cursor + row['image']['bytes']]
        require(identity(piece) == row['image'], 'actual bridge role extent differs: ' + role)
        cursor += len(piece)
    require(cursor == len(bridge_raw), 'actual complete bridge extent differs')
    composite = service['composites']['service']
    cursor = composite['template']['bytes']
    embedded_bridge = False
    for role in composite['roles']:
        expected = (service['composites'][role]['executable'] if role in ('bridge', 'audit')
                    else service['images']['service-' + role]['image'])
        piece = executable_raw[cursor:cursor + expected['bytes']]
        require(identity(piece) == expected, 'actual service role extent differs: ' + role)
        if role == 'bridge':
            require(piece == bridge_raw, 'paired bridge is not the embedded service bridge')
            embedded_bridge = True
        cursor += len(piece)
    require(embedded_bridge and cursor == len(executable_raw),
            'complete service embedding differs before paired pack')
    outer_rows = [row for row in members if row['name'] == 'jobs_audit']
    require(len(outer_rows) == 1 and outer_rows[0]['source'] == helper.OUTER_SOURCE,
            'selected public outer audit owner differs')
    outer_row, outer_image = checked_member(build, root, 'jobs_audit',
        'jobs_audit_inode_append_intent', 'history.v1', Path(outer_rows[0]['manifest']))
    require(outer_image == images['jobs_audit']
            and all(outer_rows[0][key] == value for key, value in outer_row.items())
            and outer_row['source_sha256'] == helper.OUTER_PIN['sha256'],
            'actual public outer audit image changed before pack')
    return {'schema': 'hepta.runtime.paired-audit-before-pack.v1',
        'runtime_source': runtime_source, 'source_pins': source_pins,
        'inner_compiler_dependency': current, 'outer_compiler_dependency': build.identity,
        'all_three_use_current_compiler': (build.identity['commit'] == current['commit']
            and build.compiler_sha256 == profile['compiler']['sha256']),
        'inner_roles': inner, 'outer_manifest': outer_row['manifest_sha256'],
        'outer_image': {'bytes': outer_row['image_bytes'], 'sha256': outer_row['image_sha256']},
        'inner_author_receipt': identity(author_raw), 'current_compiler_admission': identity(admission_raw),
        'bridge_image': identity(bridge_raw), 'service_image': identity(executable_raw),
        'physical_sources_manifests_and_images_rechecked': True,
        'actual_bridge_roles_verified_inside_service': True,
        'paired_native_execution_qualified': False, 'production_activated': False}


def add_current_compiler_arguments(parser):
    parser.add_argument('--current-public-compiler', action='store_true',
                        help='use the explicitly admitted service compiler for current public members')
    parser.add_argument('--service-compiler-profile', default=SERVICE_COMPILER_PROFILE)
    parser.add_argument('--service-external-sources', default=SERVICE_EXTERNAL_SOURCES)
    parser.add_argument('--service-g3-baseline', type=Path,
                        help='complete original baseline record for the current G3 service compiler')
    parser.add_argument('--service-g3-generations', type=Path,
                        help='complete original G0 through G3 generation record for that same source')
    parser.add_argument('--service-helper-image-profile',
                        help='use independently qualified current images for the eight service helper modules')
    parser.add_argument('--authority-image-profile',
                        help='use the separately qualified current nine-image authority profile')
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):
        parser.add_argument('--expected-' + name)


def current_compiler_from_arguments(args, root, output):
    names = ('expected_runtime_commit', 'expected_runtime_tree',
             'expected_hepta_commit', 'expected_hepta_tree')
    selected = {name: getattr(args, name) for name in names}
    if not args.current_public_compiler:
        if getattr(args, 'authority_image_profile', None) is not None:
            raise ValueError('a current authority image profile requires --current-public-compiler')
        if getattr(args, 'service_helper_image_profile', None) is not None:
            raise ValueError('a current service helper image profile requires --current-public-compiler')
        if any(value is not None for value in selected.values()):
            raise ValueError('explicit compiler tuples require --current-public-compiler')
        return None
    if any(value is None for value in selected.values()):
        raise ValueError('the current public compiler requires exact Runtime and Hepta tuples')
    g3_baseline = getattr(args, 'service_g3_baseline', None)
    g3_generations = getattr(args, 'service_g3_generations', None)
    if (g3_baseline is None) != (g3_generations is None):
        raise ValueError('current public G3 compiler requires both original baseline and generation records')
    g3 = ({} if g3_baseline is None else
          {'g3_baseline': g3_baseline, 'g3_generations': g3_generations})
    from public_current_member_compiler import CurrentPublicCompiler
    output = Path(output).absolute()
    output.mkdir(parents=True, exist_ok=True)
    return CurrentPublicCompiler(root, args.service_hepta, args.service_cold,
        output / 'current-public-compiler', compiler_profile=args.service_compiler_profile,
        **selected, **g3)


def admit_public_compiler(root, compiler, service_hepta, service_cold, service_compiler_profile):
    from public_current_member_compiler import CurrentPublicCompiler
    if type(compiler) is not CurrentPublicCompiler:
        raise ValueError('an admitted CurrentPublicCompiler instance is required')
    compiler._recheck()
    if (compiler.runtime != root or compiler.hepta != service_hepta
            or compiler._core.cold != service_cold
            or compiler._core.profile_path != root / service_compiler_profile):
        raise ValueError('public and service compiler source, cold receipt or named profile differs')
    return compiler


def build_runtime_mcp(hepta: Path, output: Path, *, name='runtime-mcp',
                      source_root: Path = ROOT, manifests: dict | None = None,
                      private_fixture: bool = False, private_pump_fixture: bool = False,
                      private_pump_trace: bool = False,
                      private_publication_trace: bool = False,
                      bellman_port_build: Path,
                      bellman_port_package: Path, bellman_worker_build: Path,
                      service_hepta: Path | None = None, service_cold: Path | None = None,
                      current_compiler=None, service_compiler_profile=SERVICE_COMPILER_PROFILE,
                      service_external_sources=SERVICE_EXTERNAL_SOURCES,
                      service_helper_image_profile=None, authority_image_profile=None,
                      service_g3_baseline=None, service_g3_generations=None) -> Path:
    root = source_root.resolve(strict=True)
    binding = source_check(root)
    if (service_g3_baseline is None) != (service_g3_generations is None):
        raise ValueError('current G3 service requires both original baseline and generation records')
    if private_fixture or private_pump_fixture or private_pump_trace or private_publication_trace:
        if (current_compiler is not None or service_compiler_profile != SERVICE_COMPILER_PROFILE
                or service_external_sources != SERVICE_EXTERNAL_SOURCES
                or service_helper_image_profile is not None or authority_image_profile is not None
                or service_g3_baseline is not None or service_g3_generations is not None):
            raise ValueError('retained fixtures require their complete original compiler profiles')
        return build_retained_fixture(root, output, dict(hepta=hepta, name=name, manifests=manifests,
            private_fixture=private_fixture, private_pump_fixture=private_pump_fixture,
            private_pump_trace=private_pump_trace, private_publication_trace=private_publication_trace,
            bellman_port_build=bellman_port_build, bellman_port_package=bellman_port_package,
            bellman_worker_build=bellman_worker_build))
    if authority_image_profile is not None and current_compiler is None:
        raise ValueError('a current authority image profile requires the current public compiler')
    if service_helper_image_profile is not None and current_compiler is None:
        raise ValueError('a current service helper image profile requires the current public compiler')
    if service_hepta is None or service_cold is None:
        raise ValueError('normal public builds require explicit service_hepta and service_cold inputs')
    service_hepta = Path(service_hepta).resolve(strict=True)
    service_cold = Path(service_cold).resolve(strict=True)
    build = (NativeBuild(hepta, output) if current_compiler is None else
        admit_public_compiler(root, current_compiler, service_hepta, service_cold, service_compiler_profile))
    compiler_bootstrap = build.bootstrap()
    if authority_image_profile is not None:
        from public_current_authority_images import load_profile as load_authority_profile
        load_authority_profile(root, build, authority_image_profile)
    if service_helper_image_profile is not None:
        from public_hia_service_build import load_selected_helper_profile
        load_selected_helper_profile(root, build, service_helper_image_profile)
    folder = output / name
    folder.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    import public_linux_elf_toolchain as elf_toolchain
    with elf_toolchain.construction(root, folder, binding) as linker_evidence:
        members, images, processes = [], {}, []
        for member, source, profile in MEMBERS:
            reused = manifests is not None and member in manifests
            manifest = Path(manifests[member]).resolve(strict=True) if reused else build.compile(
                name + '-' + member.replace('_', '-'), root / 'native' / (source + '.hepta'),
                standalone=None, buffer_profile=profile)
            row, images[member] = checked_member(build, root, member, source, profile, manifest)
            row['fresh_compile'] = not reused
            members.append(row)
        package = bellman_port_package.resolve(strict=True)
        port_build = bellman_port_build.resolve(strict=True)
        worker_build = bellman_worker_build.resolve(strict=True)
        sys.path.insert(0, str(package / 'recipe'))
        from qualify_port import source_evidence
        from port_build_evidence import verify_build as verify_port_build
        port_sources = source_evidence(package, PORT_PACKAGE_SHA256)
        port_evidence = verify_port_build(port_build, package / 'source', worker_build, package / 'worker-source')
        images['bellman_port'] = port_build / 'bellman-port-packed.elf'
        component = json.loads((root / 'native/bellman_port_component.json').read_bytes())
        port_bytes = images['bellman_port'].read_bytes()
        if component['executable'] != {'bytes': len(port_bytes), 'sha256': sha(port_bytes)}:
            raise ValueError('fixed Bellman capability differs')
        authority_admission = None
        if authority_image_profile is None:
            authority_profile = json.loads((root / 'native/caller_owner_export_profile.json').read_bytes())
            authority_names = ['authority','authority_record','authority_kdf','rf_sha','authority_aead','authority_nonce','authority_scope','authority_entropy','authority_loader']
            if len(authority_profile['members']) != 9:
                raise ValueError('fixed authority profile member count differs')
            for expected, authority_name in zip(authority_profile['members'], authority_names, strict=True):
                actual = next(row for row in members if row['name'] == authority_name)
                if any(actual[key] != expected[key] for key in ('source_sha256','image_sha256','image_bytes')):
                    raise ValueError('fixed authority source/image identity differs: ' + authority_name)
        else:
            from public_current_authority_images import admit_members as admit_authority_members
            authority_admission = admit_authority_members(root, build, authority_image_profile, members, images)
        retained_helper = retained_build = None
        if current_compiler is None:
            read_images, read_build = build_prior_public_dependencies(
                root, build, folder, lambda old, native, area: build_prior_catalog_dependencies(
                    old, native, area, read_build_images, verify_public_base), verify_current_catalog)
            images.update(read_images)
            images['catalog'], catalog_build = build_catalog_image(root, build, folder, images['catalog'])
        else:
            from public_retained_dependencies import build_retained_dependencies
            retained_images, retained_helper, retained_build = build_retained_dependencies(root, hepta, output, folder,
                include_service_helper=service_helper_image_profile is None)
            if retained_build['source_binding_sha256'] != binding['manifest_sha256']:
                raise ValueError('retained dependency source binding differs from the current graph')
            images.update(retained_images)
            read_build, catalog_build = retained_build['read'], retained_build['catalog']
        service_g3 = {}
        if service_g3_baseline is not None:
            service_g3 = dict(service_g3_baseline=service_g3_baseline,
                              service_g3_generations=service_g3_generations)
        public_images, public_build = build_public_dependencies(
            root, build, folder, service_hepta=service_hepta, service_cold=service_cold,
            service_compiler_profile=service_compiler_profile, service_external_sources=service_external_sources,
            retained_helper=retained_helper, service_helper_image_profile=service_helper_image_profile,
            **service_g3)
        images.update(public_images)
        host_images, host_build = build_host_processes_dependencies(root, build, folder)
        images.update(host_images)
        observation_images, observation_build = build_observation_dependencies(root, build, folder, images, members)
        images.update(observation_images)
        assembly = adapter_source(root, private_fixture=private_fixture,
                                  private_pump_fixture=private_pump_fixture,
                                  private_pump_trace=private_pump_trace,
                                  private_publication_trace=private_publication_trace)
        write_new(folder / 'combined.S', assembly.encode())

        def execute(out, label, command, timeout):
            before = time.monotonic()
            timed = False
            with (out / (label + '.stdout')).open('xb') as stdout, (out / (label + '.stderr')).open('xb') as stderr:
                try:
                    process = subprocess.run(command, cwd=root, stdout=stdout, stderr=stderr, timeout=timeout)
                    code = process.returncode
                except subprocess.TimeoutExpired:
                    code, timed = None, True
            receipt = {'name': label, 'command': command, 'cwd': str(root),
                       'timeout_seconds': timeout, 'elapsed_seconds': time.monotonic() - before,
                       'exit_code': code, 'timed_out': timed}
            for stream in ('stdout', 'stderr'):
                data = (out / (label + '.' + stream)).read_bytes()
                receipt[stream] = {'bytes': len(data), 'sha256': sha(data)}
            write_new(out / (label + '.process.json'), json_bytes(receipt))
            if code != 0 or timed:
                raise RuntimeError(label + ' failed; full streams were retained')
            return receipt

        processes.append(execute(folder, 'assemble', ['as', '--64', '-o', str(folder / 'bridge.o'), str(folder / 'combined.S')], 60))
        configuration = {symbol: images[member] for symbol, member in zip(CONFIG_SYMBOLS, CONFIG)}
        configuration.update({name: images[name] for name in FENCE})
        configuration.update(text_publication_body=images['publisher_body'],
                             text_publication_codec=images['rf_sha'],
                             text_publication_errno=images['publisher_errno'],
                             publication_worker_pool=images['publisher_worker'])
        configuration.update(jobs_audit_owner=images['jobs_audit'],
                             jobs_audit_namespace=images['jobs_audit_namespace'],
                             jobs_audit_canonical=images['jobs_audit_canonical'],
                             jobs_audit_sha=images['rf_sha'],
                             jobs_audit_errno=images['publisher_errno'],
                             hia_config_digest=images['hia_config_digest'],
                             hia_service_image=images['hia_service_image'])
        extra = {slot: images[member] for slot, member in enumerate(EXTRA) if member is not None}
        extra[57] = images['bellman_port']
        view_images = {member: images[member] for member in VIEW}
        physical = {}
        for slot, image in extra.items():
            physical.setdefault(image, []).append('grow_image_' + str(slot))
        physical.setdefault(images['hia_service_image'], []).append('embedded_hia_service')
        for member, source, profile in MEMBERS:
            physical.setdefault(images[member], []).append('member_' + member)
        if (len(physical) != len(MEMBERS) + 7 or len(MEMBERS) != 166
            or list(physical)[-5:] != [images[name] for name in FENCE]):
            raise ValueError('fixed public graph physical images or fence signal range differ')
        paired_audit = verify_paired_native_build(root, build, images, members, public_build,
                                                 service_compiler_profile=service_compiler_profile)
        physical = extend_observation_physical(physical, images, FENCE, observation_build)
        recheck_observation_dependencies(build, observation_build)
        if authority_image_profile is not None:
            if admit_authority_members(root, build, authority_image_profile, members, images) != authority_admission:
                raise ValueError('current authority physical products changed before public packing')
        selected_pack = pack_observation
        elf, link, packed, steps = selected_pack(folder, build, physical, configuration, extra,
                                        view_images, VIEW, execute, root,
                                        create_images=[images[n] for n in ('lc_spec','lc_read','lc_path','lc_mkdir','lc_write','key','cache')],
                                        body_images=[images[n] for n in ('tb_body','lc_read','key','tb_lock','tb_edit','tb_match','tb_history','tb_atomic','cache','tb_render','tb_unlink','view_error')],
                                        authority_images=[images[n] for n in ('authority','authority_record','authority_kdf','rf_sha','authority_aead','authority_nonce','authority_scope','authority_entropy','authority_loader')],
                                        batch_images=[images[n] for n in ('batch_body','batch_lock','key','tb_history','tb_atomic','cache','lc_read','tb_lock','tb_edit','batch_plan','endpoint','batch_verify','batch_apply','batch_render')],
                                        extract_images=[images[n] for n in ('extract_body','lc_read','key','tb_lock','tb_edit','extract_data','tb_history','tb_atomic','cache','lc_path','lc_mkdir','view_error','endpoint','extract_line_verify')],
                                        observation_build=observation_build)
        processes.extend(steps)
        if authority_image_profile is not None:
            if admit_authority_members(root, build, authority_image_profile, members, images) != authority_admission:
                raise ValueError('current authority physical products changed during public packing')
        if verify_paired_native_build(root, build, images, members, public_build,
                                      service_compiler_profile=service_compiler_profile) != paired_audit:
            raise ValueError('paired physical native construction changed during public packing')
        binary = folder / ('filesystem-fixture.elf' if private_fixture else 'task-pump-fixture.elf' if private_pump_fixture else 'runtime-mcp.elf')
        write_new(binary, elf, 0o500)
        processes.append(execute(folder, 'readelf', ['readelf', '-lW', str(binary)], 30))
        headers = (folder / 'readelf.stdout').read_bytes()
        if b'INTERP' in headers or b'RWE' in headers or b'GNU_STACK' not in headers:
            raise ValueError('public executable segment permissions differ')
        build._recheck()
        if source_check(root) != binding:
            raise ValueError('source closure changed during the actual build')
        for member, source, profile in MEMBERS:
            old = next(row for row in members if row['name'] == member)
            row, _ = checked_member(build, root, member, source, profile, Path(old['manifest']))
            if any(old[key] != value for key, value in row.items()):
                raise ValueError('public member changed during link')
        manifest = folder / 'manifest.json'
        result = {'schema': 'hepta.runtime.public-task-batch-extract-build.v1', 'status': 'PASS',
                  'members': members, 'physical_images': len(physical),
                  'runtime_hia_images': (len(MEMBERS) + 8 + read_build['runtime_hia_image_instances']
                      + catalog_build['additional_runtime_hia_images'] + public_build['runtime_hia_image_instances']
                      + host_build['runtime_hia_image_instances'] + observation_build['runtime_hia_image_instances']),
                  'public_hia_service_dependencies': public_build,
                  'host_processes_dependencies': host_build,
                  'process_observation_dependencies': observation_build,
                  'process_observation_selectors': [42,43], 'process_observation_globals': [142,143],
                  'process_wait_selector': 45, 'process_wait_shared_gateway': 142,
                  'process_wait_source_registered': True, 'process_wait_public_qualified': False,
                  'process_observation_process_image_entries': 57,
                  'process_observation_public_source_registered': True,
                  'process_observation_public_qualified': False,
                  'process_observation_pending_kind': 9, 'process_observation_node_wait_kind': 13,
                  'process_observation_pending_node_span': [4416,4728],
                  'process_observation_process_cell_offset': 28720,
                  'host_processes_public_selector': 44,
                  'host_processes_globals': [126,127,135,136,137,138,139,140,141],
                  'host_processes_gateway_children': [135,11,136,127,138],
                  'host_processes_result_children': [81,10,140,139],
                  'host_processes_pending_edges': [[18,126],[126,127]],
                  'host_processes_public_source_registered': True,
                  'host_processes_public_qualified': False,
                  'host_processes_current_unix_master_qualified': False,
                  'paired_audit_construction': paired_audit,
                  'paired_audit_native_execution_qualified': False,
                  'hia_worker_public_selectors': list(range(23,34)), 'hia_worker_globals': [98,99,100],
                  'service_status_public_selector': 40, 'service_status_globals': list(range(120,126)),
                  'process_list_public_selector': 41, 'process_list_globals': list(range(128,135)),
                  'process_list_gateway_children': [130,11,129],
                  'process_list_pending_edges': [[18,128],[128,129]],
                  'process_list_public_source_registered': True, 'process_list_public_qualified': False,
                  'public_hia_service_source_registered': True, 'public_hia_service_qualified': False,
                  'darwin_service_qualified': False, 'arm64_service_native_qualified': False,
                  'public_io_dependencies': read_build,
                  'public_read_dependencies': read_build['read'],
                  'public_catalog_dependency': catalog_build,
                  'catalog_member_image_retained_inside_composite': True,
                  'packed_capabilities': {'57': {'sources': port_sources, 'build': port_evidence,
                      'package': str(package), 'build_root': str(port_build),
                      'worker_build_root': str(worker_build), 'runtime_hia_images': 8,
                      'elf_bytes': len(port_bytes), 'elf_sha256': sha(port_bytes)}},
                  'task_registry_slot': 58, 'task_registry_operation15_integrated': not private_fixture,
                  'task_event_pump_integrated': not private_fixture, 'task_event_pump_qualified': False,
                  'private_task_pump_fixture': private_pump_fixture,
                  'fixed_journal_fd': 3 if private_pump_fixture else None,
                  'private_task_pump_trace': private_pump_trace,
                  'fixed_host_trace_fd': 4 if private_pump_trace else None,
                  'journal_fd_caller_owned': private_pump_fixture,
                  'ordinary_notification_drops_handler_future': False,
                  'async_eof_policy_owner': None if private_fixture else 58, 'historical_shutdown53_retained': True,
                  **compiler_report(build, compiler_bootstrap),
                  'source_root': str(root), 'build_root': str(output.resolve()), 'manifest_path': str(manifest.resolve()),
                  'elf': binary.name, 'elf_sha256': sha(elf), 'elf_bytes': len(elf),
                  'source_binding': binding, 'boundary_sources': {path: binding['files'][path]['sha256'] for path in [BASE, *(FIXTURE_BOUNDARIES if private_fixture else [TRANSPORT]), *(name for name in BOUNDARIES if not private_fixture or not name.startswith('scripts/runtime_mcp_task_'))]},
                  'assembled_source_sha256': sha(assembly.encode()), 'object_sha256': sha((folder / 'bridge.o').read_bytes()),
                  'link': link, 'pack': packed, 'boundary_processes': processes,
                  'config_table': CONFIG, 'extra_table': EXTRA, 'view_table': VIEW, 'fence_table': FENCE,
                  'private_instance_fixture': private_fixture, 'fixture_sessions': 2 if private_fixture else None,
                  'fixture_pseudo_selectors': [33, 34, 41, 57, 58, 64] if private_fixture else [],
                  'authority_slot': 56, 'authority_context_offset': 432,
                  'extract_private_slots': [59,60,61,62,63],
                  'extract_public_route_registered': True, 'extract_public_route_qualified': False,
                  'extract_context_offset': 456, 'extract_install_offset': 464,
                  'extract_actual_lock_wait_retention': True,
                  'extract_wait_chain_slots': [18,59,61,62,63],
                  'extract_wait_uses_actual_hia_reserved_lease': True,
                  'extract_wait_future_drop_after_transport_close': True,
                  'extract_wait_source_registered_but_qualified': False,
                  'extract_shared_hub_offset': 400, 'extract_body_image_count': 14,
                  'extract_callable_scope_borrow_maximum': 1048672,
                  'extract_local_body_only': True, 'extract_remote_qualified': False,
                  'extract_catalog_policy_qualified': False,
                  'batch_private_slots': [47,48,49,50,51,52],
                  'publication_fixed_descriptors': [64,65,66,67,68],
                  'publication_forget_capability': {'slot': 68, 'parent': 66, 'local': 6, 'scope_output_loan': 96},
                  'publication_callable_context': 'descriptor67+8',
                  'publication_worker_hub_offset': 216,
                  'publication_actual_blocking_pool_limit': 512,
                  'publication_wait_chain_slots': [18,64,66,67],
                  'publication_wait_request_rows': [64,65,66,67,68],
                  'publication_pending_node_span': [1184,1896],
                  'publication_worker_source': 'native/publication_worker.hepta',
                  'publication_worker_source_qualified_independently': True,
                  'publication_public_async_qualified': False,
                  'publication_worker_observer_fd': 6 if private_publication_trace else None,
                  'private_publication_trace': private_publication_trace,
                  'publication_borrow_retained_until_parent_delivery': True,
                  'publication_gateway_caller_qualified': False,
                  'publication_public_route_registered': True,
                  'batch_public_route_registered': True, 'batch_public_route_qualified': False,
                  'batch_gateway_caller_qualified': False, 'batch_callable_scope_borrow_maximum': 1048672,
                  'advertised_catalog_tools': 113,
                  'advertised_catalog_tools_by_presence': {'0':10,'1':113,'3':124,'5':118,'7':129,'9':119,'11':130,'13':125,'15':136},
                  'installed_catalog_query': 15, 'installed_catalog_profile': 136,
                  'original_catalog_declaration_input_count': 136,
                  'candidate_extra_registered_tools': ['batch_edit', 'weight_bellman_plan'],
                  'combined_installed102_task_pump_qualified': False,
                  'authority_fixed_local_members': ['authority','authority_record','authority_kdf','rf_sha','authority_aead','authority_nonce','authority_scope','authority_entropy','authority_loader'],
                  'authority_transport_mode': 'stdio', 'authority_public_http_qualified': False,
                  'authority_projection_from_current_call': True, 'request_audit_integrated': False,
                  'annotation_integrated': False, 'private_descriptor_base': 16384, 'private_engine_bytes': 32768,
                  'filesystem_gateway_slot': 21, 'filesystem_caller_slot': 23, 'filesystem_io_slot': 24,
                  'filesystem_fence_slot': 27, 'native_fence_slot': 28,
                  'view_scope_cache_alias_slots': {'29': 6, '30': 5, '31': 7, '32': 8},
                  'config_span_owner_control_offsets': [1024, 1032],
                  'config_span_footer_from_capacity': 256,
                  'physical_image_members': [next(member for member, image in images.items() if image == path) for path in physical],
                  'binary_write_params_slot': 69, 'binary_call_plan_slot': 70,
                  'binary_owner_private_graph_installed': True, 'public_binary_write_registered': True,
                  'jobs_audit_slot': 82, 'jobs_audit_process_cell_offset': 1224,
                  'jobs_audit_engine_cell_borrow_offset': 488,
                  'jobs_audit_native_syscalls_integrated': True,
                  'binary_write_effects_qualified': False, 'binary_write_audit_qualified': False,
                  'binary_write_lifecycle_qualified': False,
                  'private_slots': 144, 'private_work_high': 28672, 'private_output_high': 28688,
                  'private_high_bitmap_bytes': 16, 'service_process_cell_offset': 28704,
                  'process_list_pending_node_span': [3280,3576],
                  'host_processes_pending_node_span': [4096,4408],
                  'host_processes_process_cell_offset': 28712,
                  'pending_node_capacity': 8192, 'pending_node_guard_bytes': 4096,
                  'host_health_slots': [83,84,85,86,87,88], 'host_health_query': 13,
                  'host_health_pending_node_span': [2272,2584],
                  'host_health_public_route_registered': True, 'host_health_public_route_qualified': False,
                  'weight_profiles_slots': [89,90,91], 'weight_profiles_query': 14,
                  'weight_profiles_public_route_registered': True, 'weight_profiles_public_route_qualified': False,
                  'rea_profiles_slots': [92,93], 'rea_profiles_params_slot': 91, 'rea_profiles_query': 16,
                  'rea_profiles_public_route_registered': True, 'rea_profiles_public_route_qualified': False,
                  'binary_upload_params_slot': 94, 'binary_upload_gateway_slot': 73,
                  'binary_upload_owned_ssh_slot': 74, 'binary_upload_helper_kind': 5,
                  'binary_upload_audit_slot': 82, 'binary_upload_public_selector': 21,
                  'binary_upload_public_route_registered': True, 'binary_upload_public_route_qualified': False,
                  'binary_patch_inode_params_slot': 95, 'binary_patch_inode_gateway_slot': 73,
                  'binary_patch_inode_gateway_image_slot': 96, 'binary_patch_inode_selector_slot': 97,
                  'binary_patch_inode_owned_ssh_slot': 74, 'binary_patch_inode_helper_kind': 6,
                  'binary_patch_inode_audit_slot': 82, 'binary_patch_inode_public_selector': 22,
                  'binary_patch_inode_public_route_registered': True, 'binary_patch_inode_public_route_qualified': False,
                  'deep_json_resource_semantics_qualified': False,
                  'file_info_params_slot': 71, 'binary_read_params_slot': 72,
                  'configured_ssh_target_operation': 10, 'public_read_routes_qualified': False,
                  'shared_session_slot': 6, 'shared_installed_config_owner_slot': 11,
                  'public_frontend_slot': 18, 'protocol_slot': 19,
                  'frontend_transport_fixed_input_limit': 16777216, 'frontend_reply_fixed_byte_limit': None,
                  'json_nesting_depth_policy': 128, 'result_publication_grows': True,
                  'public_configuration_from_stdin': False, 'public_private_instance_selectors': False,
                  'actual_fixture_private_selectors': private_fixture,
                  'implemented_tools': ['batch_edit', 'binary_patch_inode', 'binary_read', 'binary_upload', 'binary_write', 'directory_create', 'directory_move', 'effective_config', 'execution_shadow_admit', 'extract_lines', 'file_info', 'file_move', 'hia_adopt', 'hia_artifact', 'hia_candidate', 'hia_context', 'hia_describe', 'hia_emit', 'hia_evaluate', 'hia_inspect', 'hia_read', 'hia_rollback', 'hia_verify', 'host_health', 'host_list', 'host_processes', 'process_list', 'process_read', 'process_status', 'process_wait', 'rea_static_profiles', 'read_multiple_files', 'service_status', 'text_editor', 'text_file_write', 'view', 'weight_bellman_plan', 'weight_profiles', 'workdir'],
                  'implemented_tools_is_source_registration_only': True,
                  'source_registered_tools': ['batch_edit', 'binary_patch_inode', 'binary_read', 'binary_upload', 'binary_write', 'directory_create', 'directory_move', 'effective_config', 'execution_shadow_admit', 'extract_lines', 'file_info', 'file_move', 'hia_adopt', 'hia_artifact', 'hia_candidate', 'hia_context', 'hia_describe', 'hia_emit', 'hia_evaluate', 'hia_inspect', 'hia_read', 'hia_rollback', 'hia_verify', 'host_health', 'host_list', 'host_processes', 'process_list', 'process_read', 'process_status', 'process_wait', 'rea_static_profiles', 'read_multiple_files', 'service_status', 'text_editor', 'text_file_write', 'view', 'weight_bellman_plan', 'weight_profiles', 'workdir'],
                  'source_registered_route_count': 39,
                  'source_unregistered_route_count': 97,
                  'filesystem_sdk_semantic_qualification': 'NOT_RUN',
                  'runtime_host_semantics': False, 'semantic_qualification': 'NOT_RUN',
                  'public_text_editor_route_registered_in_candidate_source': True,
                  'public_text_editor_route_qualified': False,
                  'target_call_request_projection_integrated': True,
                  'target_canonical49_source_integrated': True,
                  'target_connection_identity_integrated': True,
                  'target_connection_lifecycle_integrated': True,
                  'target_connection_slot': 55,
                  'target_connection_public_semantics_qualified': False,
                  'target_response_owner_integrated': False,
                  'target_text_constructor_integrated': True,
                  'target_text_constructor_slot': 46,
                  'target_text_constructor_source_sha256': '785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58',
                  'target_get_info_integrated': True,
                  'target_get_info_slot': 54,
                  'target_get_info_source_sha256': 'e2c4829a305593938202a5bf00e6411c5f4ba095167ff6a0603882e32fc5c89c',
                  'target_get_info_public_handshake_qualified': False,
                  'target_constructor_public_semantics_qualified': False,
                  'typed_result_publication_uses_raw_owned_mode': True,
                  'target_async_transport_integrated': False,
                  'target_serial_async_rw_framing_integrated': True,
                  'target_eof_shutdown_owner_integrated': True,
                  'target_shutdown_slot': 53,
                  'target_input_line_limit_includes_lf': True,
                  'target_eof_unterminated_tail_discarded': True,
                  'target_serial_transport_semantics_qualified': False,
                  'native_pending_handler_registry_qualified': False,
                  'native_future_cancellation_qualified': False,
                  'native_shutdown_timeout_timing_qualified': False,
                  'catalog_source_qualified_separately': False,
                  'catalog_target_policy_assets_admitted': True,
                  'full_sdk_qualified': False, 'full_136_route_qualified': False,
                  'production_activated': False, 'old_path_removed': False,
                  'private_text_editor_call_slot': 35, 'private_local_create_slot': 36,
                  'private_text_editor_gateway_slot': 37, 'private_text_editor_params_slot': 38,
                  'private_text_editor_local_body_slot': 39, 'private_local_body_callable_slot': 40,
                  'shared_text_history_and_lock_hub': True,
                  'complete_async_text_editor_qualified': False,
                  'scope_cache_input_window_closed': False,
                  'actual_current_session_cache_attachment': True,
                  'cancellation_fence_publication_timing_qualified': False,
                  'process_wide_statx_cache_qualified': False,
                  'elapsed_seconds': time.monotonic() - started,
                  **{flag: False for flag in FALSE_FLAGS}}
        if current_compiler is not None:
            result.update(current_compiler_profile=service_compiler_profile,
                current_service_external_sources=service_external_sources,
                whole_public_graph_current=False, retained_compiler_dependencies=retained_build,
                compiler_owners={
                    'direct_members': build.identity, 'host_processes_helper': build.identity,
                    'hia_service': public_build['embedded_hia_service']['compiler_dependency'],
                    'link_and_pack': build.identity,
                    'bellman_worker_port': retained_build['compiler_dependency'],
                    'retained_io_catalog_service_helper': retained_build['compiler_dependency']})
            if service_helper_image_profile is not None:
                result['current_service_helper_image_profile'] = service_helper_image_profile
                result['compiler_owners']['retained_io_catalog'] = result['compiler_owners'].pop('retained_io_catalog_service_helper')
                result['compiler_owners']['service_status_helper'] = public_build['service_status_helper']['compiler_dependency']
        if authority_image_profile is not None:
            result['current_authority_image_profile'] = authority_image_profile
            result['current_authority_images'] = authority_admission
            result['compiler_owners']['authority'] = build.identity
    result['elf_toolchain'] = {'closure': elf_toolchain.read_file(linker_evidence / 'CLOSED.json')[1],
                               'scope': 'linker-custody-only'}
    write_new(manifest, json_bytes(result))
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--service-hepta', type=Path)
    parser.add_argument('--service-cold', type=Path)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--name', default='runtime-mcp')
    parser.add_argument('--member-manifests-json', type=Path)
    parser.add_argument('--bellman-port-build', type=Path, required=True)
    parser.add_argument('--bellman-port-package', type=Path, required=True)
    parser.add_argument('--bellman-worker-build', type=Path, required=True)
    parser.add_argument('--private-filesystem-fixture', action='store_true')
    parser.add_argument('--private-pump-fixture', action='store_true')
    parser.add_argument('--private-pump-trace', action='store_true')
    parser.add_argument('--private-publication-trace', action='store_true')
    add_current_compiler_arguments(parser)
    args = parser.parse_args()
    if not (args.private_filesystem_fixture or args.private_pump_fixture
            or args.private_pump_trace or args.private_publication_trace):
        if args.service_hepta is None or args.service_cold is None:
            parser.error('normal public builds require --service-hepta and --service-cold')
    reused = json.loads(args.member_manifests_json.read_bytes()) if args.member_manifests_json else None
    current = current_compiler_from_arguments(args, ROOT, args.build)
    print(build_runtime_mcp(args.hepta.resolve(), args.build.resolve(), name=args.name, manifests=reused,
                            private_fixture=args.private_filesystem_fixture,
                            private_pump_fixture=args.private_pump_fixture,
                            private_pump_trace=args.private_pump_trace,
                            private_publication_trace=args.private_publication_trace,
                            bellman_port_build=args.bellman_port_build,
                            bellman_port_package=args.bellman_port_package,
                            bellman_worker_build=args.bellman_worker_build,
                            service_hepta=args.service_hepta, service_cold=args.service_cold,
                            current_compiler=current, service_compiler_profile=args.service_compiler_profile,
                            service_external_sources=args.service_external_sources,
                            service_helper_image_profile=args.service_helper_image_profile,
                            authority_image_profile=args.authority_image_profile,
                            service_g3_baseline=args.service_g3_baseline,
                            service_g3_generations=args.service_g3_generations))
