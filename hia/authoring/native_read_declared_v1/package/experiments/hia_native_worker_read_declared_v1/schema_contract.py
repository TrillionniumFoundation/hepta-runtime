"""Admit the actual a60 source replay for an explicit declared Core schema build.

This is a source predecessor. No a9 image, component receipt or whole-Worker
qualification is accepted through it. The new native profile must still run
all original owners, relations, immutable readbacks and cleanup checks.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import json
from pathlib import Path
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
ROOT = _package_context.current().core_root
SOURCE_REPLAY = _package_context.current().bound_value('schema_contract.py', 'SOURCE_REPLAY')
NAMES = ('agent_schema', 'agent_response_schema')

def load():
    raw = _package_context.capture_mapped_input(ROOT, SOURCE_REPLAY['path'], SOURCE_REPLAY['pin'])
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    current.require(current.canonical(value) == raw and value.get('schema') == 'hepta.hia.declared-native-read-generated-sources.v1' and (value.get('profile') == current.PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('complete_core_source_files') == current.FILES) and (value.get('retained_source_files') == 0) and (value.get('native_target_entries') == 0) and (value.get('native_qualification_inherited') is False) and (set(value.get('schema_partitions', {})) == set(NAMES)) and all((value.get(key) is False for key in current.FALSE_BOUNDARIES)), 'source predecessor is not the exact declared Core replay')
    return value

def schemas():
    value = load()
    result = {}
    for name in NAMES:
        row = value['schema_partitions'][name]
        program = value['request_programs'][name]
        current.require(row['source'] == {key: program[key] for key in ('bytes', 'sha256')} and row['parts'] == 4 and (row['counts']['functions'] == program['functions']) and (row['native_graph_executed'] is False) and (row['original_function_bodies_changed'] is False) and (row['unreachable_functions_removed'] is False), 'source schema partition changed its predecessor relation')
        result[name] = {**row['source'], 'counts': row['counts'], 'workspace_sha256': row['workspace']['sha256'], 'workspace': row['workspace'], 'partition': row['partition']}
    return result
