"""Bound public original sources for the two-parent QVI repair experiment.

This module performs no forward or optimization. The old private feature and
per-sample archives are not scientific inputs and are never sent to Colab.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import sys

HERE=Path(__file__).resolve().parent


def sha(body):
    return hashlib.sha256(body).hexdigest()


def require(condition,message):
    if not condition:
        raise ValueError(message)


def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec)
    sys.modules[name]=result
    spec.loader.exec_module(result)
    return result


def load_inputs(protocol,source_cache):
    source_cache=Path(source_cache).resolve(strict=True)
    require(source_cache.is_dir(),'Existing bound public source cache required')
    old_raw=(HERE/'vendor/OLD_PROTOCOL_FROZEN.json').read_bytes()
    require(sha(old_raw)==protocol['old_protocol_sha256'],'Original input protocol differs')
    old=json.loads(old_raw)
    # Transport obtains these anonymously from already public immutable URLs.
    # Requiring all matching cache files before invoking the original loader
    # makes that loader's conditional download branch unreachable here.
    for item in old['source_bindings']:
        path=source_cache/item['path']
        require(path.is_file() and not path.is_symlink(),'Missing regular source input: '+item['path'])
        require(path.resolve().is_relative_to(source_cache),'Source leaves fixed cache')
        body=path.read_bytes()
        require(len(body)==item['bytes'] and sha(body)==item['sha256'],'Source input identity differs: '+item['path'])
    qio=module(HERE/'vendor/qvi_io.py','_wsp31_bound_qvi_io')
    inputs=qio.prepare_inputs(old,source_cache)
    require(list(inputs['parents'])==protocol['parents'],'Fixed parent order differs')
    for name,spec in protocol['parent_artifacts'].items():
        body=inputs['parents'][name]['bytes']
        require(len(body)==spec['bytes'] and sha(body)==spec['sha256'],'Parent identity differs: '+name)
    require(protocol['private_old_archive_is_scientific_input'] is False,'Private history is not an input')
    inputs['qio']=qio
    inputs['binding_summary']=dict(
        parent_artifacts=protocol['parent_artifacts'],
        original_data_sha256=inputs['audit']['data_sha256'],
        original_split_sha256=inputs['audit']['split_sha256'],
        fit_rows=5999,development_rows=1495,
        source_files_verified=len(old['source_bindings']),
        science_entry_source_downloads=0,old_private_archives_read=0,
        official_test_arrays_deserialized=0,official_test_rows_scored=0,
        full_forward_baselines_recomputed=True,
        public_original_sources_only=True)
    return inputs
