# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Readmit a retained cold B3 for development component compilation."""
import hashlib
import json
from pathlib import Path
PIN = lambda raw: {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(value,message):
    if not value:raise ValueError(message)

def admit_cold(read,producer,compiler,artifact_map=None):
    restored={}
    consumed=set()
    if artifact_map is not None:
        require(artifact_map['schema']=='hepta.runtime.retained-cold-artifact-copy.v1'
                and artifact_map['original_process_or_inode_custody_restored'] is False
                and artifact_map['new_cold_replay_performed'] is False,
                'artifact-copy provenance domain differs')
        for entry in artifact_map['artifacts']:
            original=entry['original_path']
            require(original not in restored and Path(original).is_absolute()
                    and Path(entry['restored_path']).is_absolute(), 'artifact map path differs')
            restored[original]=entry
        require(len(restored)==4,'exact nested qualification and B1/B2/B3 copies required')
    def retained_read(original):
        if artifact_map is None:
            return read(original)
        require(original in restored,'unmapped original artifact')
        entry=restored[original]
        raw=read(entry['restored_path'])
        require(PIN(raw)==entry['identity'],'restored artifact bytes differ')
        consumed.add(original)
        return raw
    require(producer['schema']=='hepta.hia.selfhost-cold-replay.v1'
            and producer['status']=='COLD_SELFHOST_REPLAY_PASS' and producer['returncode']==0
            and producer['cleanup_wall_limit_seconds']==3
            and producer['qualification_wall_limit_seconds']==180
            and producer['checks'] and all(v is True for v in producer['checks'].values()),
            'retained cold producer was not complete at original budgets')
    process=producer['process_owner']
    require(process['returncode']==0 and process['timed_out'] is False
            and process['cleanup']['complete'] is True
            and process['cleanup']['observed_echild'] is True,'retained process owner incomplete')
    nested_raw=retained_read(producer['nested_report'])
    require(PIN(nested_raw)['sha256']==producer['nested_report_sha256'],'nested qualification changed')
    nested=json.loads(nested_raw)
    require(nested['schema']=='hepta.hia.selfhost-qualification.v6'
            and nested['status']=='SELF_HOSTED_FIXED_CORE_PASS'
            and nested['checks'] and all(v is True for v in nested['checks'].values()),
            'retained original qualification incomplete')
    generations=nested['generations']
    require(len(generations)==3,'cold B1/B2/B3 custody missing')
    prior=producer['seed_sha256']
    for index,stage in enumerate(generations,1):
        require(stage['case']=='B'+str(index)
                and stage['input_sha256']==nested['source_sha256']
                and stage['input_bytes']==nested['source_bytes'],'generation source differs')
        require(stage['status']=='returned' and type(stage['abi_status']) is int
                and stage['abi_status']==0 and stage['source_unchanged'] is True
                and stage['forbidden_compiler_modules_loaded']==[]
                and stage['artifact_sha256']==prior,'retained compiler custody refused')
        require(PIN(retained_read(stage['produced_image']))=={'bytes':stage['produced_bytes'],
                'sha256':stage['produced_sha256']},'compiler image changed')
        require(stage['limits']['cpu_seconds']==10 and stage['limits']['output_capacity']==1048576
                and stage['limits']['workspace_bytes']==1048576,'original compiler limits changed')
        prior=stage['produced_sha256']
    hashes=[stage['produced_sha256'] for stage in generations]
    require(hashes==producer['generation_sha256'] and len(set(hashes))==1,
            'cold B1/B2/B3 fixed point changed')
    third=generations[-1]
    require(PIN(read(compiler))=={'bytes':third['produced_bytes'],
            'sha256':third['produced_sha256']},'selected cold B3 differs')
    require(artifact_map is None or consumed==set(restored),'unused artifact map entry')
    return {'mode':'retained-cold-B3-artifact-copy-development-component' if artifact_map is not None else 'retained-cold-B3-development-component',
            'restored_artifacts':list(restored.values()),
            'nested_qualification':PIN(nested_raw),'original_checks':len(nested['checks']),
            'final_generation':third,'new_cold_replay_performed':False,
            'original_process_or_inode_custody_restored':False}
