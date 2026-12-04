#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the descriptor-relative HIA JobRecord read owner.

Directory authority, registry exclusion, host admission and public dispatch
belong to the caller. This owner retains the exact original reader checks and
delegates decoding to the unchanged complete HIA JobRecord component.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def original_fragments(jobs, config):
    left=b'macro_rules! job_record_reader {'
    right=b'job_record_reader!(read_record_at_into, JobRecord);'
    if jobs.count(left)!=1 or jobs.count(right)!=1:
        raise ValueError('original reader boundary changed')
    reader=jobs[jobs.index(left):jobs.index(right)]
    left=b'pub fn valid_name(value: &str) -> bool {'
    right=b'const DEFAULT_DANGEROUS:'
    if config.count(left)!=1 or config.count(right)!=1:
        raise ValueError('original identity boundary changed')
    valid=config[config.index(left):config.index(right)]
    expected={'reader':{"bytes":2833,"sha256":"ca949952bf1dc982ce14c5c80195c5cbffb0f81de782745b675de994ad8c4162"},
              'valid_name':{"bytes":191,"sha256":"e764b63b0f7e0df7daaffe0fe513fcd4456507dead215b77d6fb88d1d82d1fb5"}}
    for name,raw in [('reader',reader),('valid_name',valid)]:
        if identity(raw)!=expected[name]:
            raise ValueError('complete original '+name+' changed')
    return {'reader':reader,'valid_name':valid}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    root=args.runtime.resolve(strict=True)
    here=Path(__file__).resolve().parent
    inputs=[root/'src/mcp/runtime/jobs.rs',root/'src/mcp/runtime/config.rs',
            root/'authoring/public_publication_v1/source_support.py',
            root/'native/process_params.hepta',root/'native/process_params_composition.json',
            root/'native/process_record.hepta',root/'native/process_record_composition.json',
            here/'job_record_reader.pseudo',Path(__file__).resolve()]
    before={p:p.read_bytes() for p in inputs}
    fragments=original_fragments(before[inputs[0]],before[inputs[1]])
    if identity(before[inputs[2]])!={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}:
        raise ValueError('authoring support changed')
    if identity(before[inputs[5]])!={'bytes':269394,'sha256':'b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b'}:
        raise ValueError('complete original HIA JobRecord decoder changed')
    spec=importlib.util.spec_from_file_location('job_record_reader_source_support',inputs[2])
    support=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    source=before[inputs[3]]
    comp=json.loads(before[inputs[4]])
    if identity(source)!=comp['source']:
        raise ValueError('complete original scalar source changed')
    roots={name:comp['aliases'][name] for name in ('load','put')}
    constants={'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'PENDING':0xfffffff0,
        **{name:0xffffff00+number for number,name in enumerate(
            ['UNSAFE_TYPE','INVALID_OPENED','UNSAFE_OWNER','OVERSIZED','CHANGED',
             'DECODE','IDENTITY','OS_ERROR','INVALID_ARENA','INVALID_ACTION'],1)},
        **{name:int.from_bytes(raw,'little') for name,raw in {
            'REQUEST':b'HPJRRQ01','STATE':b'HPJRST01','ACTION':b'HPJRAC01',
            'RECORD_REQUEST':b'HPRJRQ01','RECORD_ARENA':b'HPRJRA01',
            'JSON_SUFFIX':b'.json'}.items()}}
    raw,aliases,proof=support.compile_new(api,source,roots,before[inputs[7]].decode(),
        constants,'runtime_process_job_record_reader_v1')
    proof.update(schema='hepta.runtime.process-job-record-reader.v1',aliases=aliases,
        original_reader_fragments={n:identity(b) for n,b in fragments.items()},
        input_files={str(p.relative_to(root)):identity(b) for p,b in before.items()},
        constants=constants,action_record={'offset':256,'bytes':96},
        retained_request={'offset':1024,'maximum_bytes':160},
        stat_buffers=[2048,2208,2368,2528],raw_record_offset=4136,
        original_raw_limit=4194304,child_input_offset=4096,
        child_output_offset=8388608,child_output_capacity=134217728,
        child_workspace_capacity=268435456,owner_workspace_minimum=142606336,
        exact_stat_fields=['dev','ino','mode','uid','nlink','len','mtime','mtime_nsec','ctime','ctime_nsec'],
        original_open_flags=657408,original_read_eintr_retry=True,
        close_once_errors_ignored_as_original_file_drop=True,
        standalone_directory_binding_is_fixture=True,
        directory_authority_required=True,registry_exclusion_required=True,
        actual_descriptor_effects_qualified=False,public_route_qualified=False,
        native_compiled=False,native_executed=False)
    if any(p.read_bytes()!=b for p,b in before.items()):
        raise ValueError('author input changed')
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    (args.output/'process_job_record_reader.hepta').write_bytes(raw)
    (args.output/'process_job_record_reader_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key:proof[key] for key in ('source','functions','blocks','operations','public_route_qualified')},sort_keys=True))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
