# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen non-model qualification of routing, CAS and native state proposals."""
import ast
import builtins
import json
import os
from pathlib import Path
import platform
import resource
import signal
import sys

ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path[:0]=[str(ROOT),str(ROOT/'dependencies'),str(ROOT/'compiler_4c1b7b87')]

from snapshot_contract import need,pin
from qualification_support import Evidence


def check_sources():
    freeze=json.loads((ROOT/'SOURCE_FREEZE.json').read_bytes())
    for name,expected in freeze['files'].items():
        path=ROOT/name
        need(not path.is_symlink() and pin(path.read_bytes())==expected,'frozen source differs: '+name)
        if name.endswith('.py'):ast.parse(path.read_bytes(),filename=name)
    closure=json.loads((ROOT/'RUNTIME_CLOSURE.json').read_bytes())
    folder=ROOT/'compiler_4c1b7b87'
    need(sorted(p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()
                and '__pycache__' not in p.parts)==sorted(closure['files']), 'compiler closure file set differs')
    for name,expected in closure['files'].items():
        path=folder/name
        need(not path.is_symlink() and pin(path.read_bytes())==expected,'original compiler differs: '+name)
    return freeze,closure['files']


def main():
    assert __debug__
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU,(119,120))
    resource.setrlimit(resource.RLIMIT_AS,(1536*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    def timeout(signum,frame):raise TimeoutError('TYPED_GENERATION_FROZEN_DEADLINE')
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGXCPU,timeout)
    signal.alarm(149)
    # This exact isolated qualification has no model task. Reject accidental
    # Torch imports instead of silently relying on the absence of a CUDA device.
    original_import=builtins.__import__
    def no_torch(name,*args,**kwargs):
        if name=='torch' or name.startswith('torch.'):
            raise AssertionError('TORCH_OUTSIDE_FROZEN_QUALIFICATION')
        return original_import(name,*args,**kwargs)
    builtins.__import__=no_torch
    evidence=Evidence(ROOT/'run',{'schema':'hepta.weight-generation-qualification.v1',
        'request_key':'wsp-weight-generation-20261225-7b12-v2',
        'formal_native_calls':[0,0],'formal_VM_calls':[0,0],
        'owned_native_calls_bounds':[0,0],'new_model_calls':0,'new_Torch_imports':0,
        'model_publications':0,'production_changes':0,'Rust_Runtime_build_executed':False,
        'installed_MCP_qualified':False,'actual_ROCm_generation_adapter_executed':False})
    try:
        with evidence.phase('SOURCE_AND_SHAPE_PREFLIGHT',{'native_calls':[0,0],'VM_calls':[0,0]}):
            freeze,compiler_files=check_sources()
            need(sys.platform=='linux' and platform.machine()=='x86_64','explicit Linux x86_64 qualification required')
            need(len(os.sched_getaffinity(0))==1,'one inherited CPU affinity required')
            for key in list(os.environ):
                if key.startswith('HEPTA_'):del os.environ[key]
            from hepta.hia_agent_contract import validate,WORKLOAD_SCHEMA
            workload=json.loads((ROOT/'WORKLOAD.json').read_bytes())
            validate(workload,WORKLOAD_SCHEMA,'workload')
            need(len(workload['cases'])==226 and (ROOT/'WORKLOAD.json').stat().st_size<=8*1024**2,
                 'complete path artifact/workload bounds')
            evidence.check('all_frozen_sources_and_workload_shape',True,
                {'compiler_files':len(compiler_files),'input_cases':226,
                 'inline_HIA_bytes':(ROOT/'generation.hia').stat().st_size,
                 'workload_path_bytes':(ROOT/'WORKLOAD.json').stat().st_size})
        with evidence.phase('REAL_DISPATCHER_FIXTURE_QUALIFICATION',{'native_calls':[0,0],'model_calls':[0,0]}):
            from qualify_worker import run,cas_fixtures
            routing=run(evidence.root/'worker_fixture',evidence)
            evidence.artifact('WORKER_ROUTING_FIXTURE_RESULT.json',routing)
            cas=cas_fixtures(evidence.root,evidence)
            evidence.artifact('JOURNAL_CAS_METADATA_FIXTURE_RESULT.json',cas)
        with evidence.phase('HIA_SOURCE_AND_CODE_ADMISSION',{'native_calls':[0,0],'VM_calls':[0,0]}):
            # Native evaluator writes its own durable phase before dispatch.
            # The outer phase is ended before native work so nested phase state
            # cannot hide the true unfinished native range.
            from qualify_native import run as native_run
            protocol_pin=pin((ROOT/'PROTOCOL.json').read_bytes())
            from owned_patch_bridge import digest
            implementation_sha256=digest(freeze['files'])
        result=native_run(ROOT,compiler_files,protocol_pin,implementation_sha256,evidence)
        evidence.artifact('NATIVE_CONTROL_RESULT.json',result)
        need('torch' not in sys.modules,'Torch must never be imported')
        evidence.state['completed']=True
    except BaseException as error:
        evidence.state['failure_type']=type(error).__name__
        evidence.state['completed']=False
        # Preserve a local traceback privately; public summaries contain type
        # and original stage identity rather than arbitrary exception content.
        import traceback
        try:evidence.artifact('FAILURE.private.txt',traceback.format_exc().encode())
        except BaseException:evidence.state['failure_persistence_missing']=True
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGXCPU,signal.SIG_IGN)
        evidence.finish()
        builtins.__import__=original_import
    print(json.dumps({'completed':evidence.state['completed'],
        'formal_native_calls':evidence.state['formal_native_calls'],
        'formal_VM_calls':evidence.state['formal_VM_calls'],
        'owned_native_calls_bounds':evidence.state['owned_native_calls_bounds'],
        'new_model_calls':0,'new_Torch_imports':0,'installed_MCP_qualified':False}),flush=True)
    return 0 if evidence.state['completed'] else 1


if __name__=='__main__':raise SystemExit(main())
