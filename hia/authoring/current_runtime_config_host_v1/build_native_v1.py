#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build only fixed pure configuration components with development B3.

The retained historical JSON component is a compatibility control. No runtime
process owner, installation, service, selected compiler chain or public route
is included. The ordinary 1 MiB compiler input/output observation stays fixed.
"""
if not __debug__:raise SystemExit('run without -O/-OO')
import argparse,hashlib,json,sys,time
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
BLOB=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
SOURCES={'json':('generated-v1/json.hepta',251971,'a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1'),'host':('generated-v1/host_prefix.hepta',417499,'cdd6bd52eeb635c84041aa494e3e48a8f944a5182c9ec45fe48a942c662aa742'),'projection':('projection-v1/projection.hepta',190600,'e4d1150f273eff7a5f485b041e5d84584070e8559b0e7bda7fcf30bbf273b56d'),'legacy':('baseline/config_json_span_rea.hepta',237850,'ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530')}
HEPTA={'tools/qualify_hia_selfhost.py':'e9ea15318e3df509bfee428c89c3a53ae5d330f6','tools/hia_selfhost_child.py':'3669c64d3262b24cf82ca85fedd6d934876da2da','hepta/hia_agent_assembly.py':'2abf20d39bad748500a1a0fab462761c9cd099c1'}
COMPILER=dict(bytes=646696,sha256='6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3')
def require(ok,message):
 if not ok:raise ValueError(message)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('hepta','source','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();require(sys.flags.isolated and sys.dont_write_bytecode,'use -I -B')
 a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();captured={}
 def read(path):
  path=path.resolve(strict=True);raw=path.read_bytes();require(path not in captured or captured[path]==raw,'capture changed');captured[path]=raw;return raw
 for path,expected in HEPTA.items():require(BLOB(read(a.hepta/path))==expected,'retained compiler input differs '+path)
 require(PIN(read(a.compiler))==COMPILER,'fixed development compiler differs')
 sources={}
 for name,(path,size,sha) in SOURCES.items():
  raw=read(a.source/path);require(PIN(raw)==dict(bytes=size,sha256=sha),'source differs '+name);sources[name]=raw
 read(Path(__file__))
 sys.path.insert(0,str(a.hepta.resolve()))
 from hepta.hia_agent_assembly import assemble_program
 from tools import qualify_hia_selfhost as retained
 require(retained.CAPACITY==1048576 and retained.NATIVE_OBSERVER is None and retained.NATIVE_LINKED_OBSERVER is None and retained._RELEASE_FLAT_OBSERVER.get() is None,'ordinary compiler observation differs')
 report=dict(schema='hepta.runtime.current-config-host.development-build.v1',status='RUNNING',members={},compiler=COMPILER,compiler_path=str(a.compiler),author=PIN(Path(__file__).read_bytes()),compiler_development_only=True,compiler_workspace_bytes=1048576,compiler_output_bytes=1048576,pure_data_components_only=True,component_executed=False,default_route_enabled=False,installed_qualified=False,whole_runtime_qualified=False,complete_transitive_dependency_seal=False,inputs={str(path):PIN(raw) for path,raw in captured.items()})
 def save():(a.output/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 save()
 try:
  for name,raw in sources.items():
   ast=assemble_program(raw).as_dict();fs=ast['functions'];bs=[b for f in fs for b in f['blocks']]
   budget=dict(functions=len(fs),blocks=len(bs),operations=sum(len(b['ops']) for b in bs),max_blocks_per_function=max(len(f['blocks']) for f in fs),max_params_per_block=max(len(b['params']) for b in bs))
   require(budget['functions']<=128 and budget['blocks']<=1536 and budget['operations']<=8192 and budget['max_blocks_per_function']<=256 and budget['max_params_per_block']<=16,'fixed B3 budget exceeded '+name)
   report['members'][name]=dict(source=PIN(raw),source_path=str((a.source/SOURCES[name][0]).resolve()),budget=budget,historical_control=name=='legacy',status='COMPILING');save()
   image,receipt=retained.compile_stage(a.output,name,a.compiler,raw)
   require(receipt['status']=='returned' and receipt['abi_status']==0 and receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded']==[],'development compilation refused '+name)
   image_raw=image.read_bytes();require(receipt['artifact_sha256']==COMPILER['sha256'] and receipt['input_sha256']==PIN(raw)['sha256'] and receipt['produced_sha256']==PIN(image_raw)['sha256'] and receipt['produced_bytes']==len(image_raw),'compiled image receipt differs '+name)
   report['members'][name].update(status='BUILT',image=PIN(image_raw),image_path=str(image),receipt=receipt);save()
   print(json.dumps(dict(compiled=name,source=PIN(raw),image=PIN(image_raw),budget=budget)),flush=True)
  require(all(path.read_bytes()==raw for path,raw in captured.items()),'build inputs changed')
  report.update(status='PASS',captured_inputs_unchanged=True)
 except BaseException as error:
  report.update(status='FAIL',failure=repr(error));raise
 finally:
  report['seconds']=time.monotonic()-start;save()
if __name__=='__main__':main()
