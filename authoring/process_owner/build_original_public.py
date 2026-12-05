#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe complete original parameter extraction and Result<String,String> SDK envelopes."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,subprocess,time
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'src').mkdir();(out/'tmp').mkdir();began=time.monotonic()
 spec=importlib.util.spec_from_file_location('whole_original_process_params',HERE/'build_original_params.py');base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
 schemas=json.loads((HERE/'schemas.json').read_bytes());sources={}
 for path,pin in schemas['original_sources'].items():
  raw=(r/path).read_bytes();assert SHA(raw)==pin;sources[path]=raw.decode()
 pieces=[base.declaration(sources['src/mcp/runtime/checkpoint.rs'],'CheckpointAction','enum')]
 for method in schemas['methods']:pieces.append(base.declaration(sources[method['source']],method['name']))
 operator=sources['src/mcp/runtime/operator.rs'];start=operator.index('fn default_true() -> bool {');end=operator.index('\n}\n',start)+3;pieces.append(operator[start:end])
 adapter=(HERE/'original_public_result.rs').read_text()
 methods='\n'.join('       '+str(m['id'])+'=>typed_public::<'+m['name']+'>(object),'for m in schemas['methods'])
 assert adapter.count('METHODS')==1;adapter=adapter.replace('METHODS',methods)
 text='use rmcp::schemars;\nuse serde::{Deserialize,Serialize};\nuse std::collections::BTreeMap;\n'+'\n'.join(pieces)+'\n'+adapter
 (out/'src/main.rs').write_text(text)
 pins={}
 for name in ['Cargo.toml','Cargo.lock']:
  raw=(HERE/('oracle_'+name)).read_bytes();(out/name).write_bytes(raw);pins[name]=dict(bytes=len(raw),sha256=SHA(raw))
 cmd=['/home/qq/.cargo/bin/cargo','build','--locked','--offline','--release','--manifest-path',str(out/'Cargo.toml')]
 with(out/'build.stdout').open('wb')as stdout,(out/'build.stderr').open('wb')as stderr:q=subprocess.run(cmd,stdout=stdout,stderr=stderr,env=dict(os.environ,TMPDIR=str(out/'tmp')))
 assert q.returncode==0,str(out/'build.stderr')
 exe=out/'target/release/hia-process-original-params';raw=exe.read_bytes()
 result=dict(schema='hepta.runtime.process-public-original.v1',status='PASS',qualification_only=True,original_sources=schemas['original_sources'],
  whole_original_declarations=[dict(bytes=len(x.encode()),sha256=SHA(x.encode()))for x in pieces],locked_original_cargo=pins,
  source_sha256=SHA(text.encode()),adapter_sha256=SHA((HERE/'original_public_result.rs').read_bytes()),
  executable=str(exe),executable_bytes=len(raw),executable_sha256=SHA(raw),command=cmd,elapsed_seconds=time.monotonic()-began,
  complete_original_sdk=True,policy=['legacy strip_result_type_for_legacy_peer','modern fill_missing_cache_hints'],
  production_python=False,production_rust=False)
 (out/'source-proof.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result),flush=True)
if __name__=='__main__':main()
