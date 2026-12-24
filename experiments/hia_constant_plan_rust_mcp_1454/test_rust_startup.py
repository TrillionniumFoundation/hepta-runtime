#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Additional actual startup and fatal frame checks on the same Rust executable."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
d=Path(__file__).resolve().parent
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser()
 for k in ('source-root','solver-root','scratch-root','output'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args()
 sidecar=d/'sidecar';worker=d/'worker.py';catalog=d/'catalog.json';manifest=json.loads((d/'manifest.json').read_bytes())
 cmd=[str(sidecar),'--profile','hepta.hia.experimental.agent.constant-divide-rust-mcp-stdio.v1','--python',str(Path(sys.executable).resolve()),
       '--worker',str(worker),'--catalog',str(catalog),'--source-root',str(a.source_root),'--solver-root',str(a.solver_root),'--scratch-root',str(a.scratch_root),
       '--expected-sidecar-sha256',sha(sidecar),'--expected-worker-sha256',sha(worker),'--expected-catalog-sha256',sha(catalog),'--expected-backend-sha256',manifest['backend_sha256']]
 results={}
 def refused(name,args,*,env=None,data=b'',frame=False):
  r=subprocess.run(args,input=data,capture_output=True,timeout=45,env=env)
  assert r.returncode==2 and r.stderr==b'Selected Rust auxiliary MCP startup or transport refused\n',(name,r.returncode,r.stderr,r.stdout)
  if frame:assert json.loads(r.stdout)['error']['code']==-32700
  else:assert not r.stdout
  results[name]={'exit':r.returncode,'stdout_sha256':hashlib.sha256(r.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(r.stderr).hexdigest()}
 def alter(k,value):
  r=cmd.copy();r[r.index('--'+k)+1]=value;return r
 refused('wrong separate profile',alter('profile','ordinary-default'))
 refused('ambient empty owner',cmd,env={**os.environ,'HEPTA_HIA_NATIVE_OWNER_MANIFEST':''})
 refused('wrong source root',alter('source-root',str(d)))
 refused('wrong solver root',alter('solver-root',str(d)))
 refused('wrong Python executable',alter('python',str(d/'worker.py')))
 refused('unterminated frame',cmd,data=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',frame=True)
 assert not list(a.scratch_root.iterdir())
 a.output.write_text(json.dumps({'sidecar_sha256':sha(sidecar),'actual_startup_and_fatal_controls':results,'scratch_empty':True},sort_keys=True,separators=(',',':'))+'\n')
 print('actual Rust startup/fatal controls:',len(results))
if __name__=='__main__':main()
