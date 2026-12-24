#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected original controller physical root and lock binding verifier."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/config.rs';LOCK='src/mcp/runtime/file_lock.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(root,*a):return subprocess.check_output(['git','-C',str(root),*a])
def capture(root,n):
 p=root/n;raw=p.read_bytes();assert p.is_file() and not p.is_symlink() and raw==git(root,'show','HEAD:'+n);return raw
def block(text,marker):
 a=text.index(marker);start=text.index('{',a);depth=0
 for i in range(start,len(text)):
  if text[i]=='{':depth+=1
  elif text[i]=='}':
   depth-=1
   if depth==0:return text[a:i+1]
 raise ValueError(marker)
def derive(r,h,pseudo):
 assert git(r,'rev-parse','HEAD').strip().decode()==RUNTIME and not git(r,'status','--porcelain')
 assert git(h,'rev-parse','HEAD').strip().decode()==CORE and not git(h,'status','--porcelain')
 inputs={n:capture(r,n) for n in (SOURCE,LOCK,BASE,SUPPORT)}
 src=inputs[SOURCE].decode();claim=block(src,'fn claim_controller_state_dir(').encode();verify=block(src,'fn verify_bound_root(').encode();current=block(src,'pub(super) fn inventory_owner_is_current(').encode();validate=block(src,'fn validate_controller_state_root(').encode()
 for z in (b'self.process_id != std::process::id()',b'!held.is_dir()',b'!named.is_dir()',b'identity(&held) != identity(&named)',b'held.nlink() != 1',b'named.nlink() != 1',b'held.uid() != unsafe { libc::geteuid() }',b'held.mode() & 0o077 != 0'):assert z in verify
 assert b'metadata.mode() & 0o7777 != 0o700' in validate and b'CONTROLLER_OWNER' in current and b'RUNTIME_CONFIG' in current
 assert b'open("controller.owner.lock", false)?' in claim and b'open("controller.lock", true)?' in claim
 support=inputs[SUPPORT];m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'REQUEST':m.WORD('PJCOQ001'),'RESULT':m.WORD('PJCOR001')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[BASE],{},pseudo.decode(),c,'runtime_inventory_controller_physical_binding_v1')
 proof.update(schema='hepta.runtime.private-controller-physical-binding.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'claim':pin(claim),'verify_bound_root':pin(verify),'inventory_owner_is_current':pin(current),'validate_root':pin(validate),'pseudo':pin(pseudo)},scope='selected actual claimed private controller owner + legacy lock held/named physical identity and same process/root mode; original installed runtime configuration/OnceLock authority separate',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('owner.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'owner.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
