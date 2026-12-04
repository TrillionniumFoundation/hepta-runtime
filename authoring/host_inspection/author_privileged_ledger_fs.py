#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author actual privileged ledger read/publication with fixed syscall effects."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
TEXT={
1:'privileged ledger directory must not be a symlink or non-directory',
2:'privileged ledger directory must be owner-private',
3:'privileged ledger record is not a regular file: ',
4:'invalid or oversized privileged ledger record',
5:'oversized privileged ledger record: ',
6:'privileged ledger record exceeds maximum size',
7:'failed to write whole buffer',
8:'cannot inspect ',
10:'privileged-actions',11:'.json',12:'.tmp',13:': '}
def module(p,n):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 s=module(r/'authoring/public_publication_v1/source_support.py','host_ledger_fs_support')
 original=(r/'src/mcp/runtime/privileged_ledger.rs').read_bytes();assert sha256(original).hexdigest()=='fe532a329ac12c12fcebcf89326dd24cc6a1e1fe168e397b1f955d76d4132300'
 for i in [1,2,3,4,5,6,8]:assert TEXT[i].rstrip()in original.decode()
 retained=(r/'native/host_remote_diagnostic.hepta').read_bytes();assert sha256(retained).hexdigest()=='f13962eb430ee215c6c71a3f5377459c96fc966af67e0a387ea7d5f7c34a1b0f'
 prior=json.loads((r/'native/host_remote_diagnostic_composition.json').read_bytes())
 aliases=prior['aliases'];pseudo=(r/'authoring/host_inspection/privileged_ledger_fs.pseudo').read_text()
 pseudo+='\ndef literal(w:mutbuf,at:u64,kind:u64) -> u64:\n'
 for i,value in TEXT.items():
  raw=value.encode();pseudo+='    if kind=='+str(i)+':\n'
  for at in range(0,len(raw),8):
   part=raw[at:at+8]
   if len(part)==8:pseudo+='        put(w,at+'+str(at)+','+str(int.from_bytes(part,'little'))+')\n'
   else:
    for j,c in enumerate(part):pseudo+='        store(w,at+'+str(at+j)+','+str(c)+')\n'
  pseudo+='        return at+'+str(len(raw))+'\n'
 pseudo+='    return at\n'
 constants={k:s.WORD(v)for k,v in {'REQUEST':'HPLFQ001','RESPONSE':'HPLFR001','STATE':'HPLFW001','ACTION':'HJAUA001','ERR_REQUEST':'HMDERQ01','ERR_RESPONSE':'HMDERR01'}.items()}
 constants.update(INVALID=0xffffffff,SHORT=0xfffffffe,EFFECT=0xfffffff0,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee)
 raw,names,proof=s.compile_new(s.tools(a.hepta),retained,{'read64':aliases['load'],'put':aliases['put'],'lossy':aliases['lossy']},pseudo,constants,'runtime_host_privileged_ledger_fs_v1')
 proof.update(schema='hepta.runtime.host-privileged-ledger-fs.author.v1',aliases=names,constants=constants,original_source=s.identity(original),retained_lossy_source=s.identity(retained),canonical_installed_absolute_state_path_required=True,record_bytes_from_typed_policy_required=True,raw_record_decoder_separate=True,full_native_shard_and_public_host_qualified=False,mechanical_old_effects_1_through_22_unchanged=True,new_effect_23='rename two checked workspace pathname spans',author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()))
 (out/'host_privileged_ledger_fs.hepta').write_bytes(raw);(out/'host_privileged_ledger_fs_composition.json').write_bytes(s.ENCODE(proof));(out/'complete.pseudo').write_text(pseudo)
 print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
