#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bound selected typed snapshot JSON serialization to existing exact HIA SHA."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys,types
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
SHA_SOURCE='hia/native/public_hia_raw_config_digest_v1.hepta'
SHA_PIN='9693a9e336455993f99fb0018c9ac36320cb4e74c10fa8bad1a3ab8af55bb1ce'
SOURCE_SUPPORT='hia/authoring/public_publication_v1/source_support.py'
JOBS='src/mcp/runtime/jobs.rs'
CONFIG='src/mcp/runtime/config.rs'
CACHE='src/mcp/runtime/jobs_inventory_cache.rs'
LITERALS={'host':'{"host":','null':'null','namespace':',"namespace":','rows':',"rows":[','end':']}','created':'{"created_unix_ms":','mode':',"execution_mode":','isolated':'"isolated"','operator':'"operator"','row_host':',"host":','id':',"id":','launch':',"launch_state":'}
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])
def require(ok,msg):
 if not ok:raise ValueError(msg)
def capture(root,name):
 p=root/name;raw=p.read_bytes();require(p.is_file() and not p.is_symlink() and raw==git(root,'show','HEAD:'+name),'exact input differs '+name);return raw
def block(text,marker):
 a=text.index(marker);open_at=text.index('{',a);depth=0
 for i in range(open_at,len(text)):
  if text[i]=='{':depth+=1
  elif text[i]=='}':
   depth-=1
   if depth==0:return text[a:i+1]
 raise ValueError('bad original body')
def derive(runtime,hepta,pseudo):
 require(git(runtime,'rev-parse','HEAD').decode().strip()==RUNTIME and not git(runtime,'status','--porcelain'),'exact Runtime')
 require(git(hepta,'rev-parse','HEAD').decode().strip()==CORE and not git(hepta,'status','--porcelain'),'exact Core')
 sha=capture(runtime,SHA_SOURCE);require(pin(sha)['sha256']==SHA_PIN,'exact SHA source differs')
 comp=capture(runtime,SHA_SOURCE.replace('.hepta','_composition.json'));j=json.loads(comp);require(j['source']==pin(sha) and j['aliases']=={'entry':'f0','sha_feed':'f1','sha_final':'f2','sha_init':'f5','sha_render':'f3'},'SHA composition identity differs')
 support=capture(runtime,SOURCE_SUPPORT);m=types.ModuleType('inventory_fingerprint_source_support');m.__file__=str(runtime/SOURCE_SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 jobs=capture(runtime,JOBS);config=capture(runtime,CONFIG);cache=capture(runtime,CACHE)
 digest=block(jobs.decode(),'fn inventory_snapshot_digest<T: Serialize>(').encode()
 require(b'struct Binding<\'a, T> {\n\t\thost: Option<&\'a str>,\n\t\tnamespace: &\'a str,\n\t\trows: &\'a [T],\n\t}' in digest and b'serde_json::to_writer(' in digest,'exact original digest schema')
 row=block(jobs.decode(),'struct InventoryRow').encode()
 require(row==b'struct InventoryRow {\n\tcreated_unix_ms: u128,\n\texecution_mode: ExecutionMode,\n\thost: String,\n\tid: String,\n\tlaunch_state: String,\n}', 'exact original row field order')
 mode=block(config.decode(),'pub enum ExecutionMode').encode();require(b'Isolated,' in mode and b'Operator,' in mode,'exact mode values')
 require(b'rows.sort_by(|left, right| left.id.cmp(&right.id));\n\tlet fingerprint = inventory_snapshot_digest(&rows, host, &root.to_string_lossy())?;\n\tlet token = random_token()?;' in cache,'original selected owner hash/token order differs')
 for n in (b'const MAX_INVENTORY_RETAINED_BYTES: usize = 32 * 1024 * 1024;',b'const MIN_INVENTORY_NAME_ENTRY_BYTES: usize = 2;',b'bytes: 128 * 1024 * 1024,'):require(n in jobs,'original source bound differs')
 code=pseudo.decode()
 for name,value in LITERALS.items():code+='\ndef lit_'+name+'(w:mutbuf) -> u64:\n'+''.join('    push(w,'+str(b)+')\n' for b in value.encode())+'    return 0\n'
 roots={'sha_feed':'f1','sha_final':'f2','sha_render':'f3','sha_hex':'f4','sha_init':'f5','sha_compress':'f6','sha_get':'f8','sha_put':'f9'}
 raw,names,proof=m.compile_new(m.tools(hepta),sha,roots,code,{'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'REQUEST':m.WORD('PJSFQ001'),'MAX_ROWS':32*1024*1024//66,'MAX_FRAME':128*1024*1024,'HEADER':64,'ROW':64},'runtime_inventory_snapshot_fingerprint_v1')
 proof.update(schema='hepta.runtime.private-inventory-snapshot-fingerprint.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={JOBS:pin(jobs),CONFIG:pin(config),CACHE:pin(cache),'original_digest':pin(digest),'original_inventory_row':pin(row),'original_execution_mode':pin(mode),'pseudo':pin(pseudo),SHA_SOURCE:pin(sha),'sha_composition':pin(comp),SOURCE_SUPPORT:pin(support)},workspace_bytes=1184,frame_limit=128*1024*1024,max_rows=32*1024*1024//66,scope='streamed canonical SHA256 over previously selected typed InventoryRow, host and exact namespace string; no random token or owner authorization',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),Path(__file__).with_name('fingerprint.pseudo').read_bytes());a.output.mkdir(parents=True,exist_ok=False)
 (a.output/'fingerprint.hepta').write_bytes(raw);(a.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')},'original_digest':proof['source_inputs']['original_digest'],'workspace_bytes':proof['workspace_bytes']},sort_keys=True))
