#!/usr/bin/env python3
"""Exact original metadata stamp framing and observed descriptor admission."""
import hashlib,json,subprocess,sys,types,argparse
from pathlib import Path
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
SHA_SOURCE='hia/native/public_hia_raw_config_digest_v1.hepta'
SUPPORT='hia/authoring/public_publication_v1/source_support.py'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs'
PROGRESS='src/mcp/runtime/jobs_inventory_progress.rs'
JOBS='src/mcp/runtime/jobs.rs'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def capture(r,n):
 raw=(r/n).read_bytes();assert raw==git(r,'show','HEAD:'+n) and not (r/n).is_symlink();return raw
def block(text,marker):
 a=text.index(marker);start=text.index('{',a);depth=0
 for i in range(start,len(text)):
  if text[i]=='{':depth+=1
  elif text[i]=='}':
   depth-=1
   if depth==0:return text[a:i+1]
 raise ValueError(marker)
def derive(r,h,pseudo):
 assert git(r,'rev-parse','HEAD').decode().strip()==RUNTIME and not git(r,'status','--porcelain')
 assert git(h,'rev-parse','HEAD').decode().strip()==CORE and not git(h,'status','--porcelain')
 src=capture(r,SOURCE);pr=capture(r,PROGRESS);jobs=capture(r,JOBS)
 sha=capture(r,SHA_SOURCE);assert pin(sha)['sha256']=='9693a9e336455993f99fb0018c9ac36320cb4e74c10fa8bad1a3ab8af55bb1ce'
 support=capture(r,SUPPORT);m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 assert b'type Stamp = (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64);' in src
 digest=block(src.decode(),'fn stamp_digest(').encode()
 assert b'digest.update(b"hepta-inventory-stat-v1\\0");' in digest
 for i in range(10):assert ('digest.update(value.'+str(i)+'.to_le_bytes());').encode() in digest
 for n in ('!before.is_file()','before.uid() != unsafe { libc::geteuid() }','before.mode() & 0o7777 != 0o600','before.nlink() != 1','before.len() == 0','before.len() > limits.record_bytes','raw.len() as u64 != before.5 || before != stamp(&file.metadata()?)','stamp_digest(named_stamp(&self.directories.jobs, name)?) != record.stamp'):assert n.encode() in pr
 assert b'record_bytes: 4 * 1024 * 1024 + 64 * 1024,' in jobs
 code=pseudo.decode()+'\ndef domain(w:mutbuf) -> u64:\n'+''.join('    push(w,'+str(b)+')\n' for b in b'hepta-inventory-stat-v1\0')+'    return 0\n'
 roots={'sha_feed':'f1','sha_final':'f2','sha_render':'f3','sha_init':'f5','sha_compress':'f6','sha_get':'f8','sha_put':'f9'}
 raw,names,proof=m.compile_new(m.tools(h),sha,roots,code,{'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'REQUEST':m.WORD('PJSDQ001'),'INODE':0xfffffffb,'CHANGED':0xfffffffa,'NAMED_CHANGED':0xfffffff9},'runtime_inventory_source_descriptor_v1')
 proof.update(schema='hepta.runtime.private-inventory-source-descriptor.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={SOURCE:pin(src),PROGRESS:pin(pr),JOBS:pin(jobs),SHA_SOURCE:pin(sha),SUPPORT:pin(support),'original_stamp_digest':pin(digest),'pseudo':pin(pseudo)},workspace_bytes=1184,scope='actual externally observed before/post/final named 72B stamps, raw length and uid; no physical open/capture ownership here',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(),a.hepta.resolve(),Path(__file__).with_name('descriptor.pseudo').read_bytes());a.output.mkdir(exist_ok=True)
 (a.output/'descriptor.hepta').write_bytes(raw);(a.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{x:proof[x] for x in ('functions','blocks','operations')}}))
