#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Authorize only a typed projection before original inventory fingerprint creation."""
from pathlib import Path
import argparse,hashlib,json,sys,types,subprocess

RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
RENDER='native/process_list_page_render_v1.hepta'
RENDER_PIN='3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc'
ORIGINAL='src/mcp/runtime/jobs_inventory_cache.rs'
LIMITS='src/mcp/runtime/jobs.rs'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(raw):return {'bytes':len(raw),'sha256':sha(raw)}
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])
def captured(root,path):
 p=root/path;raw=p.read_bytes();assert p.is_file() and not p.is_symlink() and raw==git(root,'show','HEAD:'+path),path;return raw
def derive(runtime,hepta,pseudo):
 assert git(runtime,'rev-parse','HEAD').decode().strip()==RUNTIME
 assert git(hepta,'rev-parse','HEAD').decode().strip()==CORE
 assert not git(runtime,'status','--porcelain') and not git(hepta,'status','--porcelain')
 hia=runtime/'hia'
 source=captured(runtime,'hia/'+RENDER);assert sha(source)==RENDER_PIN
 composition=captured(runtime,'hia/'+RENDER.replace('.hepta','_composition.json'))
 prior=json.loads(composition);assert prior['source']==pin(source) and prior['aliases']['compare']=='f3'
 helper_path='hia/authoring/public_publication_v1/source_support.py'
 helper=captured(runtime,helper_path);mod=types.ModuleType('inventory_projection_source_helper');mod.__file__=str(runtime/helper_path);exec(compile(helper,mod.__file__,'exec',dont_inherit=True),mod.__dict__)
 original=captured(runtime,ORIGINAL)
 # Exact complete three statements only; the following digest, random token and snapshot owner are not imported.
 start=original.index(b'\trows.retain(|row| host.is_none_or(|host| row.host == host));',original.index(b'fn snapshot_from_rows('))
 end=original.index(b'\n\tlet fingerprint =',start)
 section=original[start:end]
 required=b'\trows.retain(|row| host.is_none_or(|host| row.host == host));\n\tif rows\n\t\t.iter()\n\t\t.any(|row| row.created_unix_ms > u128::from(u64::MAX))\n\t{\n\t\tbail!("durable inventory selected timestamp exceeds the JSON response range");\n\t}\n\trows.sort_by(|left, right| left.id.cmp(&right.id));'
 assert section==required
 limits=captured(runtime,LIMITS)
 for needle in (b'const MAX_INVENTORY_RETAINED_BYTES: usize = 32 * 1024 * 1024;',b'const MIN_INVENTORY_NAME_ENTRY_BYTES: usize = 2;',b'records: MAX_INVENTORY_RETAINED_BYTES / (64 + MIN_INVENTORY_NAME_ENTRY_BYTES),'):assert limits.count(needle)==1
 max_rows=32*1024*1024//66
 raw,aliases,proof=mod.compile_new(mod.tools(hepta),source,{name:prior['aliases'][name] for name in ('compare','load','put')},pseudo.decode(),{'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'REQUEST':mod.WORD('PJPSQ001'),'RESPONSE':mod.WORD('PJPSR001'),'HEADER':48,'ROW':48,'MAX_ROWS':max_rows},'runtime_process_list_page_projection_v1')
 proof.update(schema='hepta.runtime.process-list-page-projection.v1',runtime=RUNTIME,core=CORE,aliases=aliases,source_inputs={ORIGINAL:pin(original),LIMITS:pin(limits),'original_projection_statements':pin(section),'pseudo':pin(pseudo),'source_support':pin(helper),'renderer_source':pin(source),'renderer_composition':pin(composition)},max_rows=max_rows,scope='typed host filter, selected u128 range admission and stable UTF-8 identity permutation before original digest/token/owner',ordinary_route_registered=False,owner_fence_qualified=False,production_activated=False)
 return raw,proof,section
def main():
 a=argparse.ArgumentParser();a.add_argument('--runtime',type=Path,required=True);a.add_argument('--hepta',type=Path,required=True);a.add_argument('--output',type=Path,required=True);x=a.parse_args()
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 raw,proof,section=derive(x.runtime.resolve(strict=True),x.hepta.resolve(strict=True),Path(__file__).with_name('project.pseudo').read_bytes())
 out=x.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'projection.hepta').write_bytes(raw);(out/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');(out/'original_projection.rs').write_bytes(section)
 print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ['functions','blocks','operations']},'max_rows':proof['max_rows'],'original_projection':pin(section)},sort_keys=True))
if __name__=='__main__':main()
