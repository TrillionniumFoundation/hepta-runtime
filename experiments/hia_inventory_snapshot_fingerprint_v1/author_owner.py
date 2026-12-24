#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read-only one already-observed cache candidate continuation-prefix decision."""
import argparse,json,sys,types
from pathlib import Path
def loadmod(p,name):
 m=types.ModuleType(name);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def derive(r,h,pseudo):
 a=loadmod(Path(__file__).with_name('author.py'),'fingerprint_owner_author')
 a.require(a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME and not a.git(r,'status','--porcelain'),'exact Runtime')
 a.require(a.git(h,'rev-parse','HEAD').decode().strip()==a.CORE and not a.git(h,'status','--porcelain'),'exact Core')
 path='hia/native/process_list_page_render_v1.hepta'
 render=a.capture(r,path);composition=a.capture(r,path.replace('.hepta','_composition.json'));j=json.loads(composition);a.require(a.pin(render)==j['source'] and a.pin(render)['sha256']=='3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc','exact native renderer')
 helper=a.capture(r,a.SOURCE_SUPPORT);m=types.ModuleType('snapshot_owner_source_support');m.__file__=str(r/a.SOURCE_SUPPORT);exec(compile(helper,m.__file__,'exec',dont_inherit=True),m.__dict__)
 original=a.capture(r,a.CACHE);text=original.decode()
 lookup=a.block(text,'fn lookup(');req=text.index('fn request_at(');start=text.index('\tif let Some(Cursor::Page {',req);end=text.index('\n\t\treturn pending::start_validation(',start);prefix=text[start:end]
 a.require('entry.root == root' in lookup and 'entry.host.as_deref() == host' in lookup and 'entry.token == token' in lookup and '!entry.expired(now)' in lookup,'original lookup shape differs')
 a.require(prefix.index('.lookup(')<prefix.index('inventory cursor protocol mismatch')<prefix.index('inventory cursor unavailable'),'original prefix refusal priority differs')
 raw,names,proof=m.compile_new(m.tools(h),render,{name:j['aliases'][name] for name in ('compare','load','put')},pseudo.decode(),{'SMALL':0xfffffffe,'INVALID':0xffffffff,'REQUEST':m.WORD('PJOCQ001'),'RESPONSE':m.WORD('PJOCR001'),'HEADER':152,'MAX_ROWS':32*1024*1024//66,'MAX_FRAME':128*1024*1024},'runtime_inventory_owner_candidate_prefix_v1')
 proof.update(schema='hepta.runtime.private-inventory-owner-candidate-prefix.v1',runtime=a.RUNTIME,core=a.CORE,aliases=names,source_inputs={a.CACHE:a.pin(original),'original_lookup':a.pin(lookup.encode()),'original_page_prefix':a.pin(prefix.encode()),'renderer_source':a.pin(render),'renderer_composition':a.pin(composition),'pseudo':a.pin(pseudo),'source_support':a.pin(helper)},scope='single observed candidate only: root equality and expiry are supplied original owner facts; actual host/token match, protocol and sorted identity membership decision; eligibility only, no lookup/prune/validation/lease authority',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(strict=True),x.hepta.resolve(strict=True),Path(__file__).with_name('owner_prefix.pseudo').read_bytes());x.output.mkdir(parents=True,exist_ok=False)
 (x.output/'owner_prefix.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')}},sort_keys=True))
