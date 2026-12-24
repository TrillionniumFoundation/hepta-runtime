#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bound the exact original pending poll JSON text to typed observed owner facts."""
import argparse,json,sys,types
from pathlib import Path
def loadmod(path):
 m=types.ModuleType('pending_response_author_base');m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
LITERALS={'begin':'{"has_more":true,"inventory_complete":false,"jobs":[],"lease":','null':'null','anchor':'{"anchor_unix_ms":','policy':',"policy":','idle':'"idle_after_consumed_original_validation"','absolute':'"absolute_from_observation"','remaining':',"remaining_ms":','renewals':',"renewals":','ttl_end':',"ttl_seconds":300}','cursor':',"next_cursor":"pending:','observation':':0","observation_atomic":false,"observation_deadline_seconds":30,"observation_started_unix_ms":','end':',"observer_mode":"continuous_background","snapshot_semantics":"registry_metadata_at_observation","snapshot_sha256":null,"status_authoritative":false,"total":null,"validation_pending":true}'}
def derive(r,h,pseudo):
 a=loadmod(Path(__file__).with_name('author.py'));a.require(a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME and not a.git(r,'status','--porcelain'),'exact Runtime');a.require(a.git(h,'rev-parse','HEAD').decode().strip()==a.CORE and not a.git(h,'status','--porcelain'),'exact Core')
 src=a.capture(r,a.PENDING);cache=a.capture(r,a.CACHE)
 resp=a.block(src.decode(),'fn response(&self)');lease=a.block(cache.decode(),'fn lease_value(')
 a.require('format!("pending:{}:0", self.token)' in resp and 'self.original.as_ref().map(|snapshot| snapshot.lease_status(Instant::now())).transpose()?' in resp,'actual pending text fields differ')
 a.require(b'const MAX_OBSERVATION_TIME: Duration = Duration::from_secs(30);' in src and b'const SNAPSHOT_TTL: Duration = Duration::from_secs(300);' in cache,'original deadline/TTL differs')
 path='hia/native/process_list_page_render_v1.hepta';render=a.capture(r,path);comp=a.capture(r,path.replace('.hepta','_composition.json'));j=json.loads(comp);a.require(j['source']==a.pin(render),'renderer source differs')
 helper='hia/authoring/public_publication_v1/source_support.py';b=a.capture(r,helper);m=types.ModuleType('pending_response_support');m.__file__=str(r/helper);exec(compile(b,m.__file__,'exec',dont_inherit=True),m.__dict__)
 code=pseudo.decode()
 for name,value in LITERALS.items():code+='\ndef lit_'+name+'(w:mutbuf) -> u64:\n'+''.join('    append(w,'+str(x)+')\n' for x in value.encode())+'    return 0\n'
 # Sum literal lengths + largest allowed four numeric values + token. This
 # conservative bound includes mutually-exclusive literals, under workspace.
 maximum=sum(len(v.encode()) for v in LITERALS.values())+4*20+64+8
 a.require(maximum<1024,'fixed pending text workspace would overflow')
 raw,names,proof=m.compile_new(m.tools(h),render,{n:j['aliases'][n] for n in ('load','put')},code,{'REQUEST':m.WORD('PJPTQ001'),'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'BASE':sum(len(LITERALS[n]) for n in ('begin','cursor','observation','end'))+64,'LEASE_BASE':sum(len(LITERALS[n]) for n in ('anchor','policy','remaining','renewals','ttl_end')),'NULL_LEN':len(LITERALS['null']),'IDLE_LEN':len(LITERALS['idle']),'ABSOLUTE_LEN':len(LITERALS['absolute'])},'runtime_inventory_pending_observed_response_v1')
 proof.update(schema='hepta.runtime.private-inventory-pending-observed-response.v1',runtime=a.RUNTIME,core=a.CORE,aliases=names,source_inputs={a.PENDING:a.pin(src),a.CACHE:a.pin(cache),'original_response':a.pin(resp.encode()),'original_lease_value':a.pin(lease.encode()),'native_renderer':a.pin(render),'renderer_composition':a.pin(comp),'source_support':a.pin(b),'pseudo':a.pin(pseudo)},workspace_bytes=1024,conservative_workspace_extent=maximum,scope='typed observed genuine token and original optional lease/start fields; exact original pending text only, no worker or lease authority',public_registration=False,production_activated=False)
 return raw,proof
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(strict=True),x.hepta.resolve(strict=True),Path(__file__).with_name('response.pseudo').read_bytes());x.output.mkdir(parents=True,exist_ok=False);(x.output/'response.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')},'workspace':proof['conservative_workspace_extent']},sort_keys=True))
