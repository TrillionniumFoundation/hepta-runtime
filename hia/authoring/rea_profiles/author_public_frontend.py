#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Register the fixed REA profiles route in the retained complete frontend."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('rea_public_frontend_support',root/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta.resolve(strict=True));assemble,render=api[3:]
 raw=(root/'native/public_catalog_frontend.hepta').read_bytes();prior=json.loads((root/'native/public_catalog_frontend_composition.json').read_bytes())
 support.require(support.identity(raw)==prior['source'],'complete public188 frontend identity')
 before=assemble(raw).as_dict();old={f['name']:f for f in before['functions']};names=prior['aliases']
 constants={k:support.WORD(v) for k,v in dict(INFO_WORD='file_inf',READ_WORD='binary_r',WRITE_WORD='binary_w',HEALTH_WORD='host_hea',MULTI_WORD0='read_mul',MULTI_WORD1='tiple_fi',MULTI_REQUEST='HRDMQ002',READ_REQUEST='HRDRQ002',WRITE_REQUEST='HBWWQ002',HEALTH_REQUEST='HHGWQ002',WEIGHT_WORD0='weight_p',WEIGHT_WORD1='profiles',WEIGHT_REQUEST='HWPGQ002',REA_WORD0='rea_stat',REA_WORD1='ic_profi',REA_REQUEST='HRPGQ002').items()}
 pseudo=(HERE/'public_frontend.pseudo').read_text();generated,aliases,proof=support.compile_delta(api,raw,names,pseudo,constants,before['module'])
 after=assemble(generated).as_dict();now={f['name']:f for f in after['functions']};changed={names[n] for n in ['tool_kind','prepare','binary_request_magic']}
 support.require(set(now)==set(old),'public REA frontend duplicates no continuations')
 for name,function in old.items():
  if name not in changed:support.require(now[name]==function,'unchanged complete frontend function: '+name)
 inverse=copy.deepcopy(after);inverse['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions']]
 support.require(render(inverse).encode()==raw,'complete public188 frontend inverse')
 proof.update(schema='hepta.runtime.public-rea-profiles.frontend-author.v1',aliases=aliases,baseline=support.identity(raw),changed_functions=sorted(changed),whole_original_program_inverse_exact=True,public_selector=20,frontend_local_child=20,global_slot=92,request_magic='HRPGQ002',catalog_unchanged=True,prior_cancellation_and_wait_unchanged=True,public_route_qualified=False)
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/'public_rea_frontend.hepta').write_bytes(generated);(out/'public_rea_frontend_composition.json').write_bytes(support.ENCODE(proof));print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']},sort_keys=True))

if __name__=='__main__':main()
