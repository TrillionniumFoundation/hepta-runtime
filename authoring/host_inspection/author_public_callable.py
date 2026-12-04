#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the whole qualified Host typed owners behind the original HIA grow ABI."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_callable_support',r/'authoring/public_publication_v1/source_support.py')
 s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 adapter=(r/'tests/hia_native/bellman_call_ci/adapter.pseudo').read_text()+'\ndef wide(value:u32) -> u64:\n    return value\n'
 base=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=s.WORD('HGRWS002'))
 rows={}
 for role,minimum,response,expected in [
  ('params',128,'HPTPRS01','c451a597e5027c3a1dbb78e8457bbf94b5d3fc19705c0c078cef1c521f5a15c7'),
  ('diagnostic',64,'HPTPDR01','001ed79bbd8ea565d65d33f4175de0c03a91f919d688445b650c4ecc9170cc6a')]:
  prior=(r/'native'/('host_public_'+role+'.hepta')).read_bytes();assert s.SHA(prior)==expected
  names=json.loads((r/'native'/('host_public_'+role+'_composition.json')).read_bytes())['aliases']
  roots=dict(qualified='f0',get=names['get'],put=names['put'])
  raw,aliases,proof=s.compile_new(api,prior,roots,adapter,{**base,'MINIMUM':minimum,'RESPONSE':s.WORD(response)},'runtime_host_public_'+role+'_callable')
  proof.update(schema='hepta.runtime.host-public-callable.author.v1',aliases=aliases,original=s.identity(prior),complete_qualified_graph_import=True,wrapper_source=s.identity(adapter.encode()))
  (out/('host_public_'+role+'_callable.hepta')).write_bytes(raw);(out/('host_public_'+role+'_callable_composition.json')).write_bytes(s.ENCODE(proof))
  rows[role]={k:proof[k] for k in ['source','functions','blocks','operations']}
 print(json.dumps(rows))
if __name__=='__main__':main()
