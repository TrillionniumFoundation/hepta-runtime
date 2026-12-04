#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expose the entire qualified Host projection through the existing HIA grow ABI."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_projection_callable_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 prior=(r/'native/host_typed_projection.hepta').read_bytes();assert s.SHA(prior)=='c936fb21e75c82162294ae8239e91ab04eb17007e98d966c237a772d00149a22'
 comp=(r/'native/host_typed_projection_composition.json').read_bytes();assert s.SHA(comp)=='8b8d03cf2196e2b540a42ea867ea3a14e4de02cc66145c8d9d1fa136ce0f881c';names=json.loads(comp)['aliases']
 retained=(r/'tests/hia_native/bellman_call_ci/adapter.pseudo').read_text()
 adapter=retained+'\ndef wide(value:u32) -> u64:\n    return value\n'
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=s.WORD('HGRWS002'),MINIMUM=128,RESPONSE=s.WORD('HPTPRS01'))
 raw,aliases,proof=s.compile_new(api,prior,dict(qualified='f0',get=names['get'],put=names['put']),adapter,constants,'runtime_host_typed_projection_callable')
 proof.update(schema='hepta.runtime.host-typed-projection-callable.author.v1',aliases=aliases,original=s.identity(prior),original_composition=s.identity(comp),complete_qualified_graph_import=True,retained_grow_adapter=s.identity(retained.encode()),wrapper_source=s.identity(adapter.encode()),business_policy_qualified=False,public_handler_qualified=False)
 (out/'host_typed_projection_callable.hepta').write_bytes(raw);(out/'host_typed_projection_callable_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
