#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain all original Python timing arithmetic and add actual PyTime sleep conversion."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_python_wait_support',r/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 old=(r/'native/host_python_timing.hepta').read_bytes()
 assert sha256(old).hexdigest()=='f325a58eb728e14dbb5e632fa2deb4d6c577592ecc3addd92577da1c2b411494'
 meta=json.loads((r/'native/host_python_timing_composition.json').read_bytes());aliases=meta['aliases']
 roots={k:aliases[v]for k,v in{'legacy_entry':'timing','read64':'read64','put':'put','fp_significant':'significant','fp_exponent':'exponent','fp_rounded':'rounded','fp_ceil':'ceil_integer'}.items()}
 constants={k:support.WORD(v)for k,v in{'LEGACY':'HPTMQ001','REQUEST':'HPTMWQ01','RESPONSE':'HPTMR001'}.items()}
 constants.update(MAX=2**64-1,INVALID=0xffffffff,SHORT=0xfffffffe)
 pseudo=(r/'authoring/host_inspection/python_wait_timing.pseudo').read_text()
 raw,names,proof=support.compile_new(support.tools(a.hepta),old,roots,pseudo,constants,'runtime_host_python_wait_timing_v1')
 assert len(proof['imports_inverse_ast_exact'])==14
 proof.update(schema='hepta.runtime.host-python-wait-timing.author.v1',aliases=names,constants=constants,
  operations_domain={5:'binary64 multiply by 1e9 with nearest-even rounding',6:'actual positive PyTime_FromSecondsObject timeout rounding to signed64 nanoseconds'},
  original_fourteen_functions_inverse_exact=True,original_private_ABI_and_full_domain_retained=True,
  CPython_source_tag='v3.14.4',original_subprocess_and_collector_integration_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 (out/'host_python_wait_timing.hepta').write_bytes(raw);(out/'host_python_wait_timing_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
