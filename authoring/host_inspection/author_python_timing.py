#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author integer-executed binary64 arithmetic for original Python deadlines."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_python_time_support',r/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 retained=(r/'native/binary_call_plan.hepta').read_bytes();assert sha256(retained).hexdigest()=='fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc'
 pseudo=(r/'authoring/host_inspection/python_timing.pseudo').read_text()
 constants={'REQUEST':support.WORD('HPTMQ001'),'RESPONSE':support.WORD('HPTMR001'),'MAX':2**64-1,'INVALID':0xffffffff,'SHORT':0xfffffffe}
 raw,names,proof=support.compile_new(support.tools(a.hepta),retained,{'read64':'f1','put':'f3'},pseudo,constants,'runtime_host_python_timing_v1')
 proof.update(schema='hepta.runtime.host-python-timing.author.v1',aliases=names,constants=constants,operations_domain={0:'PyTime_AsSecondsDouble nonnegative signed64 nanoseconds',1:'binary64 add of finite nonnegative values',2:'binary64 subtract of finite nonnegative values',3:'binary64 multiply by 1000 of a finite nonnegative value',4:'ceil nonnegative binary64 to u64 below 2**64'},infinity_or_out_of_integer_domain_is_refusal=True,original_subprocess_and_collector_integration_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 (out/'host_python_timing.hepta').write_bytes(raw);(out/'host_python_timing_composition.json').write_bytes(support.ENCODE(proof));print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
