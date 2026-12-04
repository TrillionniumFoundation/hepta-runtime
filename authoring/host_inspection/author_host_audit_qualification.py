#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preserve every original audit filesystem case with the Host signal caller."""
from pathlib import Path
from hashlib import sha256
import argparse,json
HELPER = "\ndef host_request(value):\n    state=value[\"root\"].encode(\"utf-8\");host=value[\"host\"].encode(\"utf-8\")\n    subject=value[\"subject\"].encode(\"utf-8\");result=value.get(\"host_result\",\"\").encode(\"utf-8\")\n    return struct.pack(\"<8s9Q\",b\"HHAUQ001\",1,len(state),len(host),len(subject),\n                       value.get(\"host_kind\",1),value.get(\"host_flags\",0),\n                       value.get(\"host_number\",15),len(result),0)+state+host+subject+result\n\n"
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 old=a.runtime/'tests/hia_native/jobs_audit_event/qualify_append.py';raw=old.read_bytes();assert sha256(raw).hexdigest()=='126ca18a99990b903697dd33b83ec843ffdefe569b90c2d5ef7a8061b31d0605'
 changes=[
  ('def worker(args):',HELPER+'def worker(args):'),
  ('wire = Audit.request(value["root"], value["host"], value["subject"])','wire = host_request(value)'),
  ("value.get('action') == 'native_binary_write'","value.get('action') in ('native_binary_write','host_signal_requested','host_signal_result','privileged_action_requested','privileged_action','privileged_action_reused')"),
  ('wanted=reference.call(dict(root=str(paths[0]),host=host,subject=subject))','wanted=reference.call(dict(root=str(paths[0]),host=host,subject=subject,action="host_signal_requested",outcome={"expected_identity_supplied":False,"phase":"intent","remote_operation_submitted":False,"signal":15,"sudo":False}))'),
  ("schema='hepta.runtime.jobs-audit-append.actual-comparison.v1'","schema='hepta.runtime.host-audit-append.actual-comparison.v1'")]
 text=raw.decode()
 for before,after in changes:
  assert text.count(before)==1,before;text=text.replace(before,after)
 restored=text
 for before,after in reversed(changes):
  assert restored.count(after)==1;restored=restored.replace(after,before)
 assert restored.encode()==raw
 a.output.mkdir(parents=True,exist_ok=False)
 target=a.output/'qualify_host_append.py';target.write_text(text)
 proof={'whole_original_source':{'path':str(old),'bytes':len(raw),'sha256':sha256(raw).hexdigest()},'successor':{'bytes':len(text.encode()),'sha256':sha256(text.encode()).hexdigest()},'complete_inverse_byte_exact':True,'all_original_filesystem_cases_retained':True,'original_process_deadlines_unchanged':True,'exact_changes':[{'before':b,'after':v}for b,v in changes],'public_route_qualified':False}
 (a.output/'source-relation.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 assert old.read_bytes()==raw
 print(json.dumps(proof['successor']),flush=True)
if __name__=='__main__':main()
