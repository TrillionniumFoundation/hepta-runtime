#!/usr/bin/env python3
"""Fix the metadata child admission to the one qualified 3.14 parse profile."""
import argparse,hashlib,json
from pathlib import Path

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    raw=a.source.read_bytes()
    assert pin(raw)=={'bytes':30987,'sha256':'7a0d51cf2bc47a29abf4588f8ba45845ed07acc44f0fa4b41dccaff4cb3cae3b'}
    before=b'    cmp qword ptr [rbp+112], 9997\n    jne .Lbm_invoke_failed\n'
    after=b'    cmp qword ptr [rbp+112], 20000\n    jne .Lbm_invoke_failed\n'
    assert raw.count(before)==1;new=raw.replace(before,after);assert new.replace(after,before)==raw
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_meta_callable.S').write_bytes(new)
    proof={'schema':'hepta.runtime.upload-metadata-314-carrier.author.v1','baseline':{'path':str(a.source),**pin(raw)},'assembly':pin(new),'whole_original_inverse':True,'fixed_json_parse_budget':20000,'accepts_312_budget':False,'application_policy_changed':False,'executed':False,'public_route':False}
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps(proof['assembly']))
if __name__=='__main__':main()
