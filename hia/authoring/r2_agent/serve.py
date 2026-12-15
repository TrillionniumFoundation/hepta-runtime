#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Dedicated R2 stdio gateway with local, installation-specific HIA admission."""
from pathlib import Path
import argparse,json,os,sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_config import need,sha,NEW,B3
from author_profile import REL,PROFILES,frame
from runtime_config import validate,tuples

def pinned(file,h):
    b=file.read_bytes()
    need(sha(b)==h,'binding mismatch '+file.name)
    return b

def admitted(home,root,policy,pin):
    if not sys.platform.startswith('linux'):raise ValueError('Linux x86-64')
    record=json.loads(pinned(policy/'binding.json',pin))
    need(record['schema']=='hepta.hia.policy-binding.v1' and record['release']==REL and
         record['compiled']['compiler']==B3,'version')
    marker,installed,probe=validate(home,root)
    need(record['selected']==marker,'requalify this installation')
    observation=json.loads(pinned(policy/'qualify.json',record['observation']))
    need(record['tuples']==tuples(observation,installed),'prior binding differs')
    from native_path import Image,Components
    pinned(policy/'contract.hepta',record['compiled']['program_sha256'])
    gate=Image(pinned(policy/'contract.bin',record['compiled']['image_sha256']))
    components=Components(home/'gateway/images')
    need(components.binding['catalog']==NEW and components.binding['compiler']==B3 and
        len(components.tools)==12,'HIA registry')
    return marker,installed,probe,gate,components

def run(home,root,policy,pin,profile):
    marker,installed,probe,gate,c=admitted(home,root,policy,pin)
    import hia_gateway
    from native_path import Service
    with Service(home,root,c,profile,record_calls=False) as service:
        class Discovery:
            def list_tools(self):return c.tools
            def call(self,name,args):
                need(name in ('hia_describe','hia_read'),'unexpected discovery')
                response,_=c.run(name,args,None,service)
                return response['result']['structuredContent']
        # Observe the actual open Worker. Keep the same process through EOF.
        # Service.send compares the complete paged list against the release list
        # on its first exchange. Discovery reads the Worker and its manifest.
        row=probe.discover(Discovery(),c.tools,installed[profile])
        wire=frame(REL,row['catalog'],row['worker'],profile,row['backend'],row['semantics'])
        answer=gate(wire,8,64).step()
        need(answer==PROFILES.index(profile)+1,'Worker capability binding changed')
        need(sha((root/'selected.json').read_bytes())==marker,'selection changed during discovery')
        return hia_gateway.serve(service,c)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('release','root','policy'):p.add_argument('--'+k,required=True,type=Path)
    p.add_argument('--profile',required=True,choices=PROFILES)
    p.add_argument('--policy-sha256',required=True)
    p.add_argument('--sha256',default=REL)
    a=p.parse_args()
    need(a.sha256==REL,'wrong release')
    return run(*(x.resolve(strict=True) for x in (a.release,a.root,a.policy)),a.policy_sha256,a.profile)
if __name__=='__main__':raise SystemExit(main())
