#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prepare the exact directory owner artifacts and oracle source for kernel tests."""
if not __debug__:
    raise SystemExit('optimized Python disables capsule checks')
import argparse,hashlib,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
SOURCES=('abi_probe.c','author_open_job.py','build_open_job.py','compiler_custody.py','open_job.pseudo',
         'reference_functions.py','extract_reference.py','syscall_boundary.S','qualify_open_job_basic.py',
         'open_job_kernel_observer.py','qualify_open_job_kernel.py')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('build','basic','reference','private-reference','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    build=json.loads((args.build/'BUILD.json').read_bytes());basic=json.loads(args.basic.read_bytes())
    if build['status']!='PASS' or basic['status']!='PASS' or basic['owner']!=build['owner']:raise ValueError('build/basic identity differs')
    if build['compiler']!={'bytes':628108,'sha256':'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'}:raise ValueError('this capsule provenance requires the explicitly selected Core7f cold B3')
    files={'source/'+name:(HERE/name).read_bytes() for name in SOURCES}
    files['source/original_reference.py']=args.reference.read_bytes()
    files['source/private_reference.rs']=args.private_reference.read_bytes()
    for name in ('native/retirement-open-job.so','native/policy.image.bin','generated/retirement_open_job_v1.hepta','generated/composition.json'):
        files[name]=(args.build/name).read_bytes()
    files['origin/LOCAL_BUILD.json']=(args.build/'BUILD.json').read_bytes();files['origin/LOCAL_BASIC.json']=args.basic.read_bytes()
    for name,key in (('native/retirement-open-job.so','owner'),('native/policy.image.bin','policy'),('generated/retirement_open_job_v1.hepta','source')):
        if PIN(files[name])!=build[key]:raise ValueError('physical compiled artifact differs')
    manifest={'schema':'hepta.runtime.retirement-open-job.kernel-capsule.v1','files':{p:PIN(raw) for p,raw in files.items()},
              'native_owner':build['owner'],'policy':build['policy'],'source':build['source'],'expected_abi':build['source_abi'],
              'compiled_on_observation_host':False,
              'origin':'Local Core7f+b795 retained cold artifact build; distinct Linux x86-64 kernel qualification; no old producer process custody claim',
              'public_route_registered':False,'production_qualified':False}
    for name,raw in files.items():
        path=args.output/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        if path.read_bytes()!=raw:raise ValueError('capsule write changed material')
    raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode();(args.output/'CAPSULE.json').write_bytes(raw)
    print(json.dumps({'manifest':PIN(raw),'files':len(files)},sort_keys=True),flush=True)
if __name__=='__main__':main()
