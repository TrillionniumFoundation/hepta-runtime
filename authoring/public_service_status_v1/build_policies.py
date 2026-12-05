#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile service public policy images with the admitted unchanged native B3."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
import sys


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','compiler','bootstrap','inputs','output','helper'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    bootstrap=a.output/'build/bootstrap';bootstrap.mkdir(parents=True)
    for name in ('B1.image.bin','B2.image.bin','B3.image.bin','bootstrap.json'):
        shutil.copyfile(a.bootstrap/name,bootstrap/name)
    sys.path.insert(0,str(a.runtime/'scripts'))
    from hia_native_build import NativeBuild
    builder=NativeBuild(a.compiler,a.output/'build')
    manifests={}
    for name in ('params','wire','pretty','gateway','frontend'):
        manifests[name]=str(builder.compile('public-service-'+name,a.inputs/('public_service_'+name+'.hepta'),
            standalone=None,buffer_profile='history.v1'))
    for name,stem in (('bootstrap','public_read_bootstrap'),('value','serde_json_span'),
                      ('transport','public_read_transport_result'),('diagnostic','serde_error')):
        manifests[name]=str(builder.compile('public-service-'+name,a.runtime/'native'/(stem+'.hepta'),
            standalone=None,buffer_profile='history.v1'))
    record={'schema':'hepta.runtime.public-service-status.native-policies.v1','manifests':manifests,
            'sources':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in a.inputs.glob('*.hepta')},
            'public_route_qualified':False}
    (a.output/'BUILD.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    subprocess.run([sys.executable,'-I','-S','-B',str(a.inputs/'qualify_policies.py'),
        '--runtime',str(a.runtime),'--build',str(a.output/'BUILD.json'),'--helper',str(a.helper),
        '--output',str(a.output/'policy-qualification')],check=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
