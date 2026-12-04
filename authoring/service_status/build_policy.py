#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile service HIA policies with an unchanged fixed-point B3."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "inputs", "output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    bootstrap=args.output/"build/bootstrap"
    bootstrap.mkdir(parents=True)
    for name in ("B1.image.bin","B2.image.bin","B3.image.bin","bootstrap.json"):
        shutil.copyfile(args.bootstrap/name,bootstrap/name)
    sys.path.insert(0,str(args.runtime/"scripts"))
    from hia_native_build import NativeBuild
    builder=NativeBuild(args.compiler,args.output/"build")
    manifests={name:builder.compile("service-status-"+name,args.inputs/("service_status_"+name+".hepta"),
                                   standalone=None,buffer_profile="history.v1")
               for name in ("command","controller")}
    subprocess.run([sys.executable,"-I","-S","-B",str(args.inputs/"qualify_policy.py"),
                    "--runtime",str(args.runtime),"--command",str(manifests["command"]),
                    "--controller",str(manifests["controller"]),"--output",str(args.output/"differential")],check=True)
    subprocess.run([sys.executable,"-I","-S","-B",str(args.inputs/"build_actor.py"),
                    "--runtime",str(args.runtime),"--hepta",str(args.compiler),
                    "--bootstrap",str(args.bootstrap),"--inputs",str(args.inputs),
                    "--output",str(args.output/"actor")],check=True)


if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
