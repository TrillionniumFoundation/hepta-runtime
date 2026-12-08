#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link closed HIA service policies with the independently built syscall owner."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

SHA=lambda data:hashlib.sha256(data).hexdigest()
PIN=lambda path:dict(bytes=path.stat().st_size,sha256=SHA(path.read_bytes()))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","compiler","bootstrap","inputs","actor","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.output=args.output.absolute()
    args.inputs=args.inputs.resolve(strict=True)
    args.actor=args.actor.resolve(strict=True)
    args.output.mkdir(parents=True,exist_ok=False)
    baseline={name:PIN(args.actor/name) for name in ("owner.S","images.S","owner.o","images.o","BUILD.json")}
    actor=json.loads((args.actor/"BUILD.json").read_bytes())
    assert actor["whole_original_inverse_exact"] and not actor["runtime_dependencies"]
    bootstrap=args.output/"build/bootstrap"
    bootstrap.mkdir(parents=True)
    for name in ("B1.image.bin","B2.image.bin","B3.image.bin","bootstrap.json"):
        shutil.copyfile(args.bootstrap/name,bootstrap/name)
    sys.path.insert(0,str(args.runtime/"scripts"))
    from hia_native_build import NativeBuild
    builder=NativeBuild(args.compiler,args.output/"build")
    manifests={}
    sources=[".intel_syntax noprefix",".section .text"]
    members={}
    for name in ("command","controller","observation"):
        manifest=builder.compile("service-status-"+name,args.inputs/("service_status_"+name+".hepta"),
                                 standalone=None,buffer_profile="history.v1")
        manifests[name]=manifest
        meta=json.loads(manifest.read_bytes())
        image=manifest.parent/meta["image"]
        shutil.copyfile(image,args.output/(name+".bin"))
        sources += [".balign 16",".global service_hia_"+name,"service_hia_"+name+":",
                    '.incbin "'+name+'.bin"']
        members[name]=dict(source=PIN(args.inputs/("service_status_"+name+".hepta")),
                           manifest=PIN(manifest),image=PIN(image))
    sources+=['.section .note.GNU-stack,"",@progbits']
    (args.output/"policies.S").write_text("\n".join(sources)+"\n")
    shutil.copyfile(args.inputs/"helper.S",args.output/"helper.S")
    commands=[["as","--64","-o","policies.o","policies.S"],
              ["as","--64","-o","helper.o","helper.S"],
              ["ld","-static","--no-dynamic-linker","--no-undefined","--fatal-warnings","--build-id=none",
               "-z","noexecstack","-e","_start","-o","service-status-helper",
               "helper.o","policies.o",str(args.actor/"owner.o"),str(args.actor/"images.o")]]
    for i,command in enumerate(commands):
        result=subprocess.run(command,cwd=args.output,capture_output=True,timeout=90)
        (args.output/(str(i)+".stdout")).write_bytes(result.stdout)
        (args.output/(str(i)+".stderr")).write_bytes(result.stderr)
        assert result.returncode==0,(command,result.stderr)
    details=subprocess.run(["readelf","-ldr","service-status-helper"],cwd=args.output,capture_output=True,check=True).stdout
    assert b"NEEDED" not in details and b"INTERP" not in details and b"There are no relocations" in details
    (args.output/"readelf.txt").write_bytes(details)
    assert baseline=={name:PIN(args.actor/name) for name in baseline}
    report=dict(schema="hepta.runtime.service-status-helper.build.v1",members=members,
                helper=PIN(args.output/"service-status-helper"),boundary=PIN(args.output/"helper.S"),
                actor_inputs=baseline,runtime_dependencies=[],semantic_python_fallback=False,
                public_route_qualified=False,actual_execution_qualified=False)
    (args.output/"BUILD.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    subprocess.run([sys.executable,"-I","-S","-B",str(args.inputs/"qualify_policy.py"),
                    "--runtime",str(args.runtime),"--command",str(manifests["command"]),
                    "--controller",str(manifests["controller"]),"--output",str(args.output/"policy")],check=True)
    subprocess.run([sys.executable,"-I","-S","-B",str(args.inputs/"qualify_observation.py"),
                    "--runtime",str(args.runtime),"--manifest",str(manifests["observation"]),
                    "--original",str(args.runtime/"src/mcp/runtime/service_inspect.py"),
                    "--output",str(args.output/"observation")],check=True)
    subprocess.run([sys.executable,"-I","-S","-B",str(args.inputs/"qualify_helper.py"),
                    "--helper",str(args.output/"service-status-helper"),
                    "--original",str(args.runtime/"src/mcp/runtime/service_inspect.py"),
                    "--output",str(args.output/"actual")],check=True)
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
