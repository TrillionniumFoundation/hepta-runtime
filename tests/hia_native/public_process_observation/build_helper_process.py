#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct the independent HIA helper from the complete fixed cold compiler."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PREFIX="authoring/public_process_v1/"
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    out=args.output.absolute();out.mkdir()
    paths={PREFIX+name for name in ("author_helper_process.py","helper_process_owner.pseudo",
        "helper_process_registry.pseudo","helper_process_shutdown.pseudo","helper_process_common.pseudo","helper_process_diagnostic.pseudo",
        "helper_process_carrier.c","helper_process_carrier.h")}
    paths.update(("src/mcp/hia_helper_process.rs","src/mcp/hia_helper_process_tests.rs",
        "authoring/public_publication_v1/source_support.py","native/canonical_path.hepta",
        "scripts/public_hia_service_compiler.py","native/public_hia_service_compiler.json",
        "scripts/hia_native_loader.py","tests/hia_native/public_process_observation/build_helper_process.py",
        "Cargo.toml","Cargo.lock"))
    paths.update("tests/hia_native/public_process_observation/"+name for name in (
        "qualify_controller_startup.py","qualify_binding.py","qualify_helper_process.py",
        "qualify_helper_process_spawn.py","helper_process_spawn_probe.rs","helper_process_spawn_interpose.c"))
    sources={}
    for role in ("registry","owner","shutdown","diagnostic"):
        name=PREFIX+"staged/public_process_helper_process_"+role+"_v1"
        paths.update((name+".hepta",name+"_composition.json"));sources[role]=name+".hepta"
    captured={name:(runtime/name).read_bytes() for name in sorted(paths)}
    generated=out/"author"
    with (out/"author.log").open("xb") as log:
        subprocess.run([sys.executable,"-I","-B",str(runtime/(PREFIX+"author_helper_process.py")),
            "--runtime",str(runtime),"--hepta",str(hepta),"--output",str(generated)],
            check=True,stdout=log,stderr=subprocess.STDOUT,timeout=180)
    expected={Path(name).name for name in paths if name.startswith(PREFIX+"staged/")}
    if {path.name for path in generated.iterdir()}!=expected:
        raise ValueError("Complete helper regeneration must produce exactly all eight staged files")
    for path in generated.iterdir():
        if path.read_bytes()!=captured[PREFIX+"staged/"+path.name]:
            raise ValueError("Complete helper source regeneration differs: "+path.name)
    sys.path.insert(0,str(runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(runtime,hepta,args.cold,out)
    components={}
    for role,name in sources.items():
        manifest=compiler.compile("helper-process-"+role,runtime/name)
        metadata=json.loads(manifest.read_bytes());image=manifest.parent/metadata["image"]
        if metadata["source_sha256"]!=pin(captured[name])["sha256"]:
            raise ValueError("Native helper source differs")
        components[role]=dict(source_path=name,source=pin(captured[name]),
            manifest=str(manifest.relative_to(out)),manifest_identity=pin(manifest.read_bytes()),
            image_identity=pin(image.read_bytes()))
        print(json.dumps(dict(compiled=role,image_bytes=image.stat().st_size)),flush=True)
    libraries={}
    for mode in ("production","observed"):
        library=out/("helper-process-"+mode+".so")
        command=["cc","-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
            "-Wl,-z,noexecstack,-Bsymbolic,--no-undefined"]
        if mode=="observed":command += ["-DHIA_HELPER_OBSERVED"]
        command += ["-o",str(library),str(runtime/(PREFIX+"helper_process_carrier.c"))]
        with (out/("carrier-"+mode+".log")).open("xb") as log:
            subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT,timeout=180)
        libraries[mode]=dict(path=library.name,identity=pin(library.read_bytes()),command=command)
    compiler._recheck()
    if any((runtime/name).read_bytes()!=raw for name,raw in captured.items()):
        raise ValueError("Helper source changed during native construction")
    write(out/"CONSTRUCTION.json",dict(schema="hepta.runtime.helper-process-build.v2",status="PASS",
        sources={name:pin(raw) for name,raw in captured.items()},components=components,libraries=libraries,
        compiler_admission=pin((out/"COMPILER_ADMISSION.json").read_bytes()),
        author_regeneration_byte_exact=True,caller_cancellation_qualified=False,public_route_qualified=False))
    print(json.dumps(dict(status="PASS",images=len(components),public_route_qualified=False)),flush=True)
if __name__=="__main__":main()
