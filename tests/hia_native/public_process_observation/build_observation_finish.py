#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build completion HIA against the actual retained append service."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from finish_support import PREFIX,Guard,pin,write,source_paths,admit_audit

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","audit-build","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    audit=args.audit_build.resolve(strict=True);out=args.output.absolute();out.mkdir()
    guard=Guard();captured={name:guard.capture(runtime/name) for name in sorted(source_paths())}
    assert Path(__file__).read_bytes()==captured["tests/hia_native/public_process_observation/build_observation_finish.py"]
    assert Path(__file__).with_name("finish_support.py").read_bytes()==captured["tests/hia_native/public_process_observation/finish_support.py"]
    generated=out/"author";log=out/"author.log"
    command=[sys.executable,"-I","-B",str(runtime/(PREFIX+"author_observation_finish.py")),
        "--runtime",str(runtime),"--hepta",str(hepta),"--output",str(generated)]
    with log.open("xb") as stream:
        subprocess.run(command,stdout=stream,stderr=subprocess.STDOUT,check=True,timeout=180)
    guard.capture(log)
    expected={"public_process_observation_finish_v1.hepta","public_process_observation_finish_v1_composition.json"}
    assert {path.name for path in generated.iterdir()}==expected
    for path in generated.iterdir():assert guard.capture(path)==captured[PREFIX+"staged/"+path.name]
    compiler,audit_receipt,_,_=admit_audit(runtime,hepta,args.cold,audit,out,guard)
    sources={"finish":PREFIX+"staged/public_process_observation_finish_v1.hepta",
        "completion":PREFIX+"staged/public_process_observation_completion_v1.hepta",
        "pretty":"native/public_service_pretty.hepta"}
    components={}
    for role,name in sources.items():
        manifest=compiler.compile("observation-finish-"+role,runtime/name)
        metadata=json.loads(guard.capture(manifest));image=manifest.parent/metadata["image"]
        assert metadata["source_sha256"]==pin(captured[name])["sha256"]
        image_raw=guard.capture(image)
        assert metadata["image_sha256"]==pin(image_raw)["sha256"]
        guard.capture(manifest.parent/metadata["source"],pin(captured[name]))
        guard.capture(manifest.parent/"build.json")
        components[role]=dict(source_path=name,source=pin(captured[name]),
            manifest=str(manifest.relative_to(out)),manifest_identity=pin(manifest.read_bytes()),
            image_identity=pin(image_raw))
        print(json.dumps(dict(compiled=role,image_bytes=len(image_raw))),flush=True)
    dependencies={}
    for field in ("library","common_library"):
        original=audit/audit_receipt[field];destination=out/original.name
        destination.write_bytes(guard.capture(original,audit_receipt[field+"_identity"]))
        dependencies[field]=dict(path=destination.name,identity=pin(guard.capture(destination)))
    cc=Path(shutil.which("cc")).resolve(strict=True);cc_raw=guard.capture(cc)
    library=out/"observation-finish-carrier.so"
    command=[str(cc),"-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack,-Bsymbolic,--no-undefined","-o",str(library),
        str(runtime/(PREFIX+"observation_finish_carrier.c")),"-L"+str(out),
        "-Wl,-rpath,$ORIGIN","-l:"+dependencies["library"]["path"]]
    log=out/"carrier-build.log"
    with log.open("xb") as stream:
        subprocess.run(command,stdout=stream,stderr=subprocess.STDOUT,check=True,timeout=180)
    guard.capture(log);library_raw=guard.capture(library)
    admission=out/"full-compiler-readback/COMPILER_ADMISSION.json"
    admission_raw=guard.capture(admission)
    compiler._recheck();guard.recheck()
    write(out/"CONSTRUCTION.json",dict(schema="hepta.runtime.observation-finish-build.v1",status="PASS",
        sources={name:pin(raw) for name,raw in captured.items()},components=components,
        compiler_admission=dict(path=str(admission.relative_to(out)),identity=pin(admission_raw)),
        audit_build=dict(path=str(audit),construction=pin(guard.raw[audit/"CONSTRUCTION.json"])),
        dependencies=dependencies,library=dict(path=library.name,identity=pin(library_raw)),
        carrier_command=command,actual_cc=dict(path=str(cc),identity=pin(cc_raw)),
        qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
        author_regeneration_byte_exact=True,installed_public_route_qualified=False))
    print(json.dumps(dict(status="PASS",images=3,installed_public_route_qualified=False)),flush=True)
if __name__=="__main__":main()
