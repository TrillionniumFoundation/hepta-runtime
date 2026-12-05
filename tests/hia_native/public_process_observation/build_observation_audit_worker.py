#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build retained observation audit owners with the complete current cold compiler."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType

PREFIX="authoring/public_process_v1/"
AUTHORS={
    "worker":"observation_audit_worker",
    "prepare":"observation_audit_prepare",
    "mkdir":"observation_audit_mkdir",
    "append":"observation_prepared_append",
    "metadata":"statx_metadata",
}
AUXILIARY={
    "canonical":"native/local_canonical.hepta",
    "sha":"native/binary_codec.hepta",
    "namespace":"native/jobs_audit_namespace.hepta",
    "errno":"native/directory_errno.hepta",
    "completion":PREFIX+"staged/public_process_observation_completion_v1.hepta",
}
CARRIERS=("observation_audit_worker_carrier.c","observation_audit_worker_carrier.h",
          "observation_audit_mkdir_carrier.c","observation_audit_mkdir_carrier.h",
          "statx_availability_carrier.c","statx_availability_carrier.h",
          "statx_metadata_carrier.c","statx_metadata_carrier.h","borrowed_bytes_carrier.h")
PUMP_PIN={"bytes":32175,"sha256":"76af8e3cfa0a74b60ce2ffbb83f3a768086ba951e657df79c2b5ec255a395ef4"}
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    runtime=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    out=args.output.absolute();out.mkdir()
    paths=set(AUXILIARY.values())|{PREFIX+name for name in CARRIERS}
    paths.update({PREFIX+"observation_audit_metadata_bridge.S",
                  PREFIX+"observation_audit_metadata_projection.py"})
    paths.update({"scripts/public_hia_service_compiler.py","native/public_hia_service_compiler.json",
                  "scripts/hia_native_loader.py",
                  "tests/hia_native/public_process_observation/build_observation_audit_worker.py",
                  "scripts/jobs_audit_author_canonical.py","scripts/local_canonical_adapter.S",
                  "asm/jobs_audit_canonical.S","asm/jobs_audit_canonical.json",
                  "authoring/jobs_audit_intent/author_outer.py",
                  "authoring/jobs_audit_intent/PROFILE.json","authoring/jobs_audit_intent/COMPOSED_LAYOUT.json",
                  "authoring/jobs_audit_intent/outer_stat_marker.S",
                  "authoring/public_audit_await/author.py","authoring/public_audit_await/PROFILE.json",
                  "authoring/public_audit_await/append.pseudo","authoring/public_audit_await/scheduler.patch",
                  "authoring/public_audit_await/node_layout.py",
                  "authoring/public_publication_v1/source_support.py",
                  "src/mcp/runtime/jobs.rs","src/mcp/runtime/jobs_tests.rs",
                  "src/mcp/runtime/namespace_version.rs",
                  "native/shell_capture_mkdir.hepta","native/shell_capture_mkdir_reuse.json",
                  "native/jobs_audit_inode_append.hepta","native/jobs_audit_inode_append_composition.json",
                  "authoring/jobs_audit_event/append.pseudo",
                  PREFIX+"observation_append.pseudo",
                  PREFIX+"staged/public_process_observation_append_v1.hepta",
                  PREFIX+"staged/public_process_observation_append_v1_composition.json"})
    for row in json.loads((runtime/"authoring/public_audit_await/PROFILE.json").read_bytes())["assembly_projection"]:
        paths.add(row)
    sources={}
    for role,name in AUTHORS.items():
        paths.update({PREFIX+"author_"+name+".py",PREFIX+name+".pseudo",
            PREFIX+"staged/public_process_"+name+"_v1.hepta",
            PREFIX+"staged/public_process_"+name+"_v1_composition.json"})
        sources[role]=PREFIX+"staged/public_process_"+name+"_v1.hepta"
    sources.update(AUXILIARY)
    captured={name:(runtime/name).read_bytes() for name in sorted(paths)}
    with (out/"authoring.log").open("xb") as log:
        for role,name in AUTHORS.items():
            authored=out/("author-"+role)
            subprocess.run([sys.executable,"-I","-B",str(runtime/(PREFIX+"author_"+name+".py")),
                "--runtime",str(runtime),"--hepta",str(hepta),"--output",str(authored)],
                check=True,stdout=log,stderr=subprocess.STDOUT)
            prefix="public_process_"+name+"_v1"
            for suffix in (".hepta","_composition.json"):
                if (authored/(prefix+suffix)).read_bytes()!=captured[PREFIX+"staged/"+prefix+suffix]:
                    raise ValueError("Full staged regeneration differs: "+role+suffix)
        intent=out/"original-intent-projection"
        subprocess.run([sys.executable,"-I","-B",str(runtime/"authoring/jobs_audit_intent/author_outer.py"),
            "--runtime",str(runtime),"--hepta",str(hepta),"--output",str(intent)],
            check=True,stdout=log,stderr=subprocess.STDOUT)
        canonical=out/"original-canonical-projection"
        subprocess.run([sys.executable,"-I","-B",str(runtime/"scripts/jobs_audit_author_canonical.py"),
            "--source",str(runtime),"--output",str(canonical)],check=True,stdout=log,stderr=subprocess.STDOUT)
    pump=(intent/"asm/jobs_audit_pump.S").read_bytes()
    if pin(pump)!=PUMP_PIN:raise ValueError("Complete original retained pump differs")
    # The retained continuation adds private lease state 5. A distinct real
    # worker must wait for it just as for states 1/2/4; the same owning TID still
    # refuses reentrant invocation. Preserve the old projection byte-for-byte.
    before=b"""    cmp rax, 3
    je ja_acquire_busy
    cmp rax, 4
    ja ja_acquire_busy
    cmp [r15 + JA_TID], rbp
    je ja_acquire_busy
"""
    after=before.replace(b"    cmp rax, 4\n",b"    cmp rax, 5\n")
    if pump.count(before)!=1:raise ValueError("Retained lease wait anchor differs")
    derived_pump=pump.replace(before,after)
    if derived_pump.replace(after,before)!=pump:raise ValueError("Retained lease inverse differs")
    projection_name=PREFIX+"observation_audit_metadata_projection.py"
    metadata_projection=ModuleType("observation_audit_metadata_projection")
    exec(compile(captured[projection_name],str(runtime/projection_name),"exec"),metadata_projection.__dict__)
    metadata_pump,metadata_proof=metadata_projection.derive(derived_pump)
    metadata_bridge=captured[PREFIX+"observation_audit_metadata_bridge.S"]
    for name in ("jobs_audit_canonical.S","jobs_audit_canonical.json"):
        if (canonical/name).read_bytes()!=captured["asm/"+name]:
            raise ValueError("Original complete canonical mechanical source differs")
    sys.path.insert(0,str(runtime/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler=CurrentServiceCompiler(runtime,hepta,args.cold,out)
    components={}
    for role,name in sources.items():
        manifest=compiler.compile("observation-audit-"+role,runtime/name)
        metadata=json.loads(manifest.read_bytes());image=manifest.parent/metadata["image"]
        if metadata["source_sha256"]!=pin(captured[name])["sha256"]:
            raise ValueError("Compiled audit source differs")
        components[role]={"source_path":name,"source":pin(captured[name]),
            "manifest":str(manifest.relative_to(out)),"manifest_identity":pin(manifest.read_bytes()),
            "image_identity":pin(image.read_bytes())}
        print(json.dumps({"compiled":role,"image_bytes":image.stat().st_size}),flush=True)
    original_assembly=out/"original-audit-combined.S"
    original_assembly.write_bytes(pump+b"\n"+captured["asm/jobs_audit_canonical.S"])
    assembly=out/"retained-worker-audit-combined.S"
    assembly.write_bytes(metadata_pump+b"\n"+captured["asm/jobs_audit_canonical.S"]+b"\n"+metadata_bridge)
    common=out/"libhia-statx-availability.so"
    common_command=["cc","-shared","-fPIC","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack,-Bsymbolic,--no-undefined,-soname,libhia-statx-availability.so",
        "-o",str(common),str(runtime/(PREFIX+"statx_availability_carrier.c"))]
    library=out/"observation-audit-carrier.so"
    command=["cc","-shared","-fPIC","-pthread","-std=c11","-O2","-Wall","-Wextra","-Werror",
        "-Wl,-z,noexecstack,-Bsymbolic,--no-undefined","-o",str(library),str(assembly),
        *(str(runtime/(PREFIX+name)) for name in CARRIERS
            if name.endswith(".c") and name!="statx_availability_carrier.c"),
        "-L"+str(out),"-Wl,-rpath,$ORIGIN","-lhia-statx-availability"]
    with (out/"carrier-build.log").open("xb") as log:
        subprocess.run(common_command,check=True,stdout=log,stderr=subprocess.STDOUT)
        subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT)
    compiler._recheck()
    if any((runtime/name).read_bytes()!=raw for name,raw in captured.items()):
        raise ValueError("Observation audit sources changed during construction")
    write(out/"CONSTRUCTION.json",{"schema":"hepta.runtime.observation-audit-worker-build.v2",
        "status":"PASS","sources":{name:pin(raw) for name,raw in captured.items()},
        "components":components,"compiler_admission":pin((out/"COMPILER_ADMISSION.json").read_bytes()),
        "pump":PUMP_PIN,"canonical":pin(captured["asm/jobs_audit_canonical.S"]),
        "retained_worker_pump":{"original":PUMP_PIN,"derived":pin(derived_pump),
          "before":before.decode(),"after":after.decode(),"whole_inverse_exact":True},
        "metadata_projection":metadata_proof,"metadata_bridge":pin(metadata_bridge),
        "original_assembly":original_assembly.name,"original_assembly_identity":pin(original_assembly.read_bytes()),
        "assembly":assembly.name,"assembly_identity":pin(assembly.read_bytes()),
        "library":library.name,"library_identity":pin(library.read_bytes()),
        "common_library":common.name,"common_library_identity":pin(common.read_bytes()),
        "common_command":common_command,"availability_translation_units":1,
        "carrier_command":command,"author_regeneration_byte_exact":True,
        "actual_shared_statx_cell":True,"append_metadata_uses_hia":True,
        "separate_directory_preparation":True,
        "caller_cancellation_qualified":False,"public_route_qualified":False,
        "builder":pin(Path(__file__).read_bytes())})
    print(json.dumps({"status":"PASS","images":len(components),"public_route_qualified":False}),flush=True)
if __name__=="__main__":main()

