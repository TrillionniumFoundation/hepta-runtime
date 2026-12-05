#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""New v2 link recipe; reuses admitted images and performs no compiler/cold run."""
from __future__ import annotations
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
ENCODE=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def elf(raw):
    assert raw[:7]==b"\x7fELF\x02\x01\x01"
    assert struct.unpack_from("<HH",raw,16)==(2,62)
    phoff,shoff=struct.unpack_from("<QQ",raw,32)
    phsize,phcount,shsize,shcount=struct.unpack_from("<HHHH",raw,54)
    assert phsize==56 and shsize==64
    assert phoff+phsize*phcount<=len(raw) and shoff+shsize*shcount<=len(raw)
    segments=[]
    for at in range(phoff,phoff+phsize*phcount,phsize):
        kind,flags,offset,address,_,size,memory,align=struct.unpack_from("<II6Q",raw,at)
        assert kind!=2
        if kind==1:
            assert offset+size<=len(raw) and size<=memory
            segments.append(dict(address=address,offset=offset,file_bytes=size,memory_bytes=memory,flags=flags))
    assert segments
    origin=min(r["address"] for r in segments)
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,at) for at in range(shoff,shoff+shsize*shcount,shsize)]
    exports={}
    for row in sections:
        assert not (row[1] in (4,9) and row[5])
        if row[1]!=2:continue
        strings=sections[row[6]];names=raw[strings[4]:strings[4]+strings[5]]
        for at in range(row[4],row[4]+row[5],24):
            name,_,_,index,value,_=struct.unpack_from("<IBBHQQ",raw,at)
            if not index:continue
            label=names[name:names.index(0,name)].decode()
            if label.startswith(("host_processes_","fixture_","runtime_processes_")):exports[label]=value-origin
    assert "fixture_call" in exports and "host_processes_hub_create" in exports
    return origin,segments,exports
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("source","transport-build","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();source=a.source.resolve(strict=True);transport=a.transport_build.resolve(strict=True)
    paths=[source/n for n in ("composition.json","definitions.S","task.S","bridge.S")]
    paths += [transport,Path(__file__).resolve(),Path(__file__).resolve().parent/"fixture.S"]
    captured={x:x.read_bytes() for x in paths};traw=captured[transport]
    assert identity(traw)["sha256"]=="71b2c2e2d25b74469d7df79788131e7beefca288649d910a3169b09d63e97596"
    old=json.loads(traw);proof=json.loads(captured[source/"composition.json"])
    assert proof["whole_task_predecessor_inverse_exact"] and proof["whole_bridge_predecessor_inverse_exact"]
    for name,pin in proof["sources"].items():assert identity(captured[source/name])==pin
    assert proof["memory"]["pm_allocation_bytes"]==proof["memory"]["pn_data_bytes"]==4096
    for name,pin in old["source_inputs"].items():
        path=Path(name);raw=path.read_bytes();assert identity(raw)==pin,path;captured[path]=raw
    retained={}
    for name in ("transport.S","allocator.S"):
        choices=[x for x in captured if x.name==name and x.parent.name=="host_processes_transport"]
        assert len(choices)==1;retained[name]=captured[choices[0]]
    for member in old["members"].values():
        path=Path(member["manifest"]);raw=path.read_bytes()
        assert identity(raw)["sha256"]==member["manifest_sha256"];captured[path]=raw
        path=Path(member["image_path"]);raw=path.read_bytes()
        assert identity(raw)==member["image"];captured[path]=raw
    for name,pin in (("actor_elf","actor"),("fixed_helper_bundle","helper_bundle")):
        path=Path(old[name]);raw=path.read_bytes();assert identity(raw)==old[pin];captured[path]=raw
    mechanics=proof["retained_mechanics"]
    for name,row in mechanics["allocator_functions"].items():
        text=retained["allocator.S"].decode();begin=text.index(name+":\n")
        end=text.index("    ret\n",text.index(name+"_done:\n",begin))+len("    ret\n")
        assert row["whole_inverse_exact"] and identity(text[begin:end].encode())==row["original"]
    macros=mechanics["original_pm_macros"].encode()
    assert identity(macros)==mechanics["original_pm_macros_identity"]
    constants="".join(f".equ {k},{v}\n" for k,v in sorted(old["assembly_constants"].items())).encode()
    process="".join(f".equ {k},{v}\n" for k,v in sorted(proof["memory"]["original_constants"].items())).encode()
    units={"transport.S":constants+retained["transport.S"],"allocator.S":retained["allocator.S"],
        "adapter.S":captured[source/"definitions.S"]+process+macros+captured[source/"task.S"]
            +captured[source/"bridge.S"]+captured[Path(__file__).resolve().parent/"fixture.S"]}
    a.output.mkdir(parents=True,exist_ok=False);out=a.output.absolute()
    for name,raw in units.items():(out/name).write_bytes(raw)
    (out/"actor_constants.S").write_bytes(constants)
    commands=[]
    for name in units:
        argv=["/usr/bin/as","--64","-o",name[:-2]+".o",name]
        r=subprocess.run(argv,cwd=out,capture_output=True,timeout=20)
        commands.append(dict(argv=argv,exit=r.returncode,stdout=identity(r.stdout),stderr=identity(r.stderr)))
        assert r.returncode==0,r.stderr.decode(errors="replace")
    argv=["/usr/bin/ld","-nostdlib","-z","noexecstack","-e","fixture_call","-o","adapter.elf","transport.o","allocator.o","adapter.o"]
    r=subprocess.run(argv,cwd=out,capture_output=True,timeout=20)
    commands.append(dict(argv=argv,exit=r.returncode,stdout=identity(r.stdout),stderr=identity(r.stderr)))
    assert r.returncode==0,r.stderr.decode(errors="replace")
    image=(out/"adapter.elf").read_bytes();origin,segments,exports=elf(image)
    assert all(x.read_bytes()==raw for x,raw in captured.items())
    report=dict(schema="hepta.runtime.host-processes-public-transport.build.v2",status="PASS_BUILD",
        new_build_identity=True,original_transport_build=identity(traw),original_transport_build_path=str(transport),
        composition=identity(captured[source/"composition.json"]),composition_path=str(source/"composition.json"),
        source_inputs={str(x):identity(raw) for x,raw in captured.items()},
        linked_source_inputs={n:identity(raw) for n,raw in units.items()},
        actor_constants=identity(constants),actor_constant_values=old["assembly_constants"],
        actor_symbol_identity=dict(elf=old["actor"],path=old["actor_elf"],origin=old["actor_origin"],
            exports=old["actor_exports"],memory=old["actor_memory"]),
        transport_report={**old,"transport_elf":str(out/"adapter.elf"),"transport":identity(image),
            "transport_origin":origin,"transport_segments":segments,"transport_exports":exports},
        commands=commands,captured_inputs_rechecked=True,actual_native_capture_unchanged=True,
        outer_frontend_qualification_fixture=True,production_fixture_linked=False,
        duplicate_allocator_functions_required=False,full_public_service_qualified=False,public_registered=False)
    (out/"build.json").write_bytes(ENCODE(report))
    print(json.dumps(dict(status=report["status"],image=identity(image),exports=len(exports),
        product_source_unchanged=True)),flush=True)
if __name__=="__main__":main()
