#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact source, compiler and installed-configuration custody for native preflight."""
import ast
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
from types import ModuleType

P="authoring/public_process_v1/"
T="tests/hia_native/public_process_observation/"
PINS={T+"qualify_controller_startup.py":"320f47aa73d00ec89ac024fb23c887f15cdfb4202e41b8cacedc28a3d714d92b",
      T+"qualify_binding.py":"6ec2f84404b56bc3795bcee5dc0d9dc4871d2f3c8884488927106c3625446126",
      T+"build_observation_preflight.py":"48c42906828d3814b58814a21db80223f29a98439e4c457b01ba3d56bd3ef7d0",
      T+"qualify_installed_preflight.py":"92b9b4e8421aa1b2cd5cd18a8dc0676f4d01b95dd3e843a49e3c6c975e7c2048",
      "scripts/public_hia_service_compiler.py":"9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576",
      "scripts/hia_native_loader.py":"367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

class Guard:
    def __init__(self):self.raw={};self.absent=set()
    def capture(self,path,expected=None):
        path=Path(path).absolute();raw=path.read_bytes()
        if expected is not None:assert pin(raw)==expected,(str(path),pin(raw),expected)
        if path in self.raw:assert self.raw[path]==raw,("input changed",str(path))
        self.raw[path]=raw;return raw
    def missing(self,path):
        path=Path(path).absolute();assert not os.path.lexists(path);self.absent.add(path)
    def recheck(self):
        assert all(path.read_bytes()==raw for path,raw in self.raw.items()),"preflight input changed"
        assert all(not os.path.lexists(path) for path in self.absent),"absent preflight input appeared"
    def identities(self):return {str(path):pin(raw) for path,raw in self.raw.items()}

def member(root,name):
    assert isinstance(name,str) and not Path(name).is_absolute()
    path=(root/name).resolve(strict=True);path.relative_to(root);return path

def selected(raw,name,kind=ast.FunctionDef):
    if kind is ast.Assign:
        nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.Assign) and len(n.targets)==1
               and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name]
    else:nodes=[n for n in ast.parse(raw).body if isinstance(n,kind) and n.name==name and not n.decorator_list]
    assert len(nodes)==1,name
    node=nodes[0];return b"".join(raw.splitlines(keepends=True)[node.lineno-1:node.end_lineno])

def load(path,name,guard):
    raw=guard.capture(path);module=ModuleType(name);module.__file__=str(path)
    exec(compile(raw,str(path),"exec"),module.__dict__);return module

def python_closure(runtime,paths,guard):
    """Bind local imports and literal source references before executing them."""
    roots=(runtime/T,runtime/P,runtime/"scripts",runtime/"authoring/public_publication_v1")
    queue=list(paths);seen=set()
    while queue:
        path=Path(queue.pop()).resolve(strict=True)
        if path in seen:continue
        seen.add(path);raw=guard.capture(path)
        name=str(path.relative_to(runtime))
        if name in PINS:assert pin(raw)["sha256"]==PINS[name],name
        tree=ast.parse(raw)
        for node in ast.walk(tree):
            modules=[]
            if isinstance(node,ast.Import):modules=[alias.name.split(".")[0] for alias in node.names]
            if isinstance(node,ast.ImportFrom) and node.module:modules=[node.module.split(".")[0]]
            for module in modules:
                for root in roots:
                    candidate=root/(module+".py")
                    if candidate.is_file():queue.append(candidate)
            if isinstance(node,ast.Constant) and isinstance(node.value,str) and node.value.endswith((".py",".S",".h",".c",".pseudo",".hepta",".json",".rs")):
                for root in (runtime,path.parent,*roots):
                    candidate=root/node.value
                    if candidate.is_file() and candidate.resolve().is_relative_to(runtime):
                        if candidate.suffix==".py":queue.append(candidate)
                        else:guard.capture(candidate)
    return sorted(map(str,seen))

def check_loaded_modules(runtime,guard):
    rows=[]
    for name,module in list(sys.modules.items()):
        filename=getattr(module,"__file__",None)
        if not filename:continue
        path=Path(filename).absolute()
        if path.is_relative_to(runtime) and path.suffix==".py":
            assert path in guard.raw,("local module was not preread",name,str(path))
            guard.capture(path);rows.append(dict(module=name,path=str(path),identity=pin(guard.raw[path])))
    return rows

def loader(runtime,guard):
    scope=dict(json=json,hashlib=hashlib,ModuleType=ModuleType,ctypes=ctypes,mmap=mmap,
               __name__="preflight_exact_selected_loader")
    rows=[]
    for file,name,kind in ((T+"qualify_binding.py","sha",ast.FunctionDef),
        (T+"qualify_controller_startup.py","LOADER_PIN",ast.Assign),
        (T+"qualify_controller_startup.py","load_images",ast.FunctionDef),
        (T+"qualify_controller_startup.py","Guarded",ast.ClassDef),
        (T+"qualify_controller_startup.py","native_call",ast.FunctionDef)):
        path=runtime/file;raw=guard.capture(path);assert pin(raw)["sha256"]==PINS[file]
        part=selected(raw,name,kind);exec(compile(part,str(path),"exec"),scope)
        rows.append(dict(path=file,name=name,original=pin(raw),selected=pin(part)))
    return scope,rows

class Build:
    def __init__(self,output,guard):
        self.output=output;self.guard=guard;self.rows=[];self.tools={};self.selections={};self.path=os.environ.get("PATH")
        for name in ("as","ld","cc","readelf","nm"):
            chosen=shutil.which(name);assert chosen
            actual=Path(chosen).resolve(strict=True);raw=guard.capture(actual)
            self.tools[name]=actual;self.selections[name]=dict(selected=chosen,resolved=str(actual),identity=pin(raw))
        guard.capture(Path(sys.executable).resolve(strict=True))
    def run(self,label,argv,timeout=120):
        stdout=self.output/(label+".stdout");stderr=self.output/(label+".stderr");start=time.monotonic_ns()
        with stdout.open("xb") as out,stderr.open("xb") as err:
            p=subprocess.run(list(map(str,argv)),stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout)
        row=dict(argv=list(map(str,argv)),exit_code=p.returncode,timeout_seconds=timeout,
            elapsed_ns=time.monotonic_ns()-start,stdout=dict(path=str(stdout),identity=pin(self.guard.capture(stdout))),
            stderr=dict(path=str(stderr),identity=pin(self.guard.capture(stderr))))
        self.rows.append(row);assert p.returncode==0,(label,row)
        return stdout.read_bytes()
    def recheck(self):
        assert os.environ.get("PATH")==self.path
        for name,row in self.selections.items():
            assert shutil.which(name)==row["selected"] and str(Path(row["selected"]).resolve(strict=True))==row["resolved"]
        self.guard.recheck()

def components(runtime,hepta,root,receipt,guard):
    for name,row in receipt["components"].items():
        source=Path(row["source_path"])
        if source.is_absolute():source.relative_to(hepta)
        else:source=member(runtime,str(source))
        guard.capture(source,row["source"])
        path=member(root,row["manifest"]);metadata=json.loads(guard.capture(path,row["manifest_identity"]))
        assert metadata["source_sha256"]==row["source"]["sha256"]
        assert metadata["image_sha256"]==row["image_identity"]["sha256"]
        guard.capture(member(path.parent,metadata["source"]),row["source"])
        guard.capture(member(path.parent,metadata["image"]),row["image_identity"])
        dependency=json.loads(guard.capture(path.parent/"build.json"))["compiler_dependency"]
        assert dependency["admission"]==receipt["compiler_admission"]

def baseline(args,compiler,guard,build):
    root=args.baseline;runtime=args.runtime
    receipt_raw=guard.capture(root/"CONSTRUCTION.json");receipt=json.loads(receipt_raw)
    assert receipt["status"]=="PASS" and receipt["public_route_qualified"] is False
    path=runtime/(T+"build_observation_preflight.py");raw=guard.capture(path)
    assert pin(raw)["sha256"]==PINS[T+"build_observation_preflight.py"] and receipt["builder_source"]==pin(raw)
    original=load(path,"original_preflight_builder",guard)
    rows,symbols,public=original.selected_config(runtime)
    assert public==receipt["current_public_configuration_selection"]
    guard.capture(runtime/"scripts/public_nine_build.py",public)
    expected={"config_"+row[0] for row in rows}|{"preflight","params","binding","directory","profile","value","mkdir","errno","record_io","record","elf_linker"}
    assert set(receipt["components"])==expected and len(expected)==28
    source_names={"config_"+name:"native/"+stem+".hepta" for name,stem,_ in rows}
    source_names.update({name:P+"staged/public_process_observation_"+name+"_v1.hepta"
        for name in ("preflight","params","binding","directory","profile")})
    source_names.update(value="native/serde_json_span.hepta",mkdir="native/shell_capture_mkdir.hepta",
        errno="native/public_process_original_errno_v1.hepta",record_io="native/public_process_record_io_v1.hepta",
        record="native/public_process_record_v1.hepta",elf_linker=str(args.hepta/"examples/hia_bootstrap/elf_static_linker.hepta"))
    assert all(row["source_path"]==source_names[name] for name,row in receipt["components"].items())
    admission=json.loads(guard.capture(root/"COMPILER_ADMISSION.json",receipt["compiler_admission"]))
    for field in ("source_identity","compiler","profile"):assert admission[field]==compiler.authority[field]
    components(runtime,args.hepta,root,receipt,guard)
    installed_raw=guard.capture(root/"INSTALLED_CONFIG.json");installed=json.loads(installed_raw)
    assert installed["whole_original_adapter_inverse_exact"] and installed["actual_native_static_linker"]
    assert installed["allowed_queries"]==[6,16] and installed["public_route_qualified"] is False
    paths={}
    for name,row in receipt["components"].items():
        path=member(root,row["manifest"]);paths[name]=path.parent/json.loads(path.read_bytes())["image"]
    source,proof=original.configuration_boundary(runtime,paths,rows,symbols)
    # The original author records substitution pairs as tuples; its JSON
    # receipt necessarily reads them back as arrays. Compare that exact
    # serialization without changing either side's source or proof values.
    serialized_proof=json.loads(json.dumps(proof))
    for field in serialized_proof:assert serialized_proof[field]==installed[field],field
    assert guard.capture(root/"installed-config.S",installed["assembled_source"])==source.encode()
    obj=guard.capture(root/"installed-config.o",installed["object"])
    target=member(root,installed["executable"]);elf=guard.capture(target,installed["executable_identity"])
    replay=build.output/"original-installed-config-replay.S";replay.write_text(source);guard.capture(replay)
    rebuilt=build.output/"original-installed-config-replay.o"
    build.run("original-installed-config-assemble",[build.tools["as"],"--64",replay,"-o",rebuilt])
    assert guard.capture(rebuilt)==obj
    scope,selections=loader(runtime,guard);guard.recheck();images=scope["load_images"](runtime,root)
    try:
        entry=b"_start";wire=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
        assert pin(wire)==installed["link_request"]
        with scope["Guarded"](16<<20) as out,scope["Guarded"](64<<20) as work:
            used=scope["native_call"](images["elf_linker"],wire,out,work)
            assert 176<=used<=out.size
            assert out.read(used)==elf
    finally:
        for image in images.values():image.close()
    guard.recheck()
    return dict(path=str(root),construction=pin(receipt_raw),installed_configuration=pin(installed_raw),
        installed_executable=dict(path=str(target),identity=pin(elf)),
        selected_loader=selections,original_config_assembly_regenerated_byte_exact=True,
        original_config_object_reassembled_byte_exact=True,original_native_linker_replayed_byte_exact=True)

def structure(elf,build,guard):
    raw=guard.capture(elf)
    headers=build.run("native-program-headers",[build.tools["readelf"],"-lW",elf])
    dynamic=build.run("native-dynamic",[build.tools["readelf"],"-dW",elf])
    relocs=build.run("native-relocations",[build.tools["readelf"],"-rW",elf])
    build.run("native-sections",[build.tools["readelf"],"-SW",elf])
    build.run("native-symbols",[build.tools["nm"],"-an",elf])
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There is no dynamic section" in dynamic and b"There are no relocations" in relocs
    offset=struct.unpack_from("<Q",raw,40)[0];size,count,names=struct.unpack_from("<HHH",raw,58)
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,offset+i*size) for i in range(count)]
    table=raw[sections[names][4]:sections[names][4]+sections[names][5]]
    allocated=[(table[e[0]:].split(b"\0",1)[0].decode(),e[2],e[5]) for e in sections if e[2]&2 and e[5]]
    assert len(allocated)==1 and allocated[0][0]==".text" and allocated[0][1]==6,allocated
    return dict(identity=pin(raw),nonempty_allocated_sections=allocated,no_libc_TLS_or_writable_static_storage=True)
