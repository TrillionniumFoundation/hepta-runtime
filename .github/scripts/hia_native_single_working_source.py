"""Explicit single-working-copy historical source profile.

The default historical pipeline is untouched. This profile calls its original
admission functions and its complete base materializer/recipe/batch tail, but
implements six declared copy relations on one independently owned working tree.
It establishes source custody only. No native, Rust or installed gate is run.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import subprocess
import sys
import time
import types

PROFILE = "single-working-v1"
PREFIX = "tests/hia_native/historical_public58/"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github",
               "authoring", "vendor", "runtime_support", "qualification")
CURRENT_DIRECTORIES = ("native", "scripts", "src", "tests", ".github",
                       "authoring", "vendor", "runtime_support")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
READER_PINS = {"tests/hia_native/historical_public58/inode_source_projection.py":{"bytes":21164,"sha256":"ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc","git_blob":"729e85356bfeeda919bba80e278bf900859d16bf"},"tests/hia_native/historical_public58/workflow_source_projection.py":{"bytes":19172,"sha256":"db0774497cea2adcf79d913af303cc7617b8aa8d4659c95a50914f084c76d2ec","git_blob":"bdaa3f29a7757f7a914b4ca8ec255d42b6e1c276"},"tests/hia_native/historical_public58/upload_projection.py":{"bytes":17822,"sha256":"7659c2644f8601a3d72da08fc34095196fcd73343e09b34a5fe4ac910bc3d526","git_blob":"cd29b6991ada65c999172a16d624cfb34a5f28ae"},"tests/hia_native/historical_public58/public_routes_projection.py":{"bytes":14133,"sha256":"9ddec48957574652f8746ee34c2265b9ca00668f8d268a3c7bfaea4b16627ad1","git_blob":"4043a38dbc8ee2c3845505583283ab79f71ba32a"},"tests/hia_native/historical_public58/writer_projection.py":{"bytes":13163,"sha256":"87814848731d6c3fee2173ad0421a41ade3956753320616fffd8c791851b6bef","git_blob":"fdeaa3ad20478ab3721ad69e869ab1a22e2dce76"},"tests/hia_native/historical_public58/current_projection.py":{"bytes":14865,"sha256":"85d5995c7fefe666a769bb0b2aaeeab63ff7c7752aef4fdac270599083eee2c2","git_blob":"8c1bf012e413e6d139e45a41906d7b805f481539"},"tests/hia_native/historical_public58/materialize.py":{"bytes":29625,"sha256":"1514929fd5ba64584da8879bd5956f03652353cadf25c31346f53bd2253a515b","git_blob":"3745952327370bd5ae499484b130e0e8ac654ff5"},"tests/hia_native/historical_public58/recipe_projection.py":{"bytes":10812,"sha256":"a9260530b982fa90237512d394813729f8b7d68a43a633035a22f7e01bb2ad26","git_blob":"e79f0ddf76cd2ef7dbef9a82312981ee2c925b9f"},"tests/hia_native/historical_public58/batch_routing_projection.py":{"bytes":12118,"sha256":"3c83fb522dee2b972086146fbb606735755e2417d6ccc20076686e291be3f88a","git_blob":"91e984fc8a8c2b3fb8735ea8e265d61d25abb044"}}
AUTHORITY_PINS = {"INODE_PROJECTION.json":{"bytes":162623,"sha256":"0552a7f6896d6eb65ae6fae89f0a40e2b9a9e47dd2d61c39b93e9abf1d12f139","git_blob":"e6d392408cea5d5d63bb727a35bcbf6aa6fe5c67"},"CURRENT_PROJECTION.json":{"bytes":72066,"sha256":"1fc011c2453a78bda610914c69818190f5671124bfc16db0f4c5b5ef387c807f","git_blob":"60ea36c82e88130a816bd26c1c279baedf88aad7"},"UPLOAD_PROJECTION.json":{"bytes":6483,"sha256":"53d4974f782fc42110544990c9539803430ef657bc6eafb93e20866032bf484c","git_blob":"6c5da3e754dc25c3ffcb9495460f1c201247295c"},"PUBLIC_ROUTES_PROJECTION.json":{"bytes":16335,"sha256":"67ad106783db2223f8d962498c7dd997322fbd61996862f9d642cd995108bc52","git_blob":"6626cf21b22dfb43a7967f09b34beec51fe1185b"},"WRITER_PROJECTION.json":{"bytes":12954,"sha256":"93556d4d582eba8390d74e168e3d9a2455e51d37feb7f60a7c2105745b5e0907","git_blob":"2a7e21032fcbc32ff9883b60c6588cc67355dbe9"},"PROFILE.json":{"bytes":185820,"sha256":"37554113b92faca455a8d453d9845bb2286a331d0328f089aa3370a82524626f","git_blob":"457f409158827899df0a10dbabe638c2d5cdb9ef"},"RECIPE_PROFILE.json":{"bytes":18020,"sha256":"2f48464f6f26a8cdd2dd9d0cb13bf9249b9778960fb84f03362973896bce1629","git_blob":"7dacb0bde6bbdd79696ca20f9b3ac6dc78c9cb3d"},"BATCH_ROUTING_PROFILE.json":{"bytes":4363,"sha256":"c4b2ea13438dde42c430cf8ee9e5dfe944c2f1ae2e3c5bb9e8fa7bf77e3c4cc0","git_blob":"805fe14e5cfd2eac79ab226ac6d16fdcbfb3bf08"}}
RETAINED_WORKFLOW = {"bytes":18042,"sha256":"4200612d4a5c703f37f66d4aa398ac4cae653fe50909082d9d29f49d541bd75a"}
BASE_MATERIALIZER = {"bytes":25899,"sha256":"2611e2d63c5b89f9ef4b7d42522104d758be8e76faba1a06ef52a8c254d73c7e"}
WORK_SECONDS = 900
ACTIVE_DEADLINE = None
ACTIVE_OWNER = None

def require(ok, message):
    if not ok:
        raise ValueError(message)

def remaining():
    if ACTIVE_OWNER is not None and ACTIVE_OWNER.interrupted:
        raise InterruptedError("source profile interrupted")
    if ACTIVE_DEADLINE is not None:
        left = ACTIVE_DEADLINE - time.monotonic()
        if left <= 0:
            raise TimeoutError("single-working source profile exceeded original 900 seconds")
        return left
    return float("inf")

def pin(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def stamp(s):
    return {"dev":s.st_dev,"ino":s.st_ino,"mode":s.st_mode,"uid":s.st_uid,
            "nlink":s.st_nlink,"size":s.st_size,
            "mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}

def directory_identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid)

def parts(name):
    require(type(name) is str and name and "\0" not in name and "\\" not in name,
            "ordinary relative source name required")
    p = PurePosixPath(name)
    require(not p.is_absolute() and p.as_posix()==name
            and all(x not in ("",".","..") for x in p.parts),
            "normalized relative source name required")
    return p.parts

def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                       allow_nan=False)+"\n").encode()

def content_map(rows):
    return {n:{k:r[k] for k in ("bytes","sha256","git_blob","mode")} for n,r in rows.items()}

def is_selected(name, directories=DIRECTORIES):
    p = parts(name)
    return ((len(p)>1 and p[0] in directories) or (len(p)==1 and p[0] in ROOT_FILES))

class Tree:
    """Hold every root ancestor and open all descendants relative to held FDs."""
    def __init__(self, path):
        self.path = Path(path).absolute()
        require(str(self.path)==os.path.normpath(str(self.path)), "normalized absolute root")
        self.fds=[]; self.chain=[]
        try:
            fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            self.fds.append(fd)
            for name in self.path.parts[1:]:
                before=os.stat(name,dir_fd=fd,follow_symlinks=False)
                require(stat.S_ISDIR(before.st_mode),"root ancestor is not a directory")
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                self.fds.append(child)
                require(directory_identity(os.fstat(child))==directory_identity(before),
                        "root ancestor changed while opening")
                self.chain.append((fd,name,child,directory_identity(before)))
                fd=child
            self.fd=fd
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        for parent,name,child,identity in self.chain:
            require(directory_identity(os.fstat(child))==identity
                    and directory_identity(os.stat(name,dir_fd=parent,follow_symlinks=False))==identity,
                    "held root ancestor or named entry changed")

    def close(self):
        for fd in reversed(getattr(self,"fds",[])):
            os.close(fd)
        self.fds=[]

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()

    @contextlib.contextmanager
    def parent(self,name,create=False):
        items=parts(name); self.check()
        held=[]; links=[]; fd=self.fd
        try:
            for item in items[:-1]:
                if create:
                    try:
                        os.mkdir(item,0o700,dir_fd=fd)
                    except FileExistsError:
                        pass
                before=os.stat(item,dir_fd=fd,follow_symlinks=False)
                require(stat.S_ISDIR(before.st_mode) and before.st_uid==os.getuid(),
                        "owned ordinary descendant directory required")
                child=os.open(item,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                held.append(child)
                require(directory_identity(os.fstat(child))==directory_identity(before),
                        "descendant directory changed at open")
                links.append((fd,item,child,directory_identity(before)))
                fd=child
            yield fd,items[-1]
            for parent,item,child,identity in reversed(links):
                require(directory_identity(os.fstat(child))==identity
                        and directory_identity(os.stat(item,dir_fd=parent,follow_symlinks=False))==identity,
                        "held descendant or named parent changed")
            self.check()
        finally:
            for child in reversed(held):
                os.close(child)

    def _read(self,parent,name,relative,*,keep=False,sink=None):
        remaining()
        before=os.stat(name,dir_fd=parent,follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid()
                and before.st_nlink==1, "owned singly-linked ordinary source required: "+relative)
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            require(stamp(os.fstat(fd))==stamp(before),"source changed at open: "+relative)
            if keep:
                require(before.st_size<=16*1024*1024,"bounded complete source byte capture")
            h=hashlib.sha256()
            g=hashlib.sha1(b"blob "+str(before.st_size).encode()+b"\0")
            chunks=[]; total=0
            while True:
                remaining()
                block=os.read(fd,1024*1024)
                if not block:
                    break
                total+=len(block)
                require(total<=before.st_size,"source grew during read")
                h.update(block);g.update(block)
                if keep:chunks.append(block)
                if sink is not None:sink(block)
            after=os.fstat(fd)
            require(total==before.st_size and stamp(after)==stamp(before)
                    and stamp(os.stat(name,dir_fd=parent,follow_symlinks=False))==stamp(before),
                    "source changed during complete read: "+relative)
            return {"bytes":total,"sha256":h.hexdigest(),"git_blob":g.hexdigest(),
                    "mode":stat.S_IMODE(before.st_mode),"stat":stamp(before)}, b"".join(chunks)
        finally:
            os.close(fd)

    def raw(self,name,expected=None):
        with self.parent(name) as (parent,leaf):
            parent_before=stamp(os.fstat(parent))
            row,raw=self._read(parent,leaf,name,keep=True)
            require(stamp(os.fstat(parent))==parent_before,"source parent changed during read")
        if expected is not None:
            require(all(row[k]==v for k,v in expected.items()),"complete source pin differs: "+name)
        return raw,row

    def scan(self,*,directories=DIRECTORIES,visit=None):
        self.check(); result={}
        def walk(fd,prefix,root=False):
            remaining(); before=stamp(os.fstat(fd)); names=sorted(os.listdir(fd))
            for name in names:
                if name=="__pycache__" or name.endswith(".pyc"):
                    continue
                if root and name not in directories and name not in ROOT_FILES:
                    continue
                relative=prefix+name
                st=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    require(not root or name in directories,"root file is a directory")
                    require(st.st_uid==os.getuid(),"owned source directory required")
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        require(stamp(os.fstat(child))==stamp(st),"directory changed at open")
                        walk(child,relative+"/")
                        require(stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))==stamp(st)
                                and stamp(os.fstat(child))==stamp(st),"directory changed during traversal")
                    finally:
                        os.close(child)
                else:
                    require(not root or name in ROOT_FILES,"source directory is not a directory")
                    if visit is None:
                        row,_=self._read(fd,name,relative)
                    else:
                        row=visit(self,fd,name,relative)
                    result[relative]=row
            require(sorted(os.listdir(fd))==names and stamp(os.fstat(fd))==before,
                    "complete source directory changed during traversal")
        walk(self.fd,"",True)
        self.check()
        return dict(sorted(result.items()))

    def create(self,name,raw,mode=0o600):
        require(type(raw) is bytes and 0<=mode<=0o777,"ordinary new bytes and mode")
        with self.parent(name,create=True) as (parent,leaf):
            fd=os.open(leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                at=0
                while at<len(raw):
                    remaining();n=os.write(fd,raw[at:]);require(n>0,"short evidence write");at+=n
                os.fchmod(fd,mode);os.fsync(fd)
            finally:
                os.close(fd)
        _,got=self.raw(name)
        require({k:got[k] for k in ("bytes","sha256","git_blob")}==pin(raw)
                and got["mode"]==mode,"new file full readback differs")
        return got

    def replace(self,name,raw,mode,expected):
        require(type(raw) is bytes,"complete replacement bytes")
        with self.parent(name) as (parent,leaf):
            current,_=self._read(parent,leaf,name)
            require(current==expected,"replacement preimage or identity changed: "+name)
            temporary=".single-working-"+str(os.getpid())+"-"+hashlib.sha256(name.encode()).hexdigest()
            fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                at=0
                while at<len(raw):
                    remaining();n=os.write(fd,raw[at:]);require(n>0,"short replacement write");at+=n
                os.fchmod(fd,mode);os.fsync(fd)
                require(stamp(os.stat(leaf,dir_fd=parent,follow_symlinks=False))==expected["stat"],
                        "replacement leaf changed before commit")
                os.replace(temporary,leaf,src_dir_fd=parent,dst_dir_fd=parent)
                os.fsync(parent)
            finally:
                os.close(fd)
                try:os.unlink(temporary,dir_fd=parent)
                except FileNotFoundError:pass
        _,row=self.raw(name)
        require(content_map({name:row})[name]=={**pin(raw),"mode":mode},
                "complete replacement readback differs")

    def remove(self,name,expected):
        with self.parent(name) as (parent,leaf):
            current,_=self._read(parent,leaf,name)
            require(current==expected,"deleted input preimage changed: "+name)
            require(stamp(os.stat(leaf,dir_fd=parent,follow_symlinks=False))==expected["stat"],
                    "deleted leaf replaced")
            os.unlink(leaf,dir_fd=parent)
            try:os.stat(leaf,dir_fd=parent,follow_symlinks=False)
            except FileNotFoundError:pass
            else:raise ValueError("deleted input reappeared")
            os.fsync(parent)

def fresh_directory(path):
    path=Path(path).absolute()
    require(path.name not in ("",".",".."),"named private directory")
    with Tree(path.parent) as parent:
        os.mkdir(path.name,0o700,dir_fd=parent.fd)
        parent.check()
    return path

def clone_once(source,destination):
    def copy(tree,parent,leaf,name):
        with destination.parent(name,create=True) as (out_parent,out_leaf):
            out=os.open(out_leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                        0o600,dir_fd=out_parent)
            try:
                def sink(block):
                    at=0
                    while at<len(block):
                        n=os.write(out,block[at:]);require(n>0,"short private copy");at+=n
                row,_=tree._read(parent,leaf,name,sink=sink)
                os.fchmod(out,row["mode"])
                require((os.fstat(out).st_dev,os.fstat(out).st_ino)!=(row["stat"]["dev"],row["stat"]["ino"]),
                        "source copy must have a distinct inode")
            finally:
                os.close(out)
        return row
    before=source.scan(visit=copy)
    after=destination.scan()
    require(content_map(before)==content_map(after),"complete fresh source copy differs")
    return before,after

def save(evidence,name,value):
    raw=canonical(value)
    compressed=gzip.compress(raw,mtime=0)
    got=evidence.create(name+".json.gz",compressed)
    return {"path":str(evidence.path/(name+".json.gz")),
            **{k:got[k] for k in ("bytes","sha256","git_blob")},
            "decoded":pin(raw)}

def load_module(tree,name,expected):
    raw,_=tree.raw(name,expected)
    module=types.ModuleType("single_working_original_"+hashlib.sha256(name.encode()).hexdigest())
    module.__file__=str(tree.path/name)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module

def capture_replacement(tree,before,name,fixture,identity,mode=None):
    require(name in before,"replacement target absent")
    raw,row=tree.raw(fixture,identity)
    require(fixture in before and row==before[fixture],"replacement fixture changed after complete snapshot")
    _,old=tree.raw(name)
    require(old==before[name],"replacement target changed after complete snapshot")
    return raw,before[name]["mode"] if mode is None else mode

def apply_relation(tree,evidence,label,before,replacements,deleted,expected):
    require(set(replacements)<=set(before) and set(deleted)<=set(before)
            and not set(replacements)&set(deleted),"declared disjoint mutation domain")
    derived=content_map(before)
    for name in deleted:del derived[name]
    for name,(raw,mode) in replacements.items():derived[name]={**pin(raw),"mode":mode}
    require(derived==expected,"declared complete relation omits or changes an input")
    for name in sorted(set(replacements)|set(deleted)):
        raw,row=tree.raw(name)
        require(row==before[name],"relation preimage changed")
        evidence.create(label+"/preimages/"+name,raw,0o400)
    for name,(raw,mode) in sorted(replacements.items()):
        tree.replace(name,raw,mode,before[name])
    for name in sorted(deleted):
        tree.remove(name,before[name])
    after=tree.scan()
    require(content_map(after)==expected,"complete postimage files/bytes/modes differ")
    untouched=set(before)-set(replacements)-set(deleted)
    require(all(after[n]==before[n] for n in untouched),"unrelated physical input changed during relation")
    entry={"stage":label,"input_files":before,"output_files":after,
           "restored_paths":sorted(replacements),"excluded_paths":sorted(deleted),
           "original_admission_used":True,"original_copy_project_or_verify_called":False}
    return after,save(evidence,label,entry)

def fixed_source_readers(tree):
    for name,identity in READER_PINS.items():
        tree.raw(name,identity)
    for name,identity in AUTHORITY_PINS.items():
        tree.raw(PREFIX+name,identity)

def six_relations(tree,evidence):
    fixed_source_readers(tree)
    stages=[]
    # 1. Inode graph: original admission and exact retained entry fixtures.
    before=tree.scan()
    inode=load_module(tree,PREFIX+"inode_source_projection.py",READER_PINS[PREFIX+"inode_source_projection.py"])
    value,_,retained=inode.admit(tree.path)
    expected=inode.expected_inventory(content_map(before),value,tree.path)
    replacements={}
    for name in sorted(set(value["restore"])|set(value["entry_originals"])):
        fixture=(inode.FIXTURE/Path(name)).as_posix()
        identity=expected[name]
        replacements[name]=capture_replacement(tree,before,name,fixture,
                        {k:identity[k] for k in ("bytes","sha256","git_blob")},identity["mode"])
    after,receipt=apply_relation(tree,evidence,"01-inode",before,replacements,
                                set(value["exclude_current_bound"]),expected)
    inode.check_retained(tree.path,value,retained)
    stages.append(receipt)
    # 2. Workflow: load its exact restored original self-bound implementation.
    before=tree.scan()
    require(before==after,"inode post-admission changed working source")
    workflow=load_module(tree,PREFIX+"workflow_source_projection.py",RETAINED_WORKFLOW)
    upload,routes,writer,current=workflow.readers(tree.path)
    restores=workflow.replacements(tree.path,current)
    expected=content_map(before);replacements={}
    for name,raw in restores.items():
        replacements[name]=(raw,before[name]["mode"])
        expected[name]={**pin(raw),"mode":before[name]["mode"]}
    after,receipt=apply_relation(tree,evidence,"02-workflow",before,replacements,set(),expected)
    stages.append(receipt)
    # 3. Upload. Capture the original recipe and batch authorities at public190.
    before=tree.scan();require(before==after,"workflow inputs changed")
    routes,writer,current,value=upload.admit(tree.path)
    expected=upload.projected_snapshot(content_map(before),value)
    replacements={}
    for name,row in value["restore"].items():
        replacements[name]=capture_replacement(tree,before,name,row["fixture"],row["retained"])
    name=upload.MATERIALIZER.as_posix()
    replacements[name]=capture_replacement(tree,before,name,upload.MATERIALIZER_FIXTURE.as_posix(),
                                           value["original_materializer"]["retained"])
    after,receipt=apply_relation(tree,evidence,"03-upload",before,replacements,
                                set(value["exclude_native_sources"]),expected)
    stages.append(receipt)
    materializer=load_module(tree,PREFIX+"materialize.py",BASE_MATERIALIZER)
    recipe,recipe_reader=materializer.load_recipe_reader(tree.path)
    recipe.authority(tree.path,recipe_reader)
    batch,batch_reader=materializer.load_batch_routing_reader(tree.path)
    batch.authority(tree.path,batch_reader)
    # 4 and 5. Each original admission still reads its complete current closure.
    for label,module in (("04-public-routes",routes),("05-writer",writer)):
        before=tree.scan();require(before==after,"previous layer inputs changed")
        admitted=module.admit(tree.path)
        value=admitted[-1]
        expected=content_map(before);replacements={}
        for name,row in value["restore"].items():
            replacements[name]=capture_replacement(tree,before,name,row["fixture"],row["retained"])
            expected[name]={**row["retained"],"mode":before[name]["mode"]}
        deleted=set(value["exclude_native_sources"])
        for name in deleted:del expected[name]
        after,receipt=apply_relation(tree,evidence,label,before,replacements,deleted,expected)
        stages.append(receipt)
    # 6. Original current.selected omits asm and qualification entirely.
    before=tree.scan();require(before==after,"writer inputs changed")
    value=current.admit_current(tree.path)
    selected=current.selected(tree.path)
    require(selected=={n for n in before if is_selected(n,CURRENT_DIRECTORIES)},
            "original complete current selection differs")
    expected={n:r for n,r in content_map(before).items() if n in selected}
    replacements={}
    for name,row in value["restore"].items():
        fixture=(current.FIXTURE/Path(name)).as_posix()
        replacements[name]=capture_replacement(tree,before,name,fixture,row["profile"])
        expected[name]={**row["profile"],"mode":before[name]["mode"]}
    deleted=set(before)-selected
    for name in value["exclude_new_native_sources"]:
        del expected[name];deleted.add(name)
    after,receipt=apply_relation(tree,evidence,"06-current",before,replacements,deleted,expected)
    stages.append(receipt)
    # Removing source files may leave empty directories; base selects exact files.
    fixed={n:READER_PINS[n] for n in READER_PINS
           if not n.endswith(("materialize.py","workflow_source_projection.py"))}
    for name,identity in fixed.items():tree.raw(name,identity)
    tree.raw(PREFIX+"materialize.py",BASE_MATERIALIZER)
    tree.raw(PREFIX+"workflow_source_projection.py",RETAINED_WORKFLOW)
    return stages,after,materializer,recipe,recipe_reader,batch,batch_reader

def proc_table():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / "stat").read_text()
            tail = raw[raw.rfind(")") + 2:].split()
            result[int(path.name)] = {"ppid": int(tail[1]), "start_ticks": int(tail[19])}
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


class Owner:
    """Linux subreaper with pidfd-scoped cancellation, including new sessions."""

    def __init__(self):
        require(sys.platform == "linux" and hasattr(os, "pidfd_open")
                and hasattr(signal, "pidfd_send_signal"), "Linux pidfd process ownership is required")
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(36, 1, 0, 0, 0) == 0, "cannot enable child subreaper")
        self.processes = {}
        self.direct_pidfds = {}
        self.live = {}
        self.events = []
        self.interrupted = None
        self.observed_echild = False
        self.next_observation = 0.0
        self.handlers = {}
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.handlers[signum] = signal.signal(signum, self.on_signal)

    def on_signal(self, signum, _frame):
        if self.interrupted is None:
            self.interrupted = signum
            self.events.append({"kind": "interrupted", "signal": signum, "at_ns": time.monotonic_ns()})

    def launch(self, name, command, evidence, *, cwd=None, env=None):
        require(not self.interrupted, "preparation interrupted before child launch")
        with (evidence / (name + ".stdout")).open("xb") as stdout, (evidence / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     start_new_session=True, cwd=cwd, env=env)
        self.processes[child.pid] = child
        # This direct child cannot be reaped or have its PID reused before our
        # first tick. Hold its kernel identity even if /proc observation fails.
        self.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
        self.observed_echild = False
        self.events.append({"kind": "started", "name": name, "pid": child.pid, "command": list(command),
                            "at_ns": time.monotonic_ns()})
        return child

    def observe(self):
        table = proc_table()
        owned = {os.getpid()}
        while True:
            more = {pid for pid, row in table.items() if row["ppid"] in owned} - owned
            if not more:
                break
            owned.update(more)
        owned.discard(os.getpid())
        for key, descriptor in list(self.live.items()):
            if key[0] not in table or table[key[0]]["start_ticks"] != key[1]:
                os.close(descriptor)
                del self.live[key]
        for pid in owned:
            key = (pid, table[pid]["start_ticks"])
            if key in self.live:
                continue
            descriptor = None
            try:
                descriptor = os.pidfd_open(pid)
                raw = (Path("/proc") / str(pid) / "stat").read_text()
                start = int(raw[raw.rfind(")") + 2:].split()[19])
                if start != key[1]:
                    os.close(descriptor)
                    continue
                self.live[key] = descriptor
            except (FileNotFoundError, ProcessLookupError):
                if descriptor is not None:
                    # A pidfd opened immediately before process exit still belongs
                    # to that process; close it without targeting a reused PID.
                    if descriptor not in self.live.values():
                        os.close(descriptor)
        return owned

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                self.observed_echild = True
                return
            if pid == 0:
                self.observed_echild = False
                return
            code = os.waitstatus_to_exitcode(status)
            if pid in self.processes:
                self.processes[pid].returncode = code
            self.events.append({"kind": "reaped", "pid": pid, "returncode": code,
                                "at_ns": time.monotonic_ns()})

    def tick(self):
        self.reap()
        if time.monotonic() >= self.next_observation:
            self.observe()
            self.next_observation = time.monotonic() + 0.2

    def cleanup(self):
        started = time.monotonic()
        errors = []
        sent = set()
        remaining = None
        def failed(error):
            message = type(error).__name__ + ": " + str(error)
            if message not in errors:
                errors.append(message)
        while time.monotonic() - started < 3:
            try:
                self.reap()
            except BaseException as error:
                failed(error)
            if self.observed_echild:
                break
            try:
                remaining = sorted(self.observe())
            except BaseException as error:
                failed(error)
                remaining = None
            signum = signal.SIGTERM if time.monotonic() - started < 0.25 else signal.SIGKILL
            known = {(pid, None): fd for pid, fd in self.direct_pidfds.items()}
            known.update(self.live)
            for key, descriptor in list(known.items()):
                if (key, signum) in sent:
                    continue
                try:
                    signal.pidfd_send_signal(descriptor, signum)
                    sent.add((key, signum))
                    self.events.append({"kind": "cleanup_signal", "pid": key[0], "start_ticks": key[1],
                                        "signal": signum, "at_ns": time.monotonic_ns()})
                except ProcessLookupError:
                    pass
                except OSError as error:
                    failed(error)
            time.sleep(0.02)
        try:
            self.reap()
        except BaseException as error:
            failed(error)
        try:
            remaining = sorted(self.observe())
        except BaseException as error:
            failed(error)
            remaining = None
        return {"complete": self.observed_echild and not errors, "observed_echild": self.observed_echild,
                "elapsed_seconds": time.monotonic() - started, "cleanup_seconds": 3,
                "remaining_children": remaining, "errors": errors}

    def close(self):
        try:
            for descriptor in (*self.live.values(), *self.direct_pidfds.values()):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.live.clear()
            self.direct_pidfds.clear()
        finally:
            for signum, handler in self.handlers.items():
                signal.signal(signum, handler)


def original_base(tree,output,evidence,owner):
    command=[sys.executable,"-I","-B",str(tree.path/PREFIX/"materialize.py"),
             "--source",str(tree.path),"--output",str(output)]
    child=owner.launch("original-base",command,evidence.path,cwd=tree.path)
    while child.returncode is None:
        remaining();owner.tick();time.sleep(min(0.02,remaining()))
    require(child.returncode==0 and owner.observed_echild,
            "original base materializer failed or retained descendants")
    stdout,_=evidence.raw("original-base.stdout")
    stderr,stderr_row=evidence.raw("original-base.stderr")
    require(not stderr,"original base materializer stderr is not empty")
    result=json.loads(stdout)
    require(type(result) is dict and result.get("status")=="SOURCE_PROFILE_MATERIALIZED",
            "original base materializer receipt differs")
    return result,{"command":command,"returncode":child.returncode,
                   "stdout":pin(stdout),"stderr":pin(stderr)}

def alarm(_signum,_frame):
    raise TimeoutError("single-working source profile original 900-second deadline")

def execute(source,output):
    global ACTIVE_DEADLINE,ACTIVE_OWNER
    started=time.monotonic();ACTIVE_DEADLINE=started+WORK_SECONDS
    source=Path(source).absolute();output=Path(output).absolute()
    working=output.with_name(output.name+".single-working")
    evidence_path=output.with_name(output.name+".single-working-evidence")
    require(not output.is_relative_to(source) and not source.is_relative_to(output)
            and not working.is_relative_to(source) and not evidence_path.is_relative_to(source),
            "independent private output namespace required")
    for p in (output,working,evidence_path):
        require(not os.path.lexists(p),"create-only output already exists")
    require(sys.flags.isolated==1 and sys.flags.optimize==0 and sys.dont_write_bytecode,
            "single-working profile requires -I -B with assertions")
    old_alarm=signal.signal(signal.SIGALRM,alarm)
    signal.setitimer(signal.ITIMER_REAL,WORK_SECONDS)
    owner=None;error=None;cleanup=None;result=None
    report={"profile":PROFILE,"status":"HOLD","native_or_rust_executed":False,
            "historical_pass_relabelled":False,"whole_runtime_qualified":False,
            "installed_qualified":False,"work_seconds":WORK_SECONDS,"cleanup_seconds":3}
    evidence=None
    try:
        fresh_directory(evidence_path);evidence=Tree(evidence_path)
        fresh_directory(working)
        owner=Owner();ACTIVE_OWNER=owner
        with Tree(source) as original,Tree(working) as work:
            before,copy=clone_once(original,work)
            original_inventory=save(evidence,"original-source-before",before)
            copy_inventory=save(evidence,"working-copy",copy)
            stages,retained,materializer,recipe,recipe_reader,batch,batch_reader=six_relations(work,evidence)
            result,base=original_base(work,output,evidence,owner)
            result["original_recipe_projection"]=recipe.project(output,recipe_reader)
            result["original_batch_routing_projection"]=batch.project(output,batch_reader)
            materializer.verify_materialized(output)
            remaining()
            with Tree(output) as final:
                final_rows=final.scan()
                final_inventory=save(evidence,"complete-final-source",final_rows)
            work_after=work.scan()
            require(work_after==retained,"complete retained working input changed during original base/tail")
            after=original.scan()
            require(after==before,"complete original source bytes or eight-field identity changed")
            after_inventory=save(evidence,"original-source-after",after)
            report={"schema":"hepta.runtime.historical-single-working-source.v1",
                    "status":"SINGLE_WORKING_SOURCE_MATERIALIZED","profile":PROFILE,
                    "source":str(source),"working":str(working),"output":str(output),
                    "source_before":original_inventory,"source_after":after_inventory,
                    "fresh_working_copy":copy_inventory,"stages":stages,
                    "original_base":base,"complete_final_source":final_inventory,
                    "source_files":len(before),"final_files":len(final_rows),
                    "all_source_eight_field_identities_unchanged":True,
                    "original_admission_and_base_recipe_batch_executed":True,
                    "original_copy_projection_entrypoints_executed":False,
                    "native_or_rust_executed":False,"historical_pass_relabelled":False,
                    "whole_runtime_qualified":False,"installed_qualified":False,
                    "work_seconds":WORK_SECONDS,"cleanup_seconds":3}
    except BaseException as caught:
        error=caught
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,old_alarm)
        ACTIVE_OWNER=None
        if owner is not None:
            try:cleanup=owner.cleanup()
            finally:owner.close()
    report.update(elapsed_seconds=time.monotonic()-started,
                  cleanup=cleanup,owner_events=owner.events if owner else [],
                  error=None if error is None else type(error).__name__+": "+str(error))
    ok=error is None and cleanup is not None and cleanup["complete"]
    if not ok:report["status"]="HOLD"
    try:
        if evidence is not None:
            # Failure custody is not discarded merely because the work deadline expired.
            deadline=ACTIVE_DEADLINE;ACTIVE_DEADLINE=None
            receipt=evidence.create("report.json",canonical(report))
            ACTIVE_DEADLINE=deadline
            if ok:
                remaining()
                result["single_working_source_profile"]={**report,"receipt":pin(canonical(report))}
                print(json.dumps(result,sort_keys=True),flush=True)
                remaining()
            else:
                print(json.dumps({"status":"HOLD","report":str(evidence.path/"report.json"),
                                  "error":report["error"]},sort_keys=True),flush=True)
        if ok:return 0
        return 1
    except BaseException as late:
        if evidence is not None:
            ACTIVE_DEADLINE=None
            late_report={"status":"HOLD","error":type(late).__name__+": "+str(late),
                         "work_seconds":WORK_SECONDS,"elapsed_seconds":time.monotonic()-started,
                         "report_must_not_be_admitted":True,"whole_runtime_qualified":False}
            evidence.create("late-outcome.json",canonical(late_report))
        return 1
    finally:
        ACTIVE_DEADLINE=None
        if evidence is not None:evidence.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",choices=(PROFILE,),required=True)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    return execute(args.source,args.output)

if __name__=="__main__":
    raise SystemExit(main())
