"""Closed, source-bound primitives for the independent disposable CI harness."""
from __future__ import annotations
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types

RUNTIME = {'commit': '3fd632b7da24959d0fffeff05c463baacfa9ffb5', 'tree': '4df53d2f528271dad507e17a804e91fb31d87c64', 'file_count': 11702, 'file_bytes': 472176422}
CORE={"commit":"c55348220e0195db2ba6c14cf171e3a92dbe392d","tree":"3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1","file_count":4781,"file_bytes":147949023}
DRIVER_REL="tools/native_read_installed_qualification/qualify_real_rust_installed_native_read.py"
DRIVER_PIN={"bytes":32522,"sha256":"b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2"}
OWNER_REL="tools/hia_selfhost_process_owner.py"
OWNER_PIN={"bytes":21476,"sha256":"415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"}
B3_PIN={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
CORE_ROWS_PIN={"bytes":1183052,"sha256":"edcc4cebf0ca31c4bb7fd2036daee0151db8e5144f4f67dfcbbc0ad115c5e553"}
RUNTIME_ROWS_PIN = {'bytes': 3129969, 'sha256': '14e103c5f37d5921bb9c610584bc57b6e66d92c896297e3dc1f53b9926bf9b7c'}
ORIGINAL_DIR="qualification/native_read_installed_ci/originals"
def require(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def data_pin(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def wire(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()
def pretty(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode()
def unique(items):
    out={}
    for name,value in items:
        require(name not in out,"duplicate JSON member")
        out[name]=value
    return out
def decode(raw):
    def invalid(value):raise ValueError("nonfinite JSON "+value)
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def closed(value,keys,label):
    require(type(value)is dict and set(value)==set(keys),"closed "+label+" required")
    return value
def absolute(value):
    require(type(value)is str and value and not any(c in value for c in "\0\r\n"),"absolute path text required")
    path=Path(value)
    require(path.is_absolute()and str(path)==os.path.normpath(value),"canonical absolute path required")
    for p in (*path.parents,path):
        require(not p.is_symlink(),"path or ancestor is a symlink")
    return path
def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def capture(path,cap,expected=None,links=1):
    path=absolute(str(path))
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode)and 0<=before.st_size<=cap,"bounded regular input required")
    if links is not None:require(before.st_nlink==links,"input link count differs")
    if expected is not None:require(type(expected["bytes"])is int and before.st_size==expected["bytes"],"input size differs")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    primary=None
    try:
        require(stamp(os.fstat(fd))==stamp(before),"input changed before open")
        pieces=[];left=before.st_size
        while left:
            piece=os.read(fd,min(65536,left));require(piece,"short input")
            pieces.append(piece);left-=len(piece)
        raw=b"".join(pieces)
        require(not os.read(fd,1)and stamp(os.fstat(fd))==stamp(before)==stamp(path.lstat()),"input changed during capture")
        if expected is not None:require(data_pin(raw)=={k:expected[k]for k in("bytes","sha256")},"full input pin differs")
        return raw,stamp(before)
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("input close: "+repr(error))
def publish(path,raw,mode=0o400):
    path=absolute(str(path));require(type(raw)is bytes,"publication bytes required")
    require(path.parent.is_dir(),"publication parent missing")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    primary=None
    try:
        at=0
        while at<len(raw):
            n=os.write(fd,raw[at:]);require(n>0,"incomplete publication");at+=n
        os.fsync(fd)
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("publication close: "+repr(error))
    parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);primary=None
    try:os.fsync(parent)
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(parent)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("directory close: "+repr(error))
    retained,physical=capture(path,max(len(raw),1),data_pin(raw))
    require(retained==raw,"publication readback differs")
    return {"path":str(path),**data_pin(raw)}
class Capture:
    def __init__(self):self.files={};self.modules=[]
    def read(self,path,expected=None,cap=64<<20,links=1):
        raw,identity=capture(path,cap,expected,links)
        path=str(absolute(str(path)))
        if path in self.files:
            old,physical,oldlinks=self.files[path]
            require(raw==old and identity==physical and links==oldlinks,"captured input changed")
        else:self.files[path]=(raw,identity,links)
        return raw
    def pin(self,path,cap=64<<20,links=1):
        return {"path":str(absolute(str(path))),**data_pin(self.read(path,cap=cap,links=links))}
    def reference(self,row,cap=64<<20,links=1):
        closed(row,("path","bytes","sha256"),"external reference")
        return self.read(row["path"],row,cap,links)
    def module(self,path,name,expected=None):
        raw=self.read(path,expected,cap=1<<20)
        require(name not in sys.modules,"private module already loaded")
        module=types.ModuleType(name);module.__file__=str(path);module.__package__=""
        sys.modules[name]=module
        self.modules.append((name,module,str(path)))
        exec(compile(raw,str(path),"exec",dont_inherit=True,optimize=0),module.__dict__)
        return module
    def recheck(self):
        for path,(raw,identity,links)in self.files.items():
            now,physical=capture(path,max(len(raw),1),data_pin(raw),links)
            require(now==raw and physical==identity,"captured input changed: "+path)
        for name,module,path in self.modules:
            require(sys.modules.get(name)is module and module.__name__==name and module.__file__==path,"private module origin changed")
    def rows(self):
        return {path:{**data_pin(raw),"physical":list(identity)}for path,(raw,identity,_)in self.files.items()}
def selected_source(path,kind):
    expected={"runtime":RUNTIME,"core":CORE}[kind]
    return {"path":str(absolute(str(path))),**{k:expected[k]for k in("commit","tree","file_count")}}
def source_rows(snapshot):
    rows={row["path"]:{key:row[key]for key in("blob","bytes","mode","sha256")}for row in snapshot["manifest"]}
    require(len(rows)==snapshot["file_count"]and sum(x["bytes"]for x in rows.values())==snapshot["file_bytes"],"complete source row inventory")
    return rows
def source_driver(captures,runtime):
    return captures.module(Path(runtime)/DRIVER_REL,"_ci_original_source_consumer",DRIVER_PIN)
def metadata_rebind(raw,changes):
    """Replace only complete top-level assignments; retain an exact inverse."""
    require(type(raw)is bytes and type(changes)is dict and changes,"explicit metadata replacements required")
    tree=ast.parse(raw);lines=raw.splitlines(keepends=True);offsets=[0]
    for line in lines:offsets.append(offsets[-1]+len(line))
    nodes={}
    for node in tree.body:
        if isinstance(node,ast.Assign)and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in changes:
                require(name not in nodes,"ambiguous metadata assignment")
                nodes[name]=node
    require(set(nodes)==set(changes),"declared metadata assignment absent")
    spans=[]
    for name,node in nodes.items():
        start=offsets[node.lineno-1]+node.col_offset;end=offsets[node.end_lineno-1]+node.end_col_offset
        replacement=(name+" = "+changes[name]).encode()
        parsed=ast.parse(replacement)
        require(len(parsed.body)==1 and isinstance(parsed.body[0],ast.Assign)
            and parsed.body[0].targets[0].id==name,"one replacement assignment required")
        spans.append((start,end,name,raw[start:end],replacement))
    spans.sort()
    require(all(spans[i-1][1]<=spans[i][0]for i in range(1,len(spans))),"overlapping metadata replacement")
    out=raw
    for start,end,_,_,new in reversed(spans):out=out[:start]+new+out[end:]
    reverse=out
    shift=0;relations=[]
    for start,end,name,old,new in spans:
        at=start+shift;relations.append({"name":name,"offset":at,"old":old.decode(),"new":new.decode()});shift+=len(new)-(end-start)
    for row in reversed(relations):
        at=row["offset"];new=row["new"].encode();old=row["old"].encode()
        require(reverse[at:at+len(new)]==new,"replacement inverse anchor differs")
        reverse=reverse[:at]+old+reverse[at+len(new):]
    require(reverse==raw,"complete metadata inverse differs")
    edited=ast.parse(out)
    for oldnode,newnode in zip(tree.body,edited.body):
        if isinstance(oldnode,ast.Assign)and len(oldnode.targets)==1 and isinstance(oldnode.targets[0],ast.Name)and oldnode.targets[0].id in changes:
            continue
        require(ast.dump(oldnode,include_attributes=False)==ast.dump(newnode,include_attributes=False),"non-metadata AST changed")
    require(len(tree.body)==len(edited.body),"metadata projection changed statement inventory")
    return out,{"original":data_pin(raw),"projected":data_pin(out),"changes":relations,
        "full_inverse_bytes_equal":True,"all_other_AST_equal":True}
def literal_assignments(raw):
    values={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign)and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            try:values[node.targets[0].id]=ast.literal_eval(node.value)
            except (ValueError,TypeError,SyntaxError):pass
    return values
def replace_pin_value(value,pins):
    if type(value)is dict:
        if set(value)=={"bytes","sha256"}and type(value.get("sha256"))is str and value["sha256"]in pins:
            old,new=pins[value["sha256"]]
            require(value==old,"source pin digest collision with different extent")
            return dict(new)
        return {k:replace_pin_value(v,pins)for k,v in value.items()}
    if type(value)is tuple:
        if len(value)==2 and type(value[0])is int and type(value[1])is str and value[1]in pins:
            old,new=pins[value[1]]
            require({"bytes":value[0],"sha256":value[1]}==old,"tuple source pin extent differs")
            return (new["bytes"],new["sha256"])
        return tuple(replace_pin_value(x,pins)for x in value)
    if type(value)is list:return [replace_pin_value(x,pins)for x in value]
    return value
def pin_changes(raw,pins):
    changes={}
    for name,value in literal_assignments(raw).items():
        new=replace_pin_value(value,pins)
        if new!=value:changes[name]=repr(new)
    return changes
def git(root,args,seconds=30):
    command=["/usr/bin/git","--no-replace-objects","-c","gc.auto=0","-c","maintenance.auto=false",
        "-c","core.hooksPath=/dev/null","-C",str(root),*args]
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_CONFIG_GLOBAL":"/dev/null",
        "GIT_CONFIG_NOSYSTEM":"1","GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1"}
    result=subprocess.run(command,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=seconds)
    require(result.returncode==0,"original Git command failed: "+repr((command,result.returncode,result.stderr)))
    return result.stdout
def harness_snapshot(root,captures):
    root=absolute(str(root));sub="qualification/native_read_installed_ci"
    head=git(root,["rev-parse","HEAD"]).decode().strip();tree=git(root,["rev-parse","HEAD^{tree}"]).decode().strip()
    raw=git(root,["ls-tree","-rz","--full-tree","HEAD","--",sub,".github/workflows/hia-installed-native-read-ci.yml"])
    rows={}
    for record in raw.split(b"\0"):
        if not record:continue
        meta,name=record.split(b"\t",1);mode,kind,blob=meta.split()
        rel=name.decode();require(kind==b"blob"and mode in(b"100644",b"100755")and rel not in rows,"closed harness Git row")
        data=captures.read(root/rel,cap=4<<20)
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==blob.decode(),"harness blob differs")
        physical=captures.files[str(root/rel)][1]
        require(bool(physical[2]&0o111)==(mode==b"100755"),"harness executable mode differs")
        rows[rel]={"path":str(root/rel),"mode":mode.decode(),"blob":blob.decode(),**data_pin(data)}
    require(rows and sub+"/run_installed_native_read_ci.py"in rows and sub+"/prepare_ci_input.py"in rows,"complete CI harness missing")
    actual=set()
    def walk(path):
        with os.scandir(path)as entries:
            for entry in entries:
                require(not entry.is_symlink(),"harness symlink refused")
                if entry.is_dir(follow_symlinks=False):walk(Path(entry.path))
                else:
                    require(entry.is_file(follow_symlinks=False),"harness special input")
                    actual.add(Path(entry.path).relative_to(root).as_posix())
    walk(root/sub)
    require(actual=={p for p in rows if p.startswith(sub+"/")},"untracked or missing harness source")
    return {"commit":head,"tree":tree,"files":rows,"scope":"complete qualification/native_read_installed_ci plus its exact workflow; other product paths are separate frozen checkouts"}
