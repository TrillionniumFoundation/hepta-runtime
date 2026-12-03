"""Isolated, exact-D93 source-only opcode profile construction. No native execution."""
from __future__ import annotations
import argparse,base64,gzip,hashlib,io,json,os,stat,subprocess,sys,time,traceback,unittest,zipfile
from pathlib import Path
HEAD="93dc38752bc4300664d57aee58086a7c6d92fda8"
TREE="7b48fe7bda828f7fc28f110ce84f04d6b3afcef3"
PARENT="299fd1af52044dbd68e9710a7235744d09a159fd"
START=time.monotonic();DEADLINE=START+180
def check():
    if time.monotonic()>=DEADLINE:raise TimeoutError("source-only original 180-second observer")
def need(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def held(path,maximum=64<<20):
    path=Path(path);need(path.is_absolute() and ".." not in path.parts,"absolute no-parent path")
    fds=[];parents=[]
    try:
        fds.append(os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW))
        for part in path.parts[1:-1]:
            fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1])
            parents.append((fds[-1],part,fd,os.fstat(fd)));fds.append(fd)
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fds[-1]);fds.append(fd)
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink==1 and 0<=before.st_size<=maximum,"held regular owned unique bounded file")
        chunks=[];amount=0
        while True:
            check();raw=os.read(fd,min(65536,maximum+1-amount))
            if not raw:break
            chunks.append(raw);amount+=len(raw);need(amount<=maximum,"held file cap")
        need(amount==before.st_size and stamp(before)==stamp(os.fstat(fd))==stamp(os.stat(path.name,dir_fd=fds[-2],follow_symlinks=False)),"held file changed")
        for parent,name,child,old in parents:
            for now in (os.fstat(child),os.stat(name,dir_fd=parent,follow_symlinks=False)):
                need((now.st_dev,now.st_ino,now.st_mode)==(old.st_dev,old.st_ino,old.st_mode),"held parent changed")
        return b"".join(chunks),stamp(before)
    finally:
        for fd in reversed(fds):os.close(fd)
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def save(out,name,raw):
    if not isinstance(raw,bytes):raw=encoded(raw)
    path=out/name
    with path.open("xb") as f:
        os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
    need(held(path)[0]==raw,"complete written bytes readback")
    return pin(raw)
def git(root,*args,data=None):
    check()
    env=dict(os.environ);env.update(GIT_OPTIONAL_LOCKS="0",GIT_TERMINAL_PROMPT="0")
    result=subprocess.run(["git","-C",str(root),*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=min(30,DEADLINE-time.monotonic()))
    need(result.returncode==0 and not result.stderr,"git metadata command failed: "+repr(args))
    check();return result.stdout
def object_sha(kind,raw):return hashlib.sha1(kind.encode()+b" "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def authority(root):
    need(git(root,"rev-parse","HEAD").strip().decode()==HEAD,"exact source HEAD")
    raw=git(root,"cat-file","commit",HEAD)
    need(object_sha("commit",raw)==HEAD,"actual commit full object")
    headers=raw.split(b"\n\n",1)[0].splitlines()
    need([x[5:].decode() for x in headers if x.startswith(b"tree ")]==[TREE],"exact source tree")
    need([x[7:].decode() for x in headers if x.startswith(b"parent ")]==[PARENT],"exact sole source parent")
    need(not git(root,"status","--porcelain=v1","--untracked-files=all"),"source initially clean")
    rows={}
    listed=git(root,"ls-tree","-rzt","--full-tree",HEAD)
    tree_ids={TREE}
    for item in listed.split(b"\0"):
        if not item:continue
        meta,name=item.split(b"\t",1);mode,kind,sha=meta.decode().split()
        name=name.decode("utf-8")
        need(name and not name.startswith("/") and ".." not in name.split("/"),"canonical source path")
        if kind=="tree":tree_ids.add(sha)
        else:
            need(kind=="blob" and mode in ("100644","100755") and name not in rows,"regular unique source path")
            rows[name]={"mode":mode,"git_blob":sha}
    need(len(rows)==8591,"complete current source count")
    ids=sorted(tree_ids);batch=git(root,"cat-file","--batch",data=("".join(x+"\n" for x in ids)).encode())
    objects={};pos=0
    for expected in ids:
        at=batch.index(b"\n",pos);header=batch[pos:at].decode().split();pos=at+1
        need(len(header)==3 and header[0]==expected and header[1]=="tree","full tree object header")
        amount=int(header[2]);body=batch[pos:pos+amount];pos+=amount
        need(len(body)==amount and batch[pos:pos+1]==b"\n" and object_sha("tree",body)==expected,"actual tree object bytes")
        pos+=1;objects[expected]=body
    need(pos==len(batch),"complete tree object stream")
    rebuilt={}
    visited=set()
    def walk(oid,prefix):
        need(oid in objects,"tree closure")
        visited.add(oid);body=objects[oid];at=0;local=set()
        while at<len(body):
            end=body.index(b" ",at);mode=body[at:end].decode();at=end+1
            end=body.index(b"\0",at);name=body[at:end].decode("utf-8");at=end+1
            child=body[at:at+20].hex();at+=20
            need(name not in local and name not in ("",".","..") and "/" not in name,"tree leaf")
            local.add(name);path=prefix+name
            if mode=="40000":walk(child,path+"/")
            else:
                need(mode in ("100644","100755") and path not in rebuilt,"tree regular leaf")
                rebuilt[path]={"mode":mode,"git_blob":child}
        need(at==len(body),"tree complete bytes")
    walk(TREE,"")
    need(rebuilt==rows and visited==tree_ids,"independent whole tree traversal equals actual git index")
    actual_index={}
    for item in git(root,"ls-files","--stage","-z").split(b"\0"):
        if not item:continue
        meta,name=item.split(b"\t",1);mode,sha,stage=meta.decode().split()
        need(stage=="0","no unresolved source index")
        actual_index[name.decode()]={"mode":mode,"git_blob":sha}
    need(actual_index==rows,"whole actual index equals source tree")
    return rows,{"commit":HEAD,"tree":TREE,"sole_parent":PARENT,"files":len(rows),"unique_tree_objects":len(objects),"commit_object":pin(raw),"tree_stream":pin(batch),"actual_index_equal":True}
def snapshot(root,rows):
    files={};total=0
    for name,wanted in sorted(rows.items()):
        raw,version=held(root/name)
        need(object_sha("blob",raw)==wanted["git_blob"],"source full Git blob mismatch "+name)
        need(stat.S_IMODE(version[2])==int(wanted["mode"][-3:],8),"source actual mode "+name)
        files[name]={**wanted,**pin(raw),"version":list(version)};total+=len(raw)
    need(len(files)==8591 and total==562972600,"complete actual D93 source bytes")
    return {"files":files,"file_count":len(files),"total_bytes":total}
def main():
    p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--output",required=True);p.add_argument("--self-sha256",required=True)
    args=p.parse_args();root=Path(args.source).absolute();out=Path(args.output).absolute()
    need(root!=out and root not in out.parents,"private output outside frozen source")
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    result={"schema":"hepta.opcode-dispatch-source-construction.v1","passed":False,"native_executed":False,"whole_cold_qualified":False,"default_modified":False,"source_observer_budget_seconds":180}
    own={};identity=None
    try:
        for name in ("run_opcode_source.py","opcode_dispatch_profile.py","test_opcode_dispatch.py"):
            raw,version=held(Path(__file__).absolute().parent/name)
            own[name]={"pin":pin(raw),"version":version,"raw":raw}
        need(own["run_opcode_source.py"]["pin"]["sha256"]==args.self_sha256,"observer full self pin")
        rows,identity=authority(root);result["identity"]=identity
        before=snapshot(root,rows)
        save(out,"source-before.json.gz",gzip.compress(encoded(before),mtime=0))
        save(out,"observer-inputs.json",{k:{"pin":v["pin"],"version":v["version"]} for k,v in own.items()})
        sys.path[:0]=[str(Path(__file__).absolute().parent),str(root)]
        import opcode_dispatch_profile as profile
        import test_opcode_dispatch as controls
        log=io.StringIO();suite=unittest.defaultTestLoader.loadTestsFromModule(controls)
        need(suite.countTestCases()==9,"all nine original source controls")
        tested=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
        save(out,"controls.log",log.getvalue().encode())
        result["controls"]={"tests_run":tested.testsRun,"failures":len(tested.failures),"errors":len(tested.errors),"skipped":len(tested.skipped),"successful":tested.wasSuccessful()}
        need(tested.wasSuccessful() and tested.testsRun==9 and not tested.skipped,"complete original source controls")
        check();products,old,new=profile.build();check()
        for name,raw in products.items():save(out,name,raw)
        result["profile"]=json.loads(products["report.json"])
        rows_after,identity_after=authority(root);after=snapshot(root,rows_after)
        need(rows_after==rows and identity_after==identity and after==before,"full frozen source before/after equality")
        result["source_before_after_equal"]=True;result["source_files"]=len(rows);result["source_bytes"]=before["total_bytes"]
        save(out,"source-after.json.gz",gzip.compress(encoded(after),mtime=0))
        for name,oldrow in own.items():
            raw,version=held(Path(__file__).absolute().parent/name)
            need(raw==oldrow["raw"] and version==oldrow["version"],"observer full source before/after")
        members={**products,"controls.log":log.getvalue().encode(),**{name:v["raw"] for name,v in own.items()}}
        index={name:pin(raw) for name,raw in members.items()}
        members["member-index.json"]=encoded(index)
        archive=io.BytesIO()
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for name,raw in sorted(members.items()):
                zi=zipfile.ZipInfo(name);zi.compress_type=zipfile.ZIP_DEFLATED;zi.external_attr=0o100600<<16;z.writestr(zi,raw)
        rawzip=archive.getvalue();save(out,"source-candidate-complete.zip",rawzip)
        with zipfile.ZipFile(io.BytesIO(rawzip)) as z:
            need(set(z.namelist())==set(members) and len(z.namelist())==len(members),"complete archive inventory")
            for name,expected in members.items():
                need(z.read(name)==expected,"full archive CRC and byte readback "+name)
        result["source_candidate_zip"]={**pin(rawzip),"members":len(members),"full_member_readback":True}
        result["elapsed_seconds"]=time.monotonic()-START
        check();result["passed"]=True
        save(out,"terminal-report.json",result)
        print("SOURCE_RESULT "+json.dumps(result,sort_keys=True),flush=True)
        print("SOURCE_CANDIDATE_ZIP_BASE64 "+base64.b64encode(rawzip).decode(),flush=True)
        check()
    except BaseException as error:
        failure_members=getattr(error,"source_failure_artifacts",{})
        if failure_members:
            archive=io.BytesIO()
            with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
                for name,raw in sorted(failure_members.items()):
                    save(out,name,raw);z.writestr(name,raw)
            rawzip=archive.getvalue();save(out,"source-failure-complete.zip",rawzip)
            with zipfile.ZipFile(io.BytesIO(rawzip)) as z:
                need(z.namelist()==sorted(failure_members),"failure archive inventory")
                for name,raw in failure_members.items():need(z.read(name)==raw,"failure archive full readback")
            print("SOURCE_FAILURE_ZIP_BASE64 "+base64.b64encode(rawzip).decode(),flush=True)
        result.update(passed=False,error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()},elapsed_seconds=time.monotonic()-START)
        try:
            raw=encoded(result)
            with (out/"failure.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
            print("SOURCE_HOLD "+json.dumps(result,sort_keys=True),flush=True)
        finally:raise
if __name__=="__main__":main()
