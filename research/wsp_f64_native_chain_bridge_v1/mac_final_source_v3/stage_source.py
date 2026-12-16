# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One official public source archive, complete Git-tree identity, no subprocess."""
import hashlib
import sys
from pathlib import Path
_COMMON = Path(__file__).resolve().with_name("mac_control_common.py")
_COMMON_RAW = _COMMON.read_bytes()
if len(_COMMON_RAW) != 21198 or hashlib.sha256(_COMMON_RAW).hexdigest() != "da51eebcd8a9d7ab9e3aa35d5b7a9c9f674b3705b5bf16de42c173ecb4c7d51f":
    raise RuntimeError("SEALED_MAC_CONTROL_COMMON")
exec(compile(_COMMON_RAW, str(_COMMON), "exec"), globals())
import gzip
import io
import platform
import shutil
import tarfile
import urllib.parse
import urllib.request
import zipfile

def stopped(number, frame):
    raise TimeoutError("SOURCE_STAGE_DEADLINE")

def rows(raw, count, size):
    obj=parse(raw)
    need(type(obj)is dict and set(obj)=={"files"} and type(obj["files"])is list,"SNAPSHOT_SCHEMA")
    result={}
    for x in obj["files"]:
        need(type(x)is dict and set(x)=={"path","bytes","sha256"},"SNAPSHOT_ROLE")
        safe_relative(x["path"]);need(x["path"]not in result,"SNAPSHOT_DUPLICATE")
        need(type(x["bytes"])is int and 0<=x["bytes"]<=67108864 and
             type(x["sha256"])is str and len(x["sha256"])==64,"SNAPSHOT_PIN")
        result[x["path"]]=x
    need(len(result)==count and sum(x["bytes"]for x in result.values())==size and
         list(result)==sorted(result),"SNAPSHOT_COMPLETE_TOTAL")
    return result

def ensure_parents(root, relative):
    cur=root
    for part in relative.parts[:-1]:
        cur=cur/part
        if not cur.exists():mkdir(cur)
        need(cur.resolve(strict=True)==cur and cur.is_dir(),"REAL_SOURCE_PARENT")

def git_tree(files):
    trie={}
    for path,row in files.items():
        parts=safe_relative(path).parts;cur=trie
        for part in parts[:-1]:
            if part not in cur:cur[part]={}
            need(type(cur[part])is dict,"GIT_TREE_PATH_COLLISION")
            cur=cur[part]
        need(parts[-1]not in cur,"GIT_TREE_DUPLICATE")
        cur[parts[-1]]=(row["mode"],row["git_sha1"])
    def fold(tree):
        encoded=[]
        for name,value in tree.items():
            key=name.encode("utf-8")
            if type(value)is dict:
                mode,digest="40000",fold(value);sortkey=key+b"/"
            else:
                mode,digest=value;sortkey=key
            encoded.append((sortkey,mode.encode()+b" "+key+b"\0"+bytes.fromhex(digest)))
        raw=b"".join(x[1]for x in sorted(encoded))
        return hashlib.sha1(("tree %d\0"%len(raw)).encode()+raw).hexdigest()
    return fold(trie)

class ClosedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, url):
        raise ValueError("SOURCE_REDIRECT_NOT_ACCEPTED")

def download_once(url,path,cap):
    parsed=urllib.parse.urlsplit(url)
    need(parsed.scheme=="https" and parsed.netloc=="codeload.github.com" and
        parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment,
        "PUBLIC_FIXED_SOURCE_URL")
    opener=urllib.request.build_opener(ClosedRedirect())
    request=urllib.request.Request(url,headers={"Accept-Encoding":"identity","User-Agent":"Hepta-WSP-source-custody/1"})
    # Exactly one opener.open; no retry, range resume or hidden second endpoint.
    with opener.open(request,timeout=45) as response:
        need(response.status==200 and response.geturl()==url,"EXACT_HTTP200_SOURCE")
        need(response.headers.get("Content-Encoding","identity").lower()=="identity","NO_TRANSPARENT_ENCODING")
        length=response.headers.get("Content-Length")
        if length is not None:need(length.isdecimal() and int(length)<=cap,"SOURCE_WIRE_LENGTH")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        n=0;digest=hashlib.sha256()
        try:
            while True:
                block=response.read(1048576)
                if not block:break
                n+=len(block);need(n<=cap,"COMPRESSED_SOURCE_CAP");digest.update(block)
                view=memoryview(block)
                while view:
                    wrote=os.write(fd,view);need(wrote>0,"SOURCE_DOWNLOAD_WRITE");view=view[wrote:]
            need(length is None or n==int(length),"COMPLETE_WIRE_LENGTH")
            os.fsync(fd)
        finally:os.close(fd)
    syncdir(path.parent)
    value={"bytes":n,"sha256":digest.hexdigest()}
    identity(path,cap,value)
    return {"path":str(path),**value,"HTTP_status":200,"requests":1,"automatic_retry":False}

def inflate_complete(source,target,cap):
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    n=0;h=hashlib.sha256()
    try:
        with gzip.open(source,"rb") as stream:
            while True:
                block=stream.read(1048576)
                if not block:break
                n+=len(block);need(n<=cap,"INFLATED_TAR_CAP");h.update(block)
                view=memoryview(block)
                while view:
                    wrote=os.write(fd,view);need(wrote>0,"INFLATE_WRITE");view=view[wrote:]
        os.fsync(fd)
    finally:os.close(fd)
    syncdir(target.parent)
    value={"bytes":n,"sha256":h.hexdigest()}
    identity(target,cap,value)
    return {"path":str(target),**value,"gzip_eof_and_CRC_verified":True}

def materialize_base(tarpath,workspace,overlays,expected,cfg):
    # A new workspace may be partially filled on rejection. It is never accepted
    # until every base blob, mode, Git tree and final source SHA is verified.
    mkdir(workspace)
    files={};bytes_total=0;top=None;paths_folded=set();count=0
    with tarfile.open(tarpath,"r:") as archive:
        for member in archive:
            count+=1;need(count<=30000,"TAR_MEMBER_COUNT")
            name=member.name.rstrip("/") if member.isdir() else member.name
            parts=safe_relative(name).parts
            if top is None:top=parts[0]
            need(parts[0]==top,"ONE_SOURCE_ARCHIVE_PREFIX")
            if len(parts)==1:
                need(member.isdir() and member.size==0,"ROOT_DIRECTORY_MEMBER")
                continue
            relative=Path(*parts[1:]);name=relative.as_posix()
            if member.isdir():
                need(member.size==0,"DIRECTORY_SIZE");continue
            need(member.isfile() and not member.issparse() and name not in files and
                 name.casefold()not in paths_folded and 0<=member.size<=67108864,
                 "BASE_REGULAR_UNIQUE_MEMBER")
            need(len(files)<11014,"BASE_FILE_COUNT")
            paths_folded.add(name.casefold())
            bytes_total+=member.size;need(bytes_total<=249982786,"BASE_FILE_TOTAL")
            mode="100755" if member.mode&0o111 else "100644"
            digest=hashlib.sha1(("blob %d\0"%member.size).encode());sha=hashlib.sha256()
            target=None;seen=0;src=archive.extractfile(member)
            need(src is not None,"REGULAR_MEMBER_STREAM")
            if name not in overlays:
                need(name in expected,"ONLY_EXPECTED_BASE_FILE")
                ensure_parents(workspace,relative)
                target=os.open(workspace/relative,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
                               0o700 if mode=="100755" else 0o600)
            try:
                while True:
                    block=src.read(1048576)
                    if not block:break
                    seen+=len(block);need(seen<=member.size,"BASE_MEMBER_DECLARED_SIZE")
                    digest.update(block);sha.update(block)
                    if target is not None:
                        view=memoryview(block)
                        while view:
                            n=os.write(target,view);need(n>0,"BASE_WRITE");view=view[n:]
                if target is not None:os.fsync(target)
            finally:
                src.close()
                if target is not None:os.close(target)
            need(seen==member.size,"COMPLETE_BASE_MEMBER")
            files[name]={"mode":mode,"git_sha1":digest.hexdigest(),"bytes":seen,"sha256":sha.hexdigest()}
            if name not in overlays:
                need({k:files[name][k]for k in("bytes","sha256")}==
                     {k:expected[name][k]for k in("bytes","sha256")},"BASE_FINAL_SOURCE_PIN")
                syncdir((workspace/relative).parent)
    need(len(files)==11014 and bytes_total==249982786,"FULL_ORIGINAL_BASE")
    need(git_tree(files)==cfg["base_tree"],"COMPLETE_ORIGINAL_GIT_TREE")
    need(set(expected)==set(files)|set(overlays),"CLOSED_BASE_PLUS_OVERLAY_SET")
    for name,raw in sorted(overlays.items()):
        rel=safe_relative(name);ensure_parents(workspace,rel)
        mode=0o700 if files.get(name,{}).get("mode")=="100755" else 0o600
        write_new(workspace/rel,raw,1048576,mode)
    return {"files":len(files),"bytes":bytes_total,"git_tree":cfg["base_tree"],
            "archive_prefix":top,"Git_processes":0}

def main():
    control=Path(__file__).resolve().parent;root=control.parent
    cfg=json_file(control/"CONFIG.json",65536)
    seal=json_file(control/"CONTROL_SEAL.json",65536)
    started=time.monotonic();failure=None;source_final=None;details={};before={}
    protected={}
    try:
        need(root==Path(cfg["task_root"]) and root.resolve(strict=True)==root and
             os.geteuid()==501 and platform.system()=="Darwin" and platform.machine()=="arm64" and
             platform.python_version()=="3.9.6" and sys.flags.isolated and sys.dont_write_bytecode,
             "OBSERVED_MAC_PROFILE")
        for role in seal["files"]:identity(control/safe_relative(role["path"]),1048576,role)
        identity(Path(sys.executable).resolve(),33554432,cfg["python"])
        details["resource_contract"]=own_limits(180,900,536870912,2147483648,536870912)
        for sig in(signal.SIGALRM,signal.SIGINT,signal.SIGTERM,signal.SIGXCPU):signal.signal(sig,stopped)
        signal.alarm(540)
        need(shutil.disk_usage(root).free>=12884901888,"SOURCE_DISK_12GIB")
        protected={"runtime_config":cfg["runtime_config"],"clang":cfg["clang"],
                   "xcrun":cfg["xcrun"],**cfg["tools"]}
        for name,role in protected.items():
            before[name]=identity(Path(role["path"]).resolve(),536870912,role)
        details["previous_failure"]=identity(cfg["previous_stage_failure"]["path"],1048576,cfg["previous_stage_failure"])
        # No ps, signal or read of the old Git workspace; its cleanup stays unknown.
        _,zipraw=identity(cfg["overlay_archive"]["path"],1048576,cfg["overlay_archive"],True)
        expected_members={x["path"]:x for x in cfg["overlay_members"]}
        with zipfile.ZipFile(io.BytesIO(zipraw))as archive:
            infos=archive.infolist()
            need(len(infos)==32 and len({x.filename for x in infos})==32 and
                 {x.filename for x in infos}==set(expected_members),"EXACT32_OVERLAY")
            original={}
            for info in infos:
                safe_relative(info.filename)
                need(not info.is_dir() and not info.flag_bits&1 and
                     stat.S_IFMT(info.external_attr>>16)in(0,stat.S_IFREG) and
                     info.file_size==expected_members[info.filename]["bytes"] and
                     info.file_size<=4194304,"OVERLAY_MEMBER")
                raw=archive.read(info)
                need(pin(raw)=={k:expected_members[info.filename][k]for k in("bytes","sha256")},"OVERLAY_SHA")
                original[info.filename]=raw
        old_snapshot=original["originals/SOURCE_SNAPSHOT.json"]
        need(pin(old_snapshot)==cfg["original_overlay_source_snapshot"],"OLD_OVERLAY_SNAPSHOT")
        expected=rows(old_snapshot,11040,250180870)
        overlays={k[8:]:v for k,v in original.items()if k.startswith("overlay/")}
        need(len(overlays)==29,"OLD29_OVERLAYS")
        for name,raw in overlays.items():
            need(pin(raw)=={k:expected[name][k]for k in("bytes","sha256")},"OLD_OVERLAY_JOIN")
        delta=json_file(control/"SOURCE_DELTA.json",262144,cfg["source_delta"])
        need(delta["old_source_snapshot"]==cfg["original_overlay_source_snapshot"] and
             delta["new_source_snapshot"]==cfg["source_snapshot"] and len(delta["changes"])==11,
             "EXACT_FINAL11_SOURCE_AMENDMENTS")
        changed=set()
        for edit in delta["changes"]:
            name=edit["path"];safe_relative(name);need(name not in changed,"DELTA_DUPLICATE");changed.add(name)
            if edit["before"]is None:need(name not in expected,"NEW_FILE_WAS_ABSENT")
            else:
                need(name in overlays and pin(overlays[name])==edit["before"] and
                     {k:expected[name][k]for k in("bytes","sha256")}==edit["before"],"EXACT_OLD_DELTA_PIN")
            raw=edit["content"].encode();need(pin(raw)==edit["after"],"EXACT_NEW_DELTA_PIN")
            expected[name]={"path":name,**edit["after"]};overlays[name]=raw
        snapshot=canonical({"files":[expected[name]for name in sorted(expected)]})
        need(pin(snapshot)==cfg["source_snapshot"] and len(expected)==11041 and
             sum(x["bytes"]for x in expected.values())==250185556,"EXACT_FINAL_SNAPSHOT")
        mkdir(root/"originals")
        for name,raw in original.items():
            if name.startswith("originals/"):write_new(root/"originals"/name.split("/",1)[1],raw,4194304)
        write_new(root/"SOURCE_SNAPSHOT.json",snapshot,4194304)
        tar_gz=root/"BASE.codeload.original.tar.gz";tar=root/"BASE.original.tar"
        details["download"]=download_once(cfg["base_download"]["url"],tar_gz,134217728)
        details["inflated"]=inflate_complete(tar_gz,tar,314572800)
        details["base"]=materialize_base(tar,root/"workspace",overlays,expected,cfg)
        source_final=inventory(root/"workspace",expected)
        need(source_final==cfg["source_counts"],"WHOLE_FINAL_SOURCE")
        for name,role in protected.items():
            need(identity(Path(role["path"]).resolve(),536870912,role)==before[name],"PROTECTED_CHANGED")
        identity(cfg["overlay_archive"]["path"],1048576,cfg["overlay_archive"])
    except BaseException as exc:
        failure=error(exc)
    finally:
        signal.alarm(0)
        for sig in(signal.SIGINT,signal.SIGTERM):signal.signal(sig,signal.SIG_IGN)
        signal.signal(signal.SIGALRM,stopped)
        partial={};finalization_errors=[]
        try:
            remaining=int(started+600-time.monotonic())-20
            need(remaining>0,"NO_STAGE_POST_AUDIT_WINDOW")
            signal.alarm(min(40,remaining))
            for name,cap in(("BASE.codeload.original.tar.gz",134217728),("BASE.original.tar",314572800)):
                path=root/name
                if path.exists():
                    partial[name]=identity(path,cap)
            for name,role in protected.items():
                need(identity(Path(role["path"]).resolve(),536870912,role)==before[name],
                     "PROTECTED_FINAL:"+name)
        except BaseException as exc:
            finalization_errors.append(error(exc))
        finally:signal.alarm(0)
        passed=failure is None and not finalization_errors and source_final==cfg["source_counts"] and time.monotonic()<started+600
        signal.alarm(max(1,min(20,int(started+600-time.monotonic()))))
        result={"schema":"wsp-f64-mac-same-source-stage.v2",
            "status":"SOURCE_READY_NOT_COMPILED"if passed else"FAILED_OR_PARTIAL",
            "failure":failure,"finalization_errors":finalization_errors,"task_root":str(root),"workspace":str(root/"workspace"),
            "source":source_final,"source_snapshot":cfg["source_snapshot"],
            "base_commit":cfg["base_commit"],"base_tree":cfg["base_tree"],
            "overlay_archive":cfg["overlay_archive"],"source_delta":cfg["source_delta"],
            "controls":seal["files"],"protected_before":before,"details":details,
            "partial_original_bytes":partial,"wall_seconds":time.monotonic()-started,
            "finalization_windows":{"work":540,"post_audit":40,"receipt":20},
            "subprocesses":0,"Git_processes":0,"Rust_builds":0,"tests":0,
            "direct_children_reaped_and_groups_absent":True,
            "reaping_scope":"No subprocess was started by this source stage.",
            "old_fetch_cleanup":"UNKNOWN_UNCHANGED","native_calls":0,"model_calls":0,
            "production_registration":False,"configuration_written":False,
            "automatic_retry":False,"remote_refs_changed":False}
        role=write_new(root/"STAGE_RESULT.json",canonical(result),1048576)
        request_role=None
        if passed:
            request={"host":"mac","executable":cfg["python"]["path"],
                "args":["-I","-B","-u",str(control/"qualify_mac.py"),"--stage-sha256",role["sha256"]],
                "cwd":str(root),"idempotency_key":cfg["qualification_key"],"timeout_seconds":2460}
            request_role=write_new(root/"UNEXECUTED_QUALIFICATION_REQUEST.json",canonical(request))
        print(canonical({"status":result["status"],"STAGE_RESULT":role,
                         "unexecuted_qualification":request_role,"Rust_builds":0}).decode(),end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__=="__main__":raise SystemExit(main())
