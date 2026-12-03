"""Transport the exact R5 locked official archives; never invoke Cargo or native code."""
import base64,concurrent.futures,hashlib,io,json,os,re,signal,stat,struct,subprocess,sys,tarfile,time,tomllib,traceback,urllib.request,urllib.error,zipfile
from pathlib import Path
SOURCE=Path("/unused");OUT=Path("/unused");INPUTS=Path("/unused")
start=time.monotonic();deadline=start+450;DEADLINE=deadline
GIT="/usr/bin/git";REPO="TrillionniumFoundation/hepta-runtime"
HEAD="24ddfd69abe1e7376a5790c1946f90f78ff4e549"
TREE="2f5544efbba685878c01031ba7224161bbee4e62"
PARENTS=["e0a7312fbab4aa29a1af39f446678579ebb0a139","016a48c6898f643a63813579e34b26c24949d05c"]
LOCK_PIN=(90202,"b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823")
LOCK_BLOB="b66ea794c5880070025755926241382fe2486989"
DOWNLOADER_PIN=(7534,"e1bf0f8569f4077de1c4623d337dcea966ffe33a8d5d683260512875da1ce45e")
PACKAGE_PIN=(51355,"53f7395a556a7b966cd4b0444b68298b90e34e40976e9c160fdb92895a4b42eb")
CUSTODY_BRANCH="codex/evidence-R5-locked-cargo-custody-20261203-a0c846c577cc-v1"
ENV={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","GIT_TERMINAL_PROMPT":"0",
 "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_NO_LAZY_FETCH":"1","GIT_OPTIONAL_LOCKS":"0"}
commands=[];created=False;report={}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        raise ValueError("Git custody redirect refused")

def check(end=None):
    if time.monotonic() >= (deadline if end is None else end):
        raise TimeoutError('source authoring observation deadline exceeded')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def object_id(kind, raw):
    return hashlib.sha1(kind.encode() + b' ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def dir_stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid)


def read(path, maximum, expected=None, mode=None, timed=True):
    if timed:
        check()
    path = Path(path)
    if not path.is_absolute() or any(x in ('.', '..') for x in path.parts):
        raise ValueError('absolute ordinary path required')
    fds, parents = [], []
    try:
        fds.append(os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        for name in path.parts[1:-1]:
            parent = fds[-1]
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            parents.append((parent, name, fd, dir_stamp(os.fstat(fd))))
            fds.append(fd)
        parent, name = fds[-1], path.name
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        fds.append(fd)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or before.st_nlink != 1 or before.st_size > maximum
                or (mode is not None and stat.S_IMODE(before.st_mode) != mode)):
            raise ValueError('owned bounded regular single-link input required: ' + str(path))
        if stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != stamp(before):
            raise ValueError('initial named file differs')
        parts, size = [], 0
        while True:
            if timed:
                check()
            chunk = os.read(fd, min(1 << 20, maximum + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > maximum:
                raise ValueError('file byte bound exceeded')
            parts.append(chunk)
        raw = b''.join(parts)
        if (size != before.st_size or stamp(os.fstat(fd)) != stamp(before)
                or stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != stamp(before)):
            raise ValueError('input file changed during read')
        for parent, name, fd, original in reversed(parents):
            if (dir_stamp(os.fstat(fd)) != original
                    or dir_stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != original):
                raise ValueError('held parent directory replaced')
        pin = {'bytes': size, 'sha256': sha(raw), 'mode': stat.S_IMODE(before.st_mode)}
        if expected is not None and (size, pin['sha256']) != expected:
            raise ValueError('complete input pin differs: ' + str(path))
        if timed:
            check()
        return raw, pin, stamp(before)
    finally:
        for fd in reversed(fds):
            os.close(fd)


def publish(path, raw, mode=0o600, replace=False, timed=True):
    if timed:
        check()
    path = Path(path)
    if not path.is_relative_to(OUT) or path == OUT:
        raise ValueError('publication outside owned output')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = '.' + path.name + '.new-' + str(os.getpid())
    fd = None
    try:
        if not replace:
            try:
                os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError(path)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        at = 0
        while at < len(raw):
            if timed:
                check()
            count = os.write(fd, raw[at:])
            if count <= 0:
                raise OSError('short private write')
            at += count
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
    actual, pin, _ = read(path, len(raw), mode=mode, timed=timed)
    if actual != raw:
        raise ValueError('private whole-byte readback differs')
    return pin


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',',':'), allow_nan=False)+'\n').encode('ascii')


def group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def cleanup_owned(process, row, state):
    if process is None or state.get("complete"):
        return
    if state.get("deadline") is None:
        state["deadline"] = time.monotonic() + 3
    if process.poll() is None and not state.get("kill_sent"):
        try:
            if os.getpgid(process.pid) != process.pid:
                raise ValueError("owned Git leader group changed before cleanup")
            os.killpg(process.pid, signal.SIGKILL)
            state["kill_sent"] = True
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=max(0, state["deadline"] - time.monotonic()))
    except subprocess.TimeoutExpired:
        pass
    while not group_absent(process.pid) and time.monotonic() < state["deadline"]:
        time.sleep(min(0.02, max(0, state["deadline"] - time.monotonic())))
    row["exit_code"] = process.returncode
    row["leader_reaped"] = process.returncode is not None
    row["owned_group_absent"] = group_absent(process.pid)
    row["cleanup_deadline"] = state["deadline"]
    row["cleanup_seconds"] = time.monotonic() - (state["deadline"] - 3)
    row["killed"] = bool(state.get("kill_sent"))
    state["complete"] = row["leader_reaped"] and row["owned_group_absent"]
    row["cleanup_complete"] = state["complete"] and time.monotonic() <= state["deadline"]


def run(argv, *, cwd=SOURCE, seconds=60, stdin=None, process_umask=-1):
    check()
    sequence = len(commands)
    stem = OUT / ("command-%02d" % sequence)
    row = {"argv": argv, "cwd": str(cwd), "seconds": seconds, "status": "HOLD",
           "exit_code": None, "automatic_retry": False, "killed": False}
    commands.append(row)
    input_path = None
    if stdin is not None:
        input_path = stem.with_suffix(".stdin")
        row["stdin"] = publish(input_path, stdin)
    began = time.monotonic()
    end = min(deadline, began + seconds)
    process, state = None, {"deadline": None, "complete": False}
    try:
        with (input_path.open("rb") if input_path is not None else open(os.devnull, "rb")) as source, \
                stem.with_suffix(".stdout").open("xb") as stdout, \
                stem.with_suffix(".stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=cwd, stdin=source, stdout=stdout, stderr=stderr,
                env=ENV, start_new_session=True, close_fds=True, umask=process_umask)
            row["pid"] = process.pid
            try:
                process.wait(timeout=max(0, end - time.monotonic()))
                check(end)
            finally:
                cleanup_owned(process, row, state)
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
        out, row["stdout"], _ = read(stem.with_suffix(".stdout"), 8 << 20)
        err, row["stderr"], _ = read(stem.with_suffix(".stderr"), 8 << 20)
        if process.returncode != 0 or not row["cleanup_complete"] or row["killed"]:
            raise ValueError("owned Git command failed; full original streams retained")
        check(end)
        row["status"] = "PASS"
        return out
    except BaseException as error:
        row["error"] = {"type": type(error).__name__, "reason": str(error)}
        raise
    finally:
        cleanup_owned(process, row, state)
        row["elapsed_seconds"] = time.monotonic() - began
        for stream in ("stdout", "stderr"):
            path = stem.with_suffix("." + stream)
            if path.exists() and stream not in row:
                try:
                    _, row[stream], _ = read(path, 8 << 20, timed=False)
                except BaseException as error:
                    row[stream + "_custody_error"] = {"type": type(error).__name__}
        publish(stem.with_suffix(".json"), encoded(row), timed=False)


def repo_metadata(root):
    root = Path(root)
    metadata = root / ".git"
    st = metadata.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or metadata.is_symlink():
        raise ValueError("actual owned Git directory required")
    if os.path.lexists(metadata / "objects/info/alternates"):
        raise ValueError("recovery cannot depend on an alternate object store")
    values = {}
    for name in ("HEAD", "index", "config", "shallow"):
        raw, pin, identity = read(metadata / name, 16 << 20)
        values[name] = {**pin, "identity": identity}
    return values


def need(value,label):
    if not value:raise ValueError(label)

def pin(raw):return {"bytes":len(raw),"sha256":sha(raw)}

def exact_json(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("duplicate JSON field")
            result[key]=value
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def request_json(method,path,value=None):
    check()
    if method=="POST":
        if path not in ("git/blobs","git/trees","git/commits","git/refs"):raise ValueError("fixed Git publication endpoints only")
        if path=="git/refs" and value.get("ref")!="refs/heads/"+CUSTODY_BRANCH:raise ValueError("one create-only evidence ref")
    token=os.environ["GITHUB_TOKEN"]
    if not token or "\r" in token or "\n" in token:raise ValueError("one Git credential")
    data=None if value is None else json.dumps(value,separators=(",",":")).encode()
    if data is not None and len(data)>2<<20:raise ValueError("bounded Git request")
    req=urllib.request.Request("https://api.github.com/repos/"+REPO+"/"+path,data=data,method=method,headers={
        "Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28",
        "Content-Type":"application/json","User-Agent":"hepta-fixed-opcode-custody-export"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=min(30,max(.001,DEADLINE-time.monotonic()))) as response:
            if response.status not in ((201,) if method=="POST" else (200,)):raise ValueError("unexpected Git response")
            raw=response.read((4<<20)+1);check()
            if len(raw)>4<<20:raise ValueError("bounded Git metadata")
            return exact_json(raw)
    except urllib.error.HTTPError as error:
        if method=="GET" and path=="git/ref/heads/"+CUSTODY_BRANCH and error.code==404:return None
        raise RuntimeError("fixed Git endpoint HTTP "+str(error.code)) from None


def api(path):return request_json("GET",path)


def publish_blob(raw):
    need(type(raw) is bytes and len(raw)<=700*1024,"bounded ASCII custody blob")
    text=raw.decode("ascii")
    expected=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    value=request_json("POST","git/blobs",{"content":text,"encoding":"utf-8"})
    need(value["sha"]==expected,"actual Git blob identity")
    fetched=api("git/blobs/"+expected)
    need(fetched["sha"]==expected and fetched["size"]==len(raw) and fetched["encoding"]=="base64","actual complete Git blob metadata")
    actual=base64.b64decode(fetched["content"],validate=False)
    need(actual==raw and hashlib.sha1(b"blob "+str(len(actual)).encode()+b"\0"+actual).hexdigest()==expected,"fresh complete Git blob bytes")
    return expected




def registry_packages(lock):
    rows = []
    for package in lock['package']:
        source = package.get('source')
        if source is None:
            continue
        need(source == 'registry+https://github.com/rust-lang/crates.io-index',
                'new dependency source is outside the original Cargo.lock domain')
        name, version, checksum = package['name'], package['version'], package['checksum']
        need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+', name) is not None
                and type(version) is str and re.fullmatch(r'[0-9A-Za-z.+-]+', version) is not None
                and type(checksum) is str and re.fullmatch(r'[0-9a-f]{64}', checksum) is not None,
                'locked registry package identity differs')
        rows.append({'name': name, 'version': version, 'checksum': checksum})
    need(len(rows) == 360 and len({(r['name'], r['version']) for r in rows}) == 360,
            'original complete locked registry package set differs')
    return rows



def source_lock():
    raw,lock_pin,identity=read(SOURCE/"Cargo.lock",1<<20,expected=LOCK_PIN,mode=0o644)
    need(object_id("blob",raw)==LOCK_BLOB,"actual Cargo.lock Git object differs")
    need(run([GIT,"rev-parse","HEAD"],cwd=SOURCE,seconds=15).decode().strip()==HEAD,"exact normal R5 checkout")
    commit=run([GIT,"--no-replace-objects","cat-file","commit",HEAD],cwd=SOURCE,seconds=15)
    need(hashlib.sha1(b"commit "+str(len(commit)).encode()+b"\0"+commit).hexdigest()==HEAD,"actual R5 raw commit")
    lines=commit.split(b"\n\n",1)[0].splitlines()
    need(lines[0]==("tree "+TREE).encode()
         and [v[7:].decode() for v in lines if v.startswith(b"parent ")]==PARENTS,"actual exact R5 tree and ordered parents")
    leaf=run([GIT,"--no-replace-objects","ls-tree","-z",HEAD,"--","Cargo.lock"],cwd=SOURCE,seconds=15)
    need(leaf==("100644 blob "+LOCK_BLOB+"\tCargo.lock\0").encode(),"actual Cargo.lock current tree binding")
    need(run([GIT,"status","--porcelain=v1","--untracked-files=all"],cwd=SOURCE,seconds=15)==b"","actual lock checkout clean")
    return raw,lock_pin,identity,repo_metadata(SOURCE),pin(commit)

def restore_inputs():
    lock,lock_pin,lock_identity,metadata,commit=source_lock()
    downloader,downloader_pin,downloader_identity=read(INPUTS/"downloader.py",65536,expected=DOWNLOADER_PIN,mode=0o644)
    expected,packages_pin,packages_identity=read(INPUTS/"packages.json",1<<20,expected=PACKAGE_PIN,mode=0o644)
    packages=registry_packages(tomllib.loads(lock.decode("utf-8")))
    need(packages==exact_json(expected),"all 360 original complete locked package rows and order")
    own,own_pin,own_identity=read(Path(__file__).absolute(),1<<20,mode=0o644)
    need(own_pin["sha256"]==sys.argv[4],"entire actual observer identity")
    return {"lock":lock,"lock_pin":lock_pin,"lock_identity":lock_identity,"metadata":metadata,
            "commit":commit,"downloader":downloader,"downloader_pin":downloader_pin,
            "downloader_identity":downloader_identity,"packages_raw":expected,"packages_pin":packages_pin,
            "packages_identity":packages_identity,"packages":packages,
            "own":own,"own_pin":own_pin,"own_identity":own_identity}

def fence_inputs(inputs):
    for path,raw,p,identity in ((SOURCE/"Cargo.lock",inputs["lock"],inputs["lock_pin"],inputs["lock_identity"]),
       (INPUTS/"downloader.py",inputs["downloader"],inputs["downloader_pin"],inputs["downloader_identity"]),
       (INPUTS/"packages.json",inputs["packages_raw"],inputs["packages_pin"],inputs["packages_identity"]),
       (Path(__file__).absolute(),inputs["own"],inputs["own_pin"],inputs["own_identity"])):
        need(read(path,len(raw))==(raw,p,identity),"actual complete source input changed: "+path.name)
    need(repo_metadata(SOURCE)==inputs["metadata"],"actual lock checkout Git metadata changed")
    check()

def validate_tar(raw,packages):
    need(type(raw) is bytes and 0<len(raw)<=130<<20,"bounded complete transport tar")
    expected={p["name"]+"-"+p["version"]+".crate":p for p in packages}
    need(len(expected)==len(packages),"unique locked archive names")
    rows={};total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
        members=archive.getmembers()
        need(len(members)==len(expected),"complete exact crate tar member count")
        for member in members:
            check()
            need(member.isreg() and member.name in expected and member.name not in rows
                 and member.mode==0o400 and member.uid==member.gid==0 and member.mtime==0
                 and member.uname==member.gname=="" and not member.linkname
                 and not member.pax_headers and 0<member.size<=64<<20,"exact ordinary crate tar member")
            stream=archive.extractfile(member)
            need(stream is not None,"complete tar member stream")
            body=stream.read((64<<20)+1)
            need(len(body)==member.size and sha(body)==expected[member.name]["checksum"],"complete locked crate tar bytes")
            rows[member.name]={"bytes":len(body),"sha256":sha(body),"mode":0o400}
            total+=len(body)
            need(total<=128<<20,"bounded total locked archives")
    need(set(rows)==set(expected),"entire locked archive set")
    # For this ordinary USTAR writer all header/data extents precede only zero padding.
    end=max((m.offset_data+(m.size+511)//512*512 for m in members),default=0)
    need(len(raw)%10240==0 and len(raw)-end>=1024 and not any(raw[end:]),"complete USTAR termination, no appended data")
    return rows,total

def download(inputs):
    cache=OUT/"crates";cache.mkdir(mode=0o700)
    plan={"schema":"hia.locked-crates.download.v1","cache_dir":str(cache),
          "deadline_ns":str(int(deadline*1_000_000_000)),"packages":inputs["packages"]}
    # Exact previously reviewed 7,534-byte downloader, unchanged max_workers=8,
    # per-request bounds, official origin, no retries, and checksum publication.
    stdout=run([sys.executable,"-I","-B","-c",inputs["downloader"].decode(),
                 json.dumps(plan,sort_keys=True,separators=(",",":"),allow_nan=False)],
                cwd=SOURCE,seconds=450)
    call=commands[-1];need(call["exit_code"]==0 and call["cleanup_complete"],"actual official downloader terminal")
    lines=stdout.splitlines();need(len(lines)==361,"complete 360 download rows plus original terminal")
    results=[exact_json(v) for v in lines]
    terminal=results[-1];need(terminal["status"]=="ALL_LOCKED_ARCHIVES_COMPLETE" and terminal["count"]==360,"original downloader final")
    indexed={}
    for row in results[:-1]:
        key=(row.get("name"),row.get("version"));need(key not in indexed,"unique actual download row")
        indexed[key]=row
    expected_names={p["name"]+"-"+p["version"]+".crate" for p in inputs["packages"]}
    need(set(os.listdir(cache))==expected_names,"no missing, duplicate, partial or extra crate")
    stream=io.BytesIO();physical={};total=0
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        for package in inputs["packages"]:
            name=package["name"]+"-"+package["version"]+".crate"
            raw,p,identity=read(cache/name,64<<20,mode=0o400)
            row=indexed[(package["name"],package["version"])]
            need(row["status"]=="LOCKED_ARCHIVE_COMPLETE" and row["sha256"]==package["checksum"]==p["sha256"]
                 and row["checksum"]==package["checksum"] and row["bytes"]==len(raw)
                 and row["url"]=="https://static.crates.io/crates/"+package["name"]+"/"+name,
                 "actual official complete row and physical crate must equal original lock")
            total+=len(raw);need(total<=128<<20,"complete crate byte budget")
            member=tarfile.TarInfo(name);member.size=len(raw);member.mode=0o400
            member.uid=member.gid=member.mtime=0;member.uname=member.gname=""
            archive.addfile(member,io.BytesIO(raw));physical[name]={**p,"identity":identity}
    need(terminal["bytes"]==total,"original downloader actual total")
    tar=stream.getvalue();rows,decoded=validate_tar(tar,inputs["packages"])
    need(total==decoded and len(rows)==360,"actual complete archive re-read")
    archive_pin=publish(OUT/"locked-crates.tar",tar,mode=0o400)
    for name,old in physical.items():
        raw,p,identity=read(cache/name,64<<20,mode=0o400)
        need({**p,"identity":identity}==old and sha(raw)==rows[name]["sha256"],"every physical crate unchanged after archive")
    fence_inputs(inputs)
    report.update(status="LOCKED_OFFICIAL_ARCHIVES_TRANSPORT_READY",passed=True,packages=inputs["packages"],
       archive=archive_pin,archive_members=rows,crate_total_bytes=total,official_downloader=inputs["downloader_pin"],
       source_lock=inputs["lock_pin"],source_commit_raw=inputs["commit"],
       actual_source_scope="normal exact R5 Cargo.lock checkout only; not full Runtime source qualification",
       official_index_verified=False,offline_fetch_executed=False,cargo_executed=False,
       native_executed=False,configuration_qualified=False,old_ROG_HOLD_preserved=True,
       elapsed_seconds=time.monotonic()-start)
    rp=publish(OUT/"report.json",encoded(report));check()
    terminal={"schema":"hia.R5.locked-cargo-download-terminal.v1","passed":True,"report":rp,
              "packages":360,"archive":archive_pin,"elapsed_seconds":time.monotonic()-start}
    tp=publish(OUT/"terminal.json",encoded(terminal));check()
    print("LOCKED_CARGO_DOWNLOAD_TERMINAL "+json.dumps(terminal,sort_keys=True),flush=True);check()
    return tp

def publication(inputs):
    previous=OUT.parent/"R5-locked-cargo-download-v1"
    need(previous!=OUT and not os.path.lexists(previous/"HOLD.json"),"successful distinct download phase required")
    raw,report_pin,report_identity=read(previous/"report.json",2<<20,mode=0o600)
    prior=exact_json(raw);terminal_raw,terminal_pin,terminal_identity=read(previous/"terminal.json",65536,mode=0o600)
    terminal=exact_json(terminal_raw)
    need(prior["schema"]=="hia.R5.locked-cargo-transport.v1" and prior["mode"]=="download"
         and prior["status"]=="LOCKED_OFFICIAL_ARCHIVES_TRANSPORT_READY" and prior["passed"] is True
         and prior["observer_sha256"]==sys.argv[4] and prior["runtime_commit"]==HEAD
         and prior["packages"]==inputs["packages"] and prior["source_lock"]==inputs["lock_pin"]
         and prior["work_seconds"]==450 and prior["elapsed_seconds"]<450
         and terminal["schema"]=="hia.R5.locked-cargo-download-terminal.v1" and terminal["passed"] is True
         and terminal["report"]==report_pin and terminal["elapsed_seconds"]<450,"complete actual original download report and terminal")
    tar,tar_pin,tar_identity=read(previous/"locked-crates.tar",130<<20,mode=0o400)
    need(tar_pin==prior["archive"]==terminal["archive"],"actual complete 360-crate archive identity")
    rows,total=validate_tar(tar,inputs["packages"])
    need(rows==prior["archive_members"] and total==prior["crate_total_bytes"],"all 360 physical crate SHA from actual lock")
    need(request_json("GET","git/ref/heads/"+CUSTODY_BRANCH) is None,"new unique custody ref absent")
    observer=os.environ["GITHUB_SHA"];need(re.fullmatch("[0-9a-f]{40}",observer) is not None,"actual independent observer commit")
    meta=io.BytesIO();members=[]
    with zipfile.ZipFile(meta,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=3) as z:
        for name,body in (("Cargo.lock",inputs["lock"]),("downloader.py",inputs["downloader"]),
                           ("packages.json",inputs["packages_raw"]),("download-report.json",raw),
                           ("download-terminal.json",terminal_raw),("observer.py",inputs["own"])):
            z.writestr(name,body);members.append({"path":name,**pin(body)})
        for path in sorted(previous.glob("command-*")):
            body,p,_=read(path,8<<20)
            z.writestr(path.name,body);members.append({"path":path.name,**pin(body)})
    metadata=meta.getvalue()
    with zipfile.ZipFile(io.BytesIO(metadata)) as z:
        need(z.testzip() is None and z.namelist()==[r["path"] for r in members],"complete metadata ZIP CRC and inventory")
        for row in members:need(pin(z.read(row["path"]))=={k:row[k] for k in ("bytes","sha256")},"complete metadata member bytes")
    publish(OUT/"metadata.zip",metadata,mode=0o400)
    items={"locked-crates.tar":tar,"metadata.zip":metadata}
    jobs=[]
    for name,body in items.items():
        for offset in range(0,len(body),524288):
            chunk=body[offset:offset+524288];carrier=base64.b64encode(chunk)
            jobs.append({"ordinal":len(jobs),"item":name,"offset":offset,"pin":pin(chunk),
                         "carrier":pin(carrier),"path":"raw/part-%03d.base64"%len(jobs),"_body":carrier})
    need(0<len(jobs)<=300,"bounded entire custody chunk count")
    def send(row):
        oid=publish_blob(row["_body"])
        return {k:v for k,v in row.items() if k!="_body"}|{"git_blob":oid}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        chunks=list(pool.map(send,jobs))
    check()
    need(len(chunks)==len(jobs) and [r["ordinal"] for r in chunks]==list(range(len(jobs))),"all exact chunks once")
    fence_inputs(inputs)
    need(read(previous/"report.json",2<<20)==(raw,report_pin,report_identity)
         and read(previous/"terminal.json",65536)==(terminal_raw,terminal_pin,terminal_identity)
         and read(previous/"locked-crates.tar",130<<20)==(tar,tar_pin,tar_identity)
         and not os.path.lexists(previous/"HOLD.json"),"download evidence unchanged after full Git readback")
    index={"schema":"hia.R5.locked-official-crates-Git-custody.v1","runtime_commit":HEAD,"runtime_tree":TREE,
       "cargo_lock":inputs["lock_pin"],"cargo_lock_git_blob":LOCK_BLOB,"downloader":inputs["downloader_pin"],
       "packages":inputs["packages"],"crate_count":360,"crate_bytes":total,"crate_rows":rows,
       "items":{name:pin(body) for name,body in items.items()},"metadata_members":members,
       "chunks":chunks,"download_report":report_pin,"download_terminal":terminal_pin,
       "download_elapsed_seconds":prior["elapsed_seconds"],"download_work_budget_seconds":450,
       "publication_work_budget_seconds":300,"cleanup_seconds":3,"observer_commit":observer,
       "observer_source":inputs["own_pin"],"all_chunks_created_and_fresh_fully_read_back":True,
       "normal_R5_lock_source_before_after_unchanged":True,"old_ROG_failures_preserved":True,
       "cargo_or_native_executed":False,"offline_index_or_configuration_qualified":False,
       "scope":"Exact original 360 official archives only. Receiver must independently verify every lock checksum and perform original cache/offline/configuration gates."}
    index_raw=encoded(index);need(len(index_raw)<=700*1024,"bounded complete custody index")
    index_oid=publish_blob(index_raw)
    entries=[{"path":r["path"],"mode":"100644","type":"blob","sha":r["git_blob"]} for r in chunks]
    entries.append({"path":"index.json","mode":"100644","type":"blob","sha":index_oid})
    tree=request_json("POST","git/trees",{"tree":entries});fresh=api("git/trees/"+tree["sha"]+"?recursive=1")
    need(not fresh["truncated"] and {r["path"]:(r["mode"],r["type"],r["sha"]) for r in fresh["tree"] if r["type"]!="tree"}
         =={r["path"]:(r["mode"],r["type"],r["sha"]) for r in entries},"exact data-only complete custody tree")
    commit=request_json("POST","git/commits",{"tree":tree["sha"],"parents":[observer],
         "message":"evidence: complete fixed R5 original locked official crate archives"})
    actual=api("git/commits/"+commit["sha"])
    need(actual["tree"]["sha"]==tree["sha"] and [p["sha"] for p in actual["parents"]]==[observer],"actual data-only custody commit")
    report.update(index_blob=index_oid,custody_commit=commit["sha"],custody_tree=tree["sha"],
        item_pins=index["items"],chunks=len(chunks),download_report=report_pin,download_terminal=terminal_pin)
    publish(OUT/"publication-before-ref.json",encoded(report))
    ref=request_json("POST","git/refs",{"ref":"refs/heads/"+CUSTODY_BRANCH,"sha":commit["sha"]})
    actual_ref=api("git/ref/heads/"+CUSTODY_BRANCH)
    need(ref["ref"]=="refs/heads/"+CUSTODY_BRANCH and ref["object"]["sha"]==commit["sha"]
         and actual_ref["object"]["sha"]==commit["sha"],"unique fresh custody ref")
    fence_inputs(inputs)
    report.update(passed=True,status="LOCKED_OFFICIAL_ARCHIVES_GIT_CUSTODY_READY",elapsed_seconds=time.monotonic()-start)
    rp=publish(OUT/"report.json",encoded(report));check()
    terminal={"passed":True,"report":rp,"index_blob":index_oid,"custody_commit":commit["sha"],
              "elapsed_seconds":time.monotonic()-start,"packages":360}
    publish(OUT/"terminal.json",encoded(terminal));check()
    print("LOCKED_CARGO_CUSTODY_TERMINAL "+json.dumps(terminal,sort_keys=True),flush=True);check()

def main():
    global SOURCE,OUT,INPUTS,start,deadline,DEADLINE,created,report
    need(len(sys.argv)==6 and sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"exact isolated arguments")
    SOURCE=Path(sys.argv[1]).absolute();OUT=Path(sys.argv[2]).absolute();INPUTS=Path(sys.argv[3]).absolute()
    mode=sys.argv[5];need(mode in ("download","publish"),"one original independent phase")
    start=time.monotonic();deadline=start+(450 if mode=="download" else 300);DEADLINE=deadline
    need(OUT.name==("R5-locked-cargo-download-v1" if mode=="download" else "R5-locked-cargo-custody-v1"),"exact fresh private output")
    os.umask(0o077);OUT.mkdir(mode=0o700);created=True
    report={"schema":"hia.R5.locked-cargo-transport.v1","mode":mode,"passed":False,"status":"HOLD",
        "runtime_commit":HEAD,"runtime_tree":TREE,"observer_sha256":sys.argv[4],
        "work_seconds":450 if mode=="download" else 300,"cleanup_seconds":3,"commands":commands,
        "cargo_executed":False,"native_executed":False,"configuration_qualified":False,
        "old_ROG_HOLD_preserved":True}
    inputs=restore_inputs()
    if mode=="download":download(inputs)
    else:publication(inputs)

def deadline_signal(signum,frame):
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    raise TimeoutError("same independent locked transport deadline")
if __name__=="__main__":
    signal.signal(signal.SIGTERM,deadline_signal)
    try:
        main()
    except BaseException as error:
        report.update(passed=False,status="HOLD",error_type=type(error).__name__,
                      error=str(error),elapsed_seconds=time.monotonic()-start)
        if "http://" in report["error"] or "https://" in report["error"]:
            report["error"]="fixed endpoint network or identity failure"
        if created:
            body=encoded(report);need(len(body)<=2<<20,"bounded failure receipt")
            publish(OUT/"HOLD.json",body,timed=False)
        print("LOCKED_CARGO_TRANSPORT_HOLD "+json.dumps({"passed":False,"type":type(error).__name__}),flush=True)
        raise
