"""Read-only live observer derived from the fixed source capture helper."""
import base64,hashlib,json,os,stat,sys,time
from pathlib import Path
def require(condition, message):
    if not condition:
        raise ValueError("native Read live inputs: " + message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def wire(value, newline=True):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return raw + (b"\n" if newline else b"")


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("non-finite JSON field")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def absolute(path):
    require(type(path) is str and path.startswith("/") and path != "/"
            and len(os.fsencode(path)) <= 4095 and "\0" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")[1:]),
            "canonical absolute path required")
    return path


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def open_path(path, *, directory=False):
    parts = absolute(str(path)).split("/")[1:]
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in parts[:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                            | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        return os.open(parts[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def git_tree(rows):
    tree = {}
    for row in rows:
        parts = row["path"].split("/")
        node = tree
        for name in parts[:-1]:
            node = node.setdefault(name, {})
        require(parts[-1] not in node, "duplicate source path")
        node[parts[-1]] = (row["mode"], row["blob"])
    def build(node):
        data = bytearray()
        for name, value in sorted(node.items(), key=lambda pair:
                                  (pair[0] + ("/" if isinstance(pair[1], dict) else "")).encode()):
            mode, blob = ("40000", build(value)) if isinstance(value, dict) else value
            data += mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(blob)
        return hashlib.sha1(b"tree " + str(len(data)).encode() + b"\0" + data).hexdigest()
    return build(tree)


def source_snapshot(root, rows, expected_tree, deadline):
    root = Path(absolute(str(root)))
    require(type(rows) is list and rows == sorted(rows, key=lambda row: row["path"]),
            "exact sorted source rows required")
    for row in rows:
        require(type(row) is dict and set(row) == {"path", "mode", "blob", "bytes"}
                and type(row["path"]) is str and "\0" not in row["path"]
                and all(part not in ("", ".", "..") for part in row["path"].split("/"))
                and row["mode"] in ("100644", "100755")
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= 64 << 20
                and type(row["blob"]) is str and len(row["blob"]) == 40
                and all(char in "0123456789abcdef" for char in row["blob"]),
                "closed regular source row required")
    require(git_tree(rows) == expected_tree, "source row Git tree differs")
    expected = {row["path"] for row in rows}
    require(len(expected) == len(rows), "duplicate source file")
    actual = set()
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(folder)/name).is_symlink(), "source directory symlink")
        for name in files:
            actual.add(str((Path(folder)/name).relative_to(root)))
    require(actual == expected, "complete source file inventory differs")
    result = []
    for row in rows:
        path = root/row["path"]
        fd = open_path(path)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size == row["bytes"] and before.st_uid in (0, os.geteuid())
                    and not before.st_mode & 0o022, "source object differs: " + row["path"])
            raw = bytearray()
            while len(raw) < before.st_size:
                require(time.monotonic() < deadline, "complete source snapshot deadline")
                block = os.read(fd, min(65536, before.st_size-len(raw)))
                require(bool(block), "source truncated")
                raw.extend(block)
            require(not os.read(fd, 1) and stamp(before) == stamp(os.fstat(fd)), "source changed")
            mode = "100755" if before.st_mode & 0o111 else "100644"
            require(mode == row["mode"] and git_blob(raw) == row["blob"], "source Git blob/mode differs")
            fresh = open_path(path)
            try:
                require(stamp(os.fstat(fresh)) == stamp(before), "source name was replaced during capture")
            finally:
                os.close(fresh)
            result.append({"path": row["path"], "mode": mode, "blob": row["blob"], **pin(raw)})
        finally:
            os.close(fd)
    return result




sha=digest
tree_hash=git_tree
_original_snapshot=source_snapshot
def snapshot(root,rows,tree,deadline):
    fd=open_path(root,directory=True);os.close(fd)
    result=_original_snapshot(root,rows,tree,deadline)
    return result

def read(path,maximum,deadline,expected=None):
    require(type(maximum) is int and 0<=maximum<=1<<30,"bounded read required")
    fd=open_path(path)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid in (0,os.geteuid())
                and not before.st_mode&0o022 and 0<=before.st_size<=maximum,"bounded ordinary owned input required")
        raw=bytearray()
        while len(raw)<before.st_size:
            require(time.monotonic()<deadline,"original capture deadline")
            block=os.read(fd,min(65536,before.st_size-len(raw)))
            require(block,"captured input truncated");raw.extend(block)
        require(not os.read(fd,1) and stamp(before)==stamp(os.fstat(fd)),"held input changed")
        fresh=open_path(path)
        try:require(stamp(before)==stamp(os.fstat(fresh)),"original path replaced")
        finally:os.close(fresh)
        require(time.monotonic()<deadline,"original capture deadline")
        raw=bytes(raw)
        row={"path":str(path),"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(before.st_mode),"identity":list(stamp(before))}
        if expected is not None:
            require(set(expected)<={"bytes","sha256","mode"} and "sha256" in expected
                    and all(row[k]==v for k,v in expected.items()),"complete input pin differs")
        return raw,row
    finally:os.close(fd)

def dispatch(request):
    require(type(request) is dict and request.get("schema")=="hepta.native-read.live-readonly-request.v1","closed observer request")
    deadline=time.monotonic()+20;op=request.get("operation")
    if op=="source":
        require(set(request)=={"schema","operation","root","rows","tree"},"source fields")
        return {"source":snapshot(request["root"],request["rows"],request["tree"],deadline)}
    if op=="tree":
        require(set(request)=={"schema","operation","root"},"state tree fields")
        root=Path(absolute(request["root"]));fd=open_path(root,directory=True);os.close(fd)
        rows=[];total=0
        for folder,dirs,names in os.walk(root,followlinks=False):
            require(not any((Path(folder)/name).is_symlink() for name in dirs),"state symlink")
            for name in sorted(names):
                raw,row=read(Path(folder)/name,64<<20,deadline);total+=len(raw)
                require(len(rows)<4096 and total<=64<<20,"bounded complete state")
                row["relative"]=str((Path(folder)/name).relative_to(root));rows.append(row)
        return {"state":sorted(rows,key=lambda row:row["relative"])}
    if op=="installed":
        require(set(request)=={"schema","operation","root","inventory"},"installed fields")
        root=Path(absolute(request["root"]));inventory=request["inventory"]
        require(set(inventory)=={"files","directories"} and len(inventory["files"])==27,"complete 27-file inventory")
        actual_files=set();actual_dirs={""}
        for folder,dirs,names in os.walk(root,followlinks=False):
            for name in dirs:
                path=Path(folder)/name
                require(not path.is_symlink(),"installed directory symlink")
                actual_dirs.add(str(path.relative_to(root)))
            actual_files.update(str((Path(folder)/name).relative_to(root)) for name in names)
        require(actual_files=={r["path"] for r in inventory["files"]}
                and actual_dirs=={r["path"] for r in inventory["directories"]},"installed full membership differs")
        for row in inventory["directories"]:
            fd=open_path(root/row["path"],directory=True)
            try:
                st=os.fstat(fd)
                require(stat.S_IMODE(st.st_mode)==row["mode"] and st.st_uid==os.geteuid(),"installed directory identity differs")
            finally:os.close(fd)
        return {"installed":[read(root/r["path"],16<<20,deadline,{k:r[k] for k in ("bytes","sha256","mode")})[1]
                             for r in inventory["files"]]}
    require(op=="files" and set(request)=={"schema","operation","files"} and type(request["files"]) is list
            and 0<len(request["files"])<=128,"only closed read-only operations")
    require(len({r["path"] for r in request["files"]})==len(request["files"]),"duplicate requested input")
    rows=[]
    for item in request["files"]:
        require(set(item)<={"path","maximum","expected","retain","optional"} and set(item)>={"path","maximum","retain"}
                and type(item["retain"]) is bool,"closed bounded file request")
        try:
            raw,row=read(item["path"],item["maximum"],deadline,item.get("expected"))
            if item["retain"]:row["base64"]=base64.b64encode(raw).decode()
            rows.append(row)
        except BaseException as error:
            rows.append({"path":item["path"],"error":{"type":type(error).__name__,"message":str(error),
                "errno":getattr(error,"errno",None)},"optional_absence":bool(item.get("optional") and isinstance(error,FileNotFoundError))})
    return {"files":rows}

def main():
    raw=sys.stdin.buffer.read((2<<20)+1)
    require(0<len(raw)<=2<<20,"bounded observer input")
    result=dispatch(decode(raw))
    output=wire({"schema":"hepta.native-read.live-readonly-result.v1",**result,
                 "native_target_entries":0,"manager_invoked":False,"lease_applied":False})
    require(len(output)<=24<<20,"complete observer output bound")
    sys.stdout.buffer.write(output)

if __name__=="__main__":main()
