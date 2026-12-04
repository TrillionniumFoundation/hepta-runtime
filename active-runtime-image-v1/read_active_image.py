import os, sys, json, hashlib, stat, subprocess, pathlib, time
BASE = pathlib.Path("/Users/qianqi/.local/lib/hepta-runtime")
LINK = BASE / "current"
IMAGE = LINK / "hepta-runtime"
PID = 58237
def stamp(s):
    return {"dev": s.st_dev, "ino": s.st_ino, "mode": s.st_mode, "nlink": s.st_nlink, "uid": s.st_uid, "gid": s.st_gid, "size": s.st_size, "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns}
def command(argv):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
    return {"argv":argv,"returncode":p.returncode,"stdout":p.stdout.decode("utf-8","strict"),"stderr":p.stderr.decode("utf-8","strict")}
out = {"schema":"runtime.installed-image-readonly-observation.v1","pid":PID,"observed_unix_ns":time.time_ns(),"loaded_bytes_attested":False,"source_revision_attested":False}
out["process_before"] = command(["/bin/ps","-p",str(PID),"-o","pid=,lstart=,comm="])
lb = LINK.lstat()
out["current_link_before"] = stamp(lb)
out["current_link_target"] = os.readlink(LINK) if stat.S_ISLNK(lb.st_mode) else None
physical = IMAGE.resolve(strict=True)
if os.path.commonpath([str(BASE), str(physical)]) != str(BASE):
    raise RuntimeError("installed referent outside exact runtime root")
out["physical_image_path"] = str(physical)
fd=os.open(str(physical),os.O_RDONLY|os.O_NOFOLLOW)
try:
    before=os.fstat(fd)
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError("image is not a regular file")
    digest=hashlib.sha256()
    count=0
    while True:
        b=os.read(fd,1048576)
        if not b: break
        count+=len(b); digest.update(b)
    after=os.fstat(fd)
    if stamp(before)!=stamp(after) or count!=before.st_size:
        raise RuntimeError("image changed during complete read")
    out["image"]={"before":stamp(before),"after":stamp(after),"bytes":count,"sha256":digest.hexdigest()}
finally:
    os.close(fd)
out["text_vnodes"] = command(["/usr/sbin/lsof","-a","-p",str(PID),"-d","txt","-F","pftDins"])
out["process_after"] = command(["/bin/ps","-p",str(PID),"-o","pid=,lstart=,comm="])
out["current_link_after"] = stamp(LINK.lstat())
if out["current_link_after"] != out["current_link_before"] or IMAGE.resolve(strict=True) != physical:
    raise RuntimeError("current selector changed during observation")
out["adjacent_identity_files"]=[]
for name in ["manifest.json","release.json","build-info.json","build.json","source.json","source-manifest.json","release-manifest.json"]:
    p=physical.parent/name
    try:
        s=p.lstat()
    except FileNotFoundError:
        continue
    out["adjacent_identity_files"].append({"path":str(p),"stat":stamp(s),"regular":stat.S_ISREG(s.st_mode)})
print(json.dumps(out,sort_keys=True,separators=(",",":")))
