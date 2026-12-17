"""One closed native call for the explicit two-coordinate research profile.

No Actor, optimizer, DP, quantization, source installation or live-model access.
The Runtime owner supplies the exact sealed spec, owns dispatch, and observes the
original result. This worker cannot decide full-model quality or publication.
"""
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time

PATCH_IMAGE = {"bytes":27632,"sha256":"a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"}
FIELDS = {"schema","ordinal","kind","claim_directory","python_image_sha256",
    "worker_sha256","image_path","image_pin","input0_hex","input1_hex",
    "output_bytes","protocol_sha256","entry"}
MAX_FILE = 4 * 1024 * 1024

def need(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def unique(pairs):
    out = {}
    for key,value in pairs:
        need(key not in out,"duplicate JSON key")
        out[key] = value
    return out

def parse(raw):
    return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def read(path, maximum, expected=None, keep=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,"exact absolute immutable path")
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    retained = False
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_uid==os.geteuid()
            and first.st_nlink==1 and not first.st_mode&0o022
            and 0<=first.st_size<=maximum,"owned bounded single-link input")
        raw = b""
        while len(raw)<=maximum:
            chunk=os.read(fd,min(1048576,maximum+1-len(raw)))
            if not chunk:break
            raw+=chunk
        last=os.fstat(fd)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,s.st_mode,s.st_uid)
        need(identity(first)==identity(last) and len(raw)==first.st_size,"stable complete original input")
        if expected is not None:need(pin(raw)==expected,"whole original input pin")
        if keep:
            retained = True
            return raw,fd,identity(first)
        return raw
    finally:
        if not retained:os.close(fd)

def write_new(path, raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        at=0
        while at<len(raw):
            count=os.write(fd,raw[at:])
            need(count>0,"complete evidence write")
            at+=count
        os.fsync(fd)
    finally:os.close(fd)

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def unhex(value, extent):
    need(type(value) is str and len(value)==2*extent
        and all(c in "0123456789abcdef" for c in value),"exact lowercase input hex")
    return bytes.fromhex(value)

def main():
    need(len(sys.argv)==3,"one spec path and its complete SHA")
    start=time.monotonic();claim=None;created=False;image_fd=None;attempts=returns=0
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("one native call deadline")))
    signal.alarm(10)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(8,9))
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    os.umask(0o077)
    try:
        raw=read(sys.argv[1],32768)
        need(hashlib.sha256(raw).hexdigest()==sys.argv[2],"frozen original spec")
        spec=parse(raw)
        need(type(spec) is dict and set(spec)==FIELDS
            and spec["schema"]=="wsp-f64-two-coordinate-single-native-call.v1"
            and spec["ordinal"] in ("1","2","3"),"closed explicit profile")
        ordinal=int(spec["ordinal"]);kind=spec["kind"]
        need((ordinal==1 and kind=="local_admission")
            or (ordinal in (2,3) and kind=="patch"),"three closed original roles")
        own=read(str(Path(__file__).resolve()),65536)
        need(hashlib.sha256(own).hexdigest()==spec["worker_sha256"],"entire worker identity")
        python=read(str(Path(sys.executable).resolve()),33554432)
        need(hashlib.sha256(python).hexdigest()==spec["python_image_sha256"],"actual interpreter image")
        need(sys.byteorder=="little" and ct.sizeof(ct.c_void_p)==8
            and os.uname().machine in ("x86_64","amd64"),"qualified foreign ABI")
        for key in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS"):
            need(os.environ.get(key)=="1","closed one-thread environment")
        need(type(spec["protocol_sha256"]) is str and len(spec["protocol_sha256"])==64
            and all(c in "0123456789abcdef" for c in spec["protocol_sha256"])
            and spec["protocol_sha256"]!="0"*64,"pinned local protocol")
        if kind=="local_admission":
            extents=(3136,128,256);entry="wspq60_f17"
        else:
            extents=(1568,48,1568);entry="wsp18_patch_f0"
            need(spec["image_pin"]==PATCH_IMAGE,"qualified original physical patch image")
        need(spec["entry"]==entry and spec["output_bytes"]==str(extents[2]),"exact native entry/extent")
        inputs=[unhex(spec["input0_hex"],extents[0]),unhex(spec["input1_hex"],extents[1])]
        if kind=="patch":
            need([int.from_bytes(inputs[1][i:i+8],"little") for i in (0,24)]==[113,146],
                 "exact two physical patch words")
        image, image_fd, image_identity=read(spec["image_path"],MAX_FILE,spec["image_pin"],keep=True)
        claim=Path(spec["claim_directory"])
        cwd=Path.cwd().resolve(strict=True)
        need(claim==cwd/("claim_%02d"%ordinal)
            and claim.parent.resolve(strict=True)==cwd and not os.path.lexists(claim),"one create-only call namespace")
        claim.mkdir(mode=0o700);created=True;sync_dir(cwd)
        write_new(claim/"SPEC.original.json",raw)
        write_new(claim/"LOAD_INTENT.json",canonical({"schema":"wsp-two-coordinate-native-intent.v1",
            "call_spec_sha256":sys.argv[2],"image":spec["image_pin"],"entry":entry,
            "input0":pin(inputs[0]),"input1":pin(inputs[1]),"native_calls_max":1,
            "model_calls":0,"quality_decisions":0,"automatic_retry":False}))
        sync_dir(claim)
        library=ct.CDLL("/proc/self/fd/"+str(image_fd))
        function=getattr(library,entry)
        function.argtypes=[ct.c_void_p,ct.c_uint64,ct.c_void_p,ct.c_uint64,ct.c_void_p,ct.c_uint64]
        function.restype=ct.c_uint64
        buffers=[]
        for body in inputs:
            b=ct.create_string_buffer(len(body)+32);ct.memset(ct.addressof(b),165,ct.sizeof(b))
            ct.memmove(ct.addressof(b)+16,body,len(body));buffers.append(b)
        output=ct.create_string_buffer(extents[2]+32);ct.memset(ct.addressof(output),165,ct.sizeof(output))
        before=[bytes(b) for b in buffers]
        write_new(claim/"CALL_INTENT.json",canonical({"native_attempt":1,"entry":entry,
            "image":spec["image_pin"],"call_spec_sha256":sys.argv[2]}));sync_dir(claim)
        attempts=1
        status=int(function(ct.addressof(buffers[0])+16,extents[0],
            ct.addressof(buffers[1])+16,extents[1],ct.addressof(output)+16,extents[2]))
        returns=1
        body=ct.string_at(ct.addressof(output)+16,extents[2])
        write_new(claim/"RETURN.original.json",canonical({"full_u64_return":str(status),
            "output_hex":body.hex(),"output_sha256":pin(body)["sha256"]}))
        need(all(bytes(b)==v for b,v in zip(buffers,before,strict=True))
            and bytes(output)[:16]==b"\xa5"*16 and bytes(output)[-16:]==b"\xa5"*16,
            "unchanged full input allocations and output redzones")
        need(status==extents[2] or body==b"\xa5"*extents[2],"rejection output untouched")
        now=os.fstat(image_fd)
        need((now.st_dev,now.st_ino,now.st_size,now.st_mtime_ns,now.st_ctime_ns,now.st_nlink,now.st_mode,now.st_uid)==image_identity,
             "loaded image identity unchanged")
        result={"qualified_image_sha256":spec["image_pin"]["sha256"],"entry":entry,
            "native_calls":"1","full_u64_return":str(status),"output_hex":body.hex(),
            "output_sha256":pin(body)["sha256"],"call_spec_sha256":sys.argv[2]}
        if kind=="local_admission":
            result.update(schema="hepta-wsp-two-coordinate-admission-return-v1",
                protocol_sha256=spec["protocol_sha256"],
                input0_sha256=pin(inputs[0])["sha256"],input1_sha256=pin(inputs[1])["sha256"],
                input0_after_sha256=pin(inputs[0])["sha256"],input1_after_sha256=pin(inputs[1])["sha256"])
        else:
            result.update(schema="hepta-wsp-f64-patch-return-v1",
                input_payload_sha256=pin(inputs[0])["sha256"],patch_sha256=pin(inputs[1])["sha256"],
                input_after_sha256=pin(inputs[0])["sha256"],patch_after_sha256=pin(inputs[1])["sha256"])
        result_raw=canonical(result)
        need(len(result_raw)<=16384 and time.monotonic()-start<10,"bounded complete original result")
        write_new(claim/"RESULT.json",result_raw);sync_dir(claim)
        need(os.write(1,result_raw)==len(result_raw),"complete one-shot stdout")
    except BaseException as exc:
        if created:
            try:
                write_new(claim/"FAILURE.json",canonical({"complete":False,"error_type":type(exc).__name__,
                    "error":str(exc),"native_attempts":attempts,"native_returns":returns,"automatic_retry":False}))
                sync_dir(claim)
            except BaseException:pass
        raise
    finally:
        if image_fd is not None:os.close(image_fd)
        signal.alarm(0)

if __name__=="__main__":main()
