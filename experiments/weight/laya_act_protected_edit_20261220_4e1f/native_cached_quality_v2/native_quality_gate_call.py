#!/usr/bin/env python3
"""One pinned six-u32 HIA invocation in a separate process; no model or owner."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import sys

LIBRARY_SHA="e0771b2e10a8eff25718c12b8d1df6b331dbd1e63db0588986747801099d53be"

def need(ok,message):
    if not ok:raise ValueError(message)

def read_pin(path,expected,cap):
    p=Path(path);s=p.lstat()
    need(p.is_absolute() and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=cap,"regular bounded single-link file")
    raw=p.read_bytes();a=p.lstat()
    need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns),"immutable read")
    need(len(raw)==s.st_size and hashlib.sha256(raw).hexdigest()==expected,"file hash")
    return raw

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("request","request-sha256","library","library-sha256","protocol-sha256","self-sha256"):
        ap.add_argument("--"+name,required=True)
    a=ap.parse_args();calls=0;value=None;arguments=None
    result={"schema":"hepta.act.native-quality-call-result.v1","protocol_sha256":a.protocol_sha256,
            "request_sha256":a.request_sha256,"library_sha256":a.library_sha256,"new_model_calls":0,"owner_calls":0}
    try:
        read_pin(str(Path(__file__).absolute()),a.self_sha256,65536)
        need(sys.platform.startswith("linux") and platform.machine().lower() in ("x86_64","amd64"),"qualified SysV AMD64 Linux platform")
        need(not os.environ.get("LD_PRELOAD"),"loader interposition outside qualified contract")
        need(a.library_sha256==LIBRARY_SHA,"qualified native image identity")
        library=read_pin(a.library,a.library_sha256,65536)
        need(len(library)==13720 and library[:6]==b"\x7fELF\x02\x01","qualified little-endian ELF64")
        request=json.loads(read_pin(a.request,a.request_sha256,65536))
        need(request["schema"]=="hepta.act.native-quality-call.v1" and request["protocol_sha256"]==a.protocol_sha256,"call request identity")
        arguments=request["arguments"]
        need(isinstance(arguments,list) and len(arguments)==6 and all(type(x) is int and 0<=x<2**32 for x in arguments),"exact six u32 arguments")
        lib=ctypes.CDLL(a.library,mode=os.RTLD_NOW|os.RTLD_LOCAL)
        fn=lib.act_quality_gate;fn.argtypes=[ctypes.c_uint32]*6;fn.restype=ctypes.c_uint32
        calls+=1;value=int(fn(*arguments))
        read_pin(a.library,a.library_sha256,65536)
        need(value in (0,1,2),"native decision range")
        result.update(status="RETURNED",arguments=arguments,native_calls=calls,native_return=value,
                      entry="act_quality_gate",abi="SYSV_AMD64_6_U32_TO_U32",dynamic_binding="NOW")
        print(json.dumps(result,sort_keys=True));return 0
    except Exception as exc:
        result.update(status="NATIVE_LOAD_OR_CALL_FAILED",arguments=arguments,native_calls=calls,native_return=value,
                      error_type=type(exc).__name__,error=str(exc),python_fallback=False)
        print(json.dumps(result,sort_keys=True));return 3

if __name__=="__main__":raise SystemExit(main())
