# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild the exact prior HIA candidates. The benchmarks never consume third-party objects."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from time import perf_counter_ns
import json
import os
import subprocess
import sys

REPORT = "29495af92753e043406806ab27b3aa15a2016c7506c94f975e34e13c76fafdfa"
KEYS = ("bytesum","multi","wire")
KINDS = ("base","context","rust","cpp")
HERE = Path(__file__).resolve().parent


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def dump(path,data):
    path.write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")


def read_report(im):
    raw = (im/"report.json").read_bytes()
    require(digest(raw)==REPORT,"different verified cohort")
    return json.loads(raw)


def validate(directory,reference):
    got = json.loads((directory/"report.json").read_text())
    expected = json.loads(json.dumps(reference))
    expected["native"] = False
    for case in expected["cases"].values():
        for row in case["tests"]:
            for data in row["measurements"].values():
                del data["native"]
    require(got==expected,"prior IM model did not reproduce")


def linked(path):
    raw = path.read_bytes()
    require(raw[:6]==b"\x7fELF\2\1" and unpack_from("<HH",raw,16)==(2,62),"ELF64 executable")
    start, = unpack_from("<Q",raw,40)
    stride,n = unpack_from("<HH",raw,58)
    require(stride==64 and n>0,"section table")
    sections = [unpack_from("<IIQQQQIIQQ",raw,start+i*stride) for i in range(n)]
    symbols, = [s for s in sections if s[1]==2]
    strings = sections[symbols[6]][4]
    result = {}
    for i in range(symbols[4],symbols[4]+symbols[5],24):
        off,info,_,index,addr,size = unpack_from("<IBBHQQ",raw,i)
        if info!=18 or not index:
            continue
        name = raw[strings+off:raw.index(0,strings+off)].decode("ascii")
        _,_,flags,va,offset,count,*_ = sections[index]
        if flags==6 and va<=addr<va+count:
            result[name]=(addr,raw[offset+addr-va:offset+count],size)
    return result


def compile_pair(work,images):
    times = {}
    def run(name,cmd):
        start = perf_counter_ns()
        subprocess.run(cmd,check=True,cwd=work,timeout=120)
        times[name] = perf_counter_ns()-start
    rust = os.environ["RUSTC"]
    cpp = ["g++","-std=c++17","-O3","-march=native","-fno-exceptions","-fno-rtti","-ffunction-sections",
           "-Wall","-Wextra","-Werror","-c"]
    run("rust",[rust,"--edition=2021","--crate-type=lib","-Cpanic=abort","-Copt-level=3",
                "-Ccodegen-units=1","--emit=obj","-Ctarget-cpu=native",HERE/"native.rs","-o","rust.o"])
    for key in ("driver","native"):
        run(key,[*cpp,HERE/(key+".cpp"),"-o",key+".o"])
    objects = []
    for name,(path,_,_) in images.items():
        run(name,["objcopy","--redefine-sym","f0="+name,path,name+".o"])
        objects.append(name+".o")
    objects += ["rust.o","native.o"]
    summaries = {}
    for label,items in (("first",objects),("second",objects[::-1])):
        run(label,["g++","-no-pie","-Wl,-z,noexecstack","driver.o",*items,"-o",label])
        symbols = linked(work/label)
        summary = {}
        for kind in KINDS:
            for key in KEYS:
                name = kind+"_"+key
                addr,body,size = symbols[name]
                if kind in KINDS[:2]:
                    _,expected,n = images[name]
                    # f0 is only the 78-byte ABI wrapper. Include all following private code.
                    require(size==78 and digest(body[:n])==expected,"linked .text drift "+name)
                    summary[name] = dict(offset_mod64=addr%64,full_text=n,sha256=expected)
                else:
                    summary[name] = dict(offset_mod64=addr%64,entry_symbol_only=size)
        summaries[label] = dict(sha256=digest((work/label).read_bytes()),symbols=summary)
    return times,summaries


def main():
    hepta,runtime,hia,im,work = (Path(x).resolve() for x in sys.argv[1:6])
    mode = sys.argv[6]
    require(mode in ("size","bulk"),"select a fixed proposal family")
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64")
    require(len(os.sched_getaffinity(0))==1,"pin this process to one CPU")
    work.mkdir(mode=0o700)
    tmp = work/"tmp"
    tmp.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(tmp)
    reference = read_report(im)
    require(digest(hia.read_bytes())==reference["assembler"],"HIA identity")
    directory = work/"verified"
    start = perf_counter_ns()
    subprocess.run([sys.executable,"-IB",im/"check.py",hepta,runtime,hia,directory],
                   check=True,timeout=180)
    validate(directory,reference)
    elapsed = perf_counter_ns()-start
    images,extra = {},{}
    start = perf_counter_ns()
    if mode=="bulk":
        sys.path[:0] = [str(HERE),str(im),str(hepta)]
        from audit import audit
        for key in ("multi","wire"):
            extra[key] = audit(key,directory/key,hia)
    check_bulk = perf_counter_ns()-start
    for key in KEYS:
        case = reference["cases"][key]
        for kind,version in (("base","base"),("context",case["selected"])):
            record = case["artifacts"][version]
            if kind=="context" and key in extra:
                version = "bulk"
                record = extra[key]
            path = directory/key/(version+".o")
            require(digest(path.read_bytes())==record["elf"],"object identity")
            images[kind+"_"+key] = (path,record["flat"],record["text_bytes"])
    times,summaries = compile_pair(work,images)
    model = next(s.partition(":")[2].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                 if s.startswith("model name"))
    versions = {exe:subprocess.check_output([cmd,"--version"],text=True).splitlines()[0]
                for exe,cmd in (("rustc",os.environ["RUSTC"]),("g++","g++"),("objdump","objdump"))}
    dump(work/"build.json",dict(cpu=model,prior_report=REPORT,verified_cohort_ns=elapsed,
         times_ns=times,links=summaries,versions=versions,extra=extra,extra_checks_ns=check_bulk,mode=mode))


if __name__=="__main__":
    main()
