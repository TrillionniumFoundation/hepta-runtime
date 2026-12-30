# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Install one reviewed mix_bytes application in a new private, local directory."""
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
PACKET="35665aedd33d4961abfcf05136bf1aca48d21693869b02f1692fba70e1c90dac"
BRIDGE="fb340b9740e70dd454f0431f7b3fc4ec64597104ec595f11719b5c33a24b5ac1"
SOURCE="1316c9201a3c969807da6b391a6b44be4cffe11e41eb4255d8f9504c49bd9dad"
ARM="ae24afb44749ff269372e15b0c9ad31042d7cc502488c10e7bfb9b03525dd83a"
X64="897b23cea9d24c92ad39052e8ce4db9ee755f8aea426a07863aed95034a065cf"
WORKER="875818ce371012bf8853df0fcdc66dc6ec931070b47aa0a6890907d21678c152"
APP={
    "mix.hepta":SOURCE,
    "collect.py":"cdeeff94081677bca7fbc96cb58fcaee917a390072548d7470381b510958d0d2",
    "probe.c":"f51e59b6a1485bd985c4d3a9f3cedba17e67f6a29c8ab54e795da45a61f9fe0b",
    "probe.h":"db950dce8ab70479e6862d5af072a25224ad6510f8e65bd6ce06e8211f8c1892",
}
SDK={
    "verify.py":"6a33ec385d447cfa0746b744bae6fc28274e727dce400397c95c7fd9a77459d7",
    "driver.py":"7f77e2c10e20321378b45581146f539e9237cd07e8b718837b7fc4a30412b449",
    "android_elf.py":"9ee19f9b93dc907d8ed68495973848dea47d4ed1f3c3808a8efb62d6f4aee3b7",
}
TARGETS={"host":"x86_64-unknown-linux-gnu","macos":"arm64-apple-macos13",
         "android":"aarch64-linux-android","ios":"arm64-apple-ios16.0",
         "linux":"aarch64-unknown-linux-gnu"}
LOCAL={("Linux","x86_64"):("host","linux-x64"),("Darwin","arm64"):("macos","macos-arm64")}


def digest(data):
    return sha256(data).hexdigest()


def need(ok,why):
    if not ok:
        raise ValueError(why)


def read(path,pin):
    need(path.is_file() and not path.is_symlink(),path.name)
    raw=path.read_bytes()
    need(digest(raw)==pin,"unexpected bytes in "+path.name)
    return raw


def install(hepta,bridge,packet,out):
    os.umask(0o077)
    need(sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site,"python3 -IBS required")
    need(not out.exists() and not out.is_symlink(),"new output directory required")
    local=(platform.system(),platform.machine())
    need(local in LOCAL and sys.byteorder=="little","unsupported host")
    key,label=LOCAL[local]
    data=json.loads(read(packet,PACKET))
    need(data["source"]==SOURCE,"source binding")
    files={name:bytes.fromhex(value) for name,value in data["files"].items()}
    need(set(files)=={name+".o" for name in TARGETS}|{"mix_bytes.h"},"unexpected object set")
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        work=Path(temp).resolve()
        stage=work/"stage"
        stage.mkdir(mode=0o700)
        for folder,paths in (("hia_mobile_app",APP),("hia_portable_sdk_corpus",SDK)):
            for name,pin in paths.items():
                (work/name).write_bytes(read(hepta/"experiments"/folder/name,pin))
        sys.path.insert(0,str(work))
        import verify
        import collect
        arm=verify.android_elf.parse(files["android.o"],["mix_bytes"])[0]["mix_bytes"]
        need(files["android.o"]==files["linux.o"] and digest(arm)==ARM,"ARM object")
        for obj,sdk in (("ios","iphoneos"),("macos","macosx")):
            code=verify.inspect(files[obj+".o"],sdk,1)[0]["_mix_bytes"]
            need(code==arm,"Apple function")
        host=files["host.o"]
        need(host[:7]==b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH",host,16)==(1,62),"x64")
        shoff=struct.unpack_from("<Q",host,40)[0]
        off,n=struct.unpack_from("<QQ",host,shoff+64+24)
        x64=host[off:off+n]
        need(digest(x64)==X64,"x64 function")
        code=x64 if key=="host" else arm
        for name in ("mix_bytes.h",key+".o"):
            (work/name).write_bytes(files[name])
        (work/"worker.c").write_bytes(read(HERE/"worker.c",WORKER))
        (work/"identity.h").write_text('#define HIA_SOURCE "'+SOURCE+'"\n#define HIA_ARM64 "'+ARM+'"\n')
        compiler="/usr/bin/cc" if key=="host" else "/usr/bin/clang"
        flags=[] if key=="host" else ["-arch","arm64","-mmacosx-version-min=13.0"]
        env=dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin",LC_ALL="C",HOME=str(work),TMPDIR=str(work),
                 CLANG_MODULE_CACHE_PATH=str(work/"modules"))
        subprocess.run([compiler,*flags,"-O2","-Wall","-Wextra","-Werror","-std=c11",
                        '-DHIA_TARGET="'+label+'"',"worker.c","probe.c",key+".o","-o","mix-worker"],
                       cwd=work,env=env,timeout=90,stdin=subprocess.DEVNULL,check=True)
        image=(work/"mix-worker").read_bytes()
        need(image.count(code)==1,"linked mix_bytes byte range")
        receipt=subprocess.check_output(["./mix-worker","--probe"],cwd=work,env=env,timeout=5,
                                        stdin=subprocess.DEVNULL)
        need(collect.parse(receipt,"a74112bed4038c5e")==label,"local ABI self-test")
        (work/"mix-worker").rename(stage/"mix-worker")
        (stage/"mix-worker").chmod(0o500)
        (stage/"transport.py").write_bytes(read(bridge/"server.py",BRIDGE))
        profiles={target:dict(target=target,package_sha256=PACKET,function="mix_bytes",
                             source_sha256=SOURCE,object_sha256=digest(files[k+".o"]),
                             function_sha256=X64 if k=="host" else ARM,
                             core="hepta.hia.program.v9",abi="mix_bytes.readbuf-mutbuf-u32-u32.v1")
                  for k,target in TARGETS.items()}
        info=dict(target=TARGETS[key],profiles=profiles,worker_sha256=digest(image))
        (stage/"installed.json").write_text(json.dumps(info,sort_keys=True)+"\n")
        template=(HERE/"server.py").read_bytes()
        need(template.count(b"APPROVED_INSTALLATION_DIGEST")==1,"manifest placeholder")
        pin=digest((stage/"installed.json").read_bytes()).encode()
        (stage/"server.py").write_bytes(template.replace(b"APPROVED_INSTALLATION_DIGEST",pin))
        for name in ("transport.py","server.py","installed.json"):
            (stage/name).chmod(0o400)
        stage.rename(out)
        print(json.dumps(dict(target=TARGETS[key],worker_bytes=len(image),worker_sha256=digest(image),
                              code_bytes=len(code),code_offset=image.index(code),
                              receipt_sha256=digest(receipt),probe_cases=7,abi_controls=2),
                         sort_keys=True))


if __name__=="__main__":
    if len(sys.argv)!=5:
        raise SystemExit("install.py HEPTA LOCAL_BRIDGE PROGRAM_JSON NEW_DIR")
    install(*(Path(x).absolute() for x in sys.argv[1:]))
