# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only byte staging. No imports of staged modules or scientific calls."""
from pathlib import Path,PurePosixPath
import argparse,hashlib,json,os,platform,resource,signal,stat,sys,time,traceback,zipfile
ROOT=Path("/home/qian-qi/wsp_b4_native_lpm_20261215_5177_v1")
PREFIX="examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/"
EXPECTED=json.loads("{\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/api.py\":{\"bytes\":8379,\"sha256\":\"3d3a8cf1992a6e72c2b4dcdc9cab31d19a21783e70cde97806c04038436c99e5\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/authority.py\":{\"bytes\":2881,\"sha256\":\"98da32f3a2e144e8233fbd933f3d31dbb4b68a98408383a1bc94d985c069382c\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/B_H_TERMINAL.original.json\":{\"bytes\":956,\"sha256\":\"396b692137b35d2612fca6bdda0525552c6f8131be1e88d000354749ccaa5cb6\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/B_INPUT_SELECTION.json\":{\"bytes\":18450,\"sha256\":\"d53baef96c40ff8fcb12b92a527a331c3a9083c477add34e17dfcc633ae98248\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/cloud120_owner.py\":{\"bytes\":9379,\"sha256\":\"69522006cce383b8ad88edc73dbee67543fa7bec4848dad928324ad84fb750da\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/common.py\":{\"bytes\":9663,\"sha256\":\"a50cc2c9e8f44a1d9c35d01609af968d015c8c9cecafc6b204c63a1818b60b60\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/contract.py\":{\"bytes\":5000,\"sha256\":\"80da37b56fadfbdd66109e80a90929eb6df9ab0e32ea067eea2ab040c70ff31d\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/INPUT_SELECTION.json\":{\"bytes\":27188,\"sha256\":\"9d89905ea8606f1803d366c1aef910720e3ea0c0e8bc375da0b90f27d1df57fc\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/inputs.py\":{\"bytes\":6703,\"sha256\":\"c97c12dbebb1cd1ae1bb5cf2944791db934800da2380ea1cdb18b6ff3fc496c0\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/lpm_certificates.py\":{\"bytes\":7939,\"sha256\":\"61947c57dc05ded9f87499bb9882376e952751b450542081d651b30cf52e2782\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/lpm_native.py\":{\"bytes\":3850,\"sha256\":\"6d4955b9978a3b046d0bc3ff86a21a806b074951e99fa8a5a8d58e07b7d0f4a3\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/lpm_objectives.py\":{\"bytes\":8784,\"sha256\":\"b8a4c6c73c26f99edbecd656df200fbbf0aad9537cbc07138a52e3e6ec98ebe0\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/lpm_retained.py\":{\"bytes\":7690,\"sha256\":\"3a6be2e6fc0133097aa6a7541b6966b21c996e4849841827e0bf2be943b2577d\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/lpm_support.py\":{\"bytes\":4717,\"sha256\":\"11be01a38db57785bcb8382e4cf97aeb956d03b6a9b91099ef62ccfbdc6b999a\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/ORIGINAL_ABI3_ACCEPTANCE.json\":{\"bytes\":1160,\"sha256\":\"a79608827ecabf4f85aefd99d2a99768c344a27f380b98bb8e0370384e5920d2\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/ORIGINAL_INPUT_MANIFEST.json\":{\"bytes\":36040,\"sha256\":\"037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/PROTOCOL_FROZEN.json\":{\"bytes\":8192,\"sha256\":\"28bc1801ed76f23b1941ae28082707385de773c72b0910385a7eb546e0ae7bf1\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/README.zh-CN.md\":{\"bytes\":6060,\"sha256\":\"819ccfc6dde89ff74bca741b77dfd40a5e3f8dd1648e22de2889e61a9d579f89\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/run_lpm.py\":{\"bytes\":12325,\"sha256\":\"0294b98044b6ccc5bea02fd5760adcbb0c881cf11ba493e9c8ef32e3a5f8c333\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/run_owner.py\":{\"bytes\":4566,\"sha256\":\"286c12551bd9968bd81dd261e9317453b60cade8fd3ec8155ee84339372b3fd6\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/RUNTIME_AND_ABI.json\":{\"bytes\":2284,\"sha256\":\"afb1ac7c8d83bba9f522b963bd013f53aafd5c938bc0200e8ea4552bf2ffc729\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/SOURCE_REFERENCES.json\":{\"bytes\":3067,\"sha256\":\"ab3866b10f92eee3fd6709a682d9c007bdc45f3e3d0edd1798153e32145cce9e\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/view.py\":{\"bytes\":5203,\"sha256\":\"0cc5a90266569f4d5f573c1770ec93733cdf5b7cbe854690d2628e9354df0fa3\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/world.py\":{\"bytes\":5545,\"sha256\":\"a36467e154e7938e8cfa4d29abb3dd586c4836d1c78d607ceee16d7bc991546c\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/source/SOURCE_SEAL.json\":{\"bytes\":3429,\"sha256\":\"cbe78a7d19241a5207358c0b2d9282d5c20489e15942cf1c7f89adc6625c3da1\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/workflow/ACTUAL_BINDING_UNEXECUTED.json\":{\"bytes\":869,\"sha256\":\"f6edbf9959356310c5dc3ca4e4271483a20e6dc73defeb1fbaeb75d798b34b10\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/workflow/UNEXECUTED_SCIENCE_REQUEST.json\":{\"bytes\":774,\"sha256\":\"6fd5a346e18639510ca156608c89cabf0fe07f1c24b5b0792ae8cb59100f60cb\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/workflow/CREATE_ONLY_STAGE_PLAN.json\":{\"bytes\":7040,\"sha256\":\"6314a084bfe0d120f69dc9b983d2844555e36688661b5a1479149111074712dd\"},\"examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1/workflow/AUTHOR_STATIC_REVIEW.json\":{\"bytes\":1646,\"sha256\":\"585d0044d084ffc8990d14b0bc74bad53bbd29dd8448a0741e14a5a48e87dbee\"}}")
STAGE_KEY="wsp-b4-native192-byte-stage-20261215-5177-v1"
MAX_BYTES=128<<20
CURRENT_CHECK=None
def need(ok,why):
    if not ok:raise ValueError(why)
def parse(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON constant")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def data(obj):return (json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def sid(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def version(s):return ":".join(str(x) for x in (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
def dirsync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw):
    need(type(raw) is bytes and len(raw)<=1<<20,"bounded stage output")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    dirsync(path.parent)
    return ident(raw)
def hash_file(path,pin,seen,budget,keep=False):
    global CURRENT_CHECK
    CURRENT_CHECK={"path":str(path),"expected":pin}
    p=Path(path);need(p.is_absolute() and p.resolve(strict=True)==p,"real absolute input "+str(p))
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);chunks=[];h=hashlib.sha256();size=0
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]<=32<<20,
             "existing input size/type "+str(p))
        if keep:need(pin["bytes"]<=1<<20,"bounded kept metadata")
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                b=f.read(65536)
                if not b:break
                size+=len(b);budget[0]+=len(b);need(budget[0]<=MAX_BYTES,"bounded raw hash IO")
                h.update(b)
                if keep:chunks.append(b)
        need(sid(before)==sid(os.fstat(fd))==sid(p.lstat()),"input changed "+str(p))
        need(size==pin["bytes"] and h.hexdigest()==pin["sha256"],"existing input SHA "+str(p))
        seen.append({"path":str(p),**pin,"version":version(before),"mode":stat.S_IMODE(before.st_mode)})
        CURRENT_CHECK=None
        return b"".join(chunks),before
    finally:os.close(fd)
def actual_source():
    argv=sys.orig_argv
    need(argv[1:4]==["-I","-B","-c"] and len(argv)>=5,"exact -I -B -c launcher")
    return argv[4].encode()
def central_directory(path,pin,whole,selection,seen_record):
    p=Path(path);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        old=version(os.fstat(fd));need(old==seen_record["version"],"same ZIP before directory check")
        with os.fdopen(os.dup(fd),"rb") as f:
            with zipfile.ZipFile(f,"r") as z:
                infos=z.infolist();private={n:r for n,r in whole["files"].items() if n.startswith("private/")}
                need(len(infos)==len(private)==192,"exact192 private central entries")
                names=set()
                for info in infos:
                    name=info.filename;part=PurePosixPath(name)
                    mode=stat.S_IFMT(info.external_attr>>16)
                    need(str(part)==name and not part.is_absolute() and ".." not in part.parts
                         and name in private and name not in names and not info.is_dir()
                         and mode in (0,stat.S_IFREG) and not info.flag_bits&1
                         and info.compress_type in (0,8),"original regular ZIP member")
                    need(info.file_size==private[name]["bytes"] and
                         0<=info.compress_size<=pin["bytes"] and
                         0<=info.header_offset<pin["bytes"],"original ZIP metadata")
                    names.add(name)
                need(names==set(private),"original ZIP member set")
                selected={n for n in selection["files"] if n.startswith("private/")}
                need(len(selected)==128 and selected<=names,"all selected private roles present")
        need(old==version(os.fstat(fd))==version(p.lstat()),"stable ZIP directory read")
        return {"central_entries":192,"selected_private_roles_present":128,"members_inflated":0}
    finally:os.close(fd)
def main():
    started=time.monotonic();created=False;written=[];existing=[];budget=[0]
    p=argparse.ArgumentParser()
    p.add_argument("--stdin-sha256",required=True);p.add_argument("--stdin-bytes",type=int,required=True)
    a=p.parse_args()
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("25s stage alarm")))
    signal.alarm(25)
    try:
        raw=sys.stdin.buffer.read((1<<20)+1)
        need(ident(raw)=={"bytes":a.stdin_bytes,"sha256":a.stdin_sha256}
             and len(raw)<=1<<20,"exact bounded stdin carrier")
        bundle=parse(raw)
        need(bundle["schema"]=="b4-native192-stage-carrier-v1" and
             bundle["stage_key"]==STAGE_KEY and len(bundle["files"])==29,
             "fixed29 carrier")
        source=actual_source()
        need(ident(source)==bundle["stage_program"],"exact running stage source")
        files={}
        for item in bundle["files"]:
            name=item["path"];need(name in EXPECTED and name not in files,"exact source member")
            b=item["content"].encode()
            need(ident(b)==EXPECTED[name]=={"bytes":item["bytes"],"sha256":item["sha256"]},
                 "every source member SHA")
            files[name]=b
        need(set(files)==set(EXPECTED),"complete29 source set")
        src={n[len(PREFIX+"source/"):]:b for n,b in files.items() if n.startswith(PREFIX+"source/")}
        wf={n[len(PREFIX+"workflow/"):]:b for n,b in files.items() if n.startswith(PREFIX+"workflow/")}
        need(len(src)==25 and len(wf)==4 and
             all(Path(n).name==n for n in (*src,*wf)),"closed source/workflow basenames")
        seal=parse(src["SOURCE_SEAL.json"])
        need(set(src)==set(seal["files"])|{"SOURCE_SEAL.json"} and
             all(ident(src[n])==pin for n,pin in seal["files"].items()),"whole source seal")
        binding=parse(wf["ACTUAL_BINDING_UNEXECUTED.json"])
        need(binding["source_seal"]==ident(src["SOURCE_SEAL.json"]) and
             binding["protocol"]==ident(src["PROTOCOL_FROZEN.json"]) and
             binding["source_directory"]==str(ROOT/"source_v1") and
             binding["output_directory"]==str(ROOT/"run/evidence") and
             binding["request_id"]=="wsp-b4-native192-lpm-20261215-5177-v1",
             "unchanged scientific binding")
        req=parse(wf["UNEXECUTED_SCIENCE_REQUEST.json"])
        need(req["idempotency_key"]==binding["request_id"] and req["host"]=="rog"
             and req["timeout_seconds"]==150,"retained unexecuted science request")
        runtime=parse(src["RUNTIME_AND_ABI.json"]);py=runtime["python"]
        need(tuple(sys.version_info[:3])==(3,12,16) and
             Path(sys.executable).resolve()==Path(py["path"]).resolve()
             and platform.system()=="Linux" and platform.machine()=="x86_64"
             and sys.byteorder=="little","original integer interpreter platform")
        affinity=sorted(os.sched_getaffinity(0))
        need(runtime["cpu_id"]==binding["cpu_id"]==0 and 0 in affinity,"original CPU0 available")
        os.sched_setaffinity(0,{0})
        hash_file(py["path"],{k:py[k] for k in ("bytes","sha256")},existing,budget)
        image=runtime["image"]
        hash_file(image["path"],{k:image[k] for k in ("bytes","sha256")},existing,budget)
        ar=runtime["original_ABI3_result"];arp={k:ar[k] for k in ("bytes","sha256")}
        ab,_=hash_file(ar["path"],arp,existing,budget,True);qr=parse(ab)
        accept=parse(src["ORIGINAL_ABI3_ACCEPTANCE.json"]);hs=accept["authoritative_H_status"]
        need(accept["RESULT"]==arp and accept["job_id"]==hs["job_id"]
             and hs["state"]=="succeeded" and type(hs["exit_code"]) is int and hs["exit_code"]==0
             and hs["output_complete"] is True and hs["output_durable"] is True
             and hs["terminal_publication_confirmed"] is True and not hs["timed_out"]
             and not hs["cancelled"],"existing external ABI3 authority")
        need(qr["status"]=="PASS_ROG_ABI_3" and qr["pins"]==runtime["original_ABI3_pins"]
             and qr["native_call_intents"]==qr["native_returns"]==3
             and [x["status_u64"] for x in qr["returns"]]==["72","4294967293","17179869184"],
             "existing full u64 ABI3 qualification; no rerun")
        oldpins={"RESULT.json":{"bytes":42500,"sha256":"bd4c464a1d8cc338e040a07c8801972ae58137cba61051a93ce90673d9af8011"},
                 "COMPLETE.json":{"bytes":588,"sha256":"6e34f2c3251c51342c9a915cafe211ee2d5d3e3a880ead189531b287c2adf0c5"}}
        old={}
        for name,pin in oldpins.items():
            b,_=hash_file(runtime["original_78_authority_paths"][name],pin,existing,budget,True)
            old[name]=parse(b)
        need(old["RESULT.json"]["status"]==old["COMPLETE.json"]["status"]=="PASS_FIXED_SYNTHETIC_MATRIX"
             and old["RESULT.json"]["native_image_sha256"]==image["sha256"]
             and old["COMPLETE.json"]["result"]==oldpins["RESULT.json"],
             "original78/image authority only")
        whole=parse(src["ORIGINAL_INPUT_MANIFEST.json"]);selection=parse(src["INPUT_SELECTION.json"])
        need(ident(src["ORIGINAL_INPUT_MANIFEST.json"])==selection["original_manifest"]
             and whole["archives"]["PRIVATE_ORIGINALS.zip"]==selection["private_zip"],
             "original manifest/ZIP identity")
        _,zs=hash_file(binding["original_private_zip"],selection["private_zip"],existing,budget)
        zip_rec=existing[-1]
        zipmeta=central_directory(binding["original_private_zip"],selection["private_zip"],
                                  whole,selection,zip_rec)
        public={n:r for n,r in selection["files"].items() if not n.startswith("private/")}
        need(len(public)==38,"exact38 public roles")
        for n,pin in sorted(public.items()):
            need(whole["files"][n]==pin,"original public manifest role")
            hash_file(Path(binding["original_public_root"])/n,pin,existing,budget)
        bsel=parse(src["B_INPUT_SELECTION.json"]);bmetadata={}
        need(len(bsel["files"])==103,"exact103 actual B roles")
        for n,pin in sorted(bsel["files"].items()):
            keep=n in ("MANIFEST.json","COMPLETE.json")
            b,_=hash_file(Path(binding["B_evidence_directory"])/n,pin,existing,budget,keep)
            if keep:bmetadata[n]=parse(b)
        need(bmetadata["COMPLETE.json"]["manifest"]==bsel["files"]["MANIFEST.json"] and
             bmetadata["COMPLETE.json"]["results"]==bsel["files"]["RESULTS.json"] and
             all(bmetadata["MANIFEST.json"]["files"][n]==pin for n,pin in bsel["files"].items()
                 if n not in ("MANIFEST.json","COMPLETE.json")),"prior B complete role links")
        need(len(existing)==147 and budget[0]==62438623,"all147 files/62438623 raw bytes checked")
        parent=ROOT.parent;need(parent.resolve(strict=True)==parent and parent.is_dir(),"stable real parent")
        need(not os.path.lexists(ROOT),"exclusive task root must be absent; never overwrite")
        space=os.statvfs(parent);free=space.f_bavail*space.f_frsize
        need(free>=64<<20,"observed64MiB reserve before any mutation")
        pre={"schema":"b4-native192-stage-preflight-v1","source_files":29,
            "source_and_control_sha_pass":True,"python":py,"platform":platform.platform(),
            "affinity_before":affinity,"affinity_after":sorted(os.sched_getaffinity(0)),
            "existing_file_checks":existing,"raw_bytes_hashed":budget[0],
            "ZIP_metadata":zipmeta,"observed_free_bytes":free,
            "native_calls":0,"DP_calls":0,"model_calls":0,"graph_or_checkpoint_decodes":0,
            "staged_module_imports":0,"qualification_replays":0}
        os.mkdir(ROOT,0o700);created=True;dirsync(parent)
        for name in ("source_v1","workflow_v1","control","run","byte_stage_v1"):
            os.mkdir(ROOT/name,0o700)
        dirsync(ROOT)
        for directory,table in (("source_v1",src),("workflow_v1",wf)):
            for name,b in sorted(table.items()):
                pth=ROOT/directory/name;pin=write_new(pth,b);written.append({"path":str(pth),**pin})
        pin=write_new(ROOT/"control/ACTUAL_BINDING.json",wf["ACTUAL_BINDING_UNEXECUTED.json"])
        written.append({"path":str(ROOT/"control/ACTUAL_BINDING.json"),**pin,"exact_workflow_copy":True})
        need(len(written)==30,"29 original files plus exact canonical binding copy")
        for item in written:
            b=Path(item["path"]).read_bytes()
            need(ident(b)=={"bytes":item["bytes"],"sha256":item["sha256"]},"written file readback")
        need(set(p.name for p in (ROOT/"source_v1").iterdir())==set(src)
             and not os.path.lexists(ROOT/"run/owner")
             and not os.path.lexists(ROOT/"run/evidence"),"science directories remain absent")
        stage_root=ROOT/"byte_stage_v1"
        sp=write_new(stage_root/"STAGE_SOURCE.py",source)
        cp=write_new(stage_root/"INPUT_CARRIER.json",raw)
        pf=write_new(stage_root/"PREFLIGHT.json",data(pre))
        result={"schema":"b4-native192-byte-stage-result-v1","status":"STAGED_BYTES_ONLY",
            "stage_key":STAGE_KEY,"root":str(ROOT),"written":written,
            "source_program":sp,"stdin_carrier":cp,"preflight":pf,
            "elapsed_seconds":time.monotonic()-started,"source_files":25,"workflow_files":4,
            "control_exact_copies":1,"existing_file_checks":147,
            "root_created_exclusive":True,"science_owner_absent":True,"science_output_absent":True,
            "new_native":0,"new_DP":0,"new_model":0,"new_qualification":0,"scientific_dispatch":0}
        rp=write_new(stage_root/"RESULT.json",data(result))
        complete={"status":"STAGED_BYTES_ONLY","result":rp,"preflight":pf,"source":sp,"carrier":cp}
        write_new(stage_root/"COMPLETE.json",data(complete))
        print(json.dumps({"status":"STAGED_BYTES_ONLY","result":rp,"root":str(ROOT),
              "new_native":0,"new_model":0,"new_DP":0}),flush=True)
        return 0
    except BaseException as exc:
        failure={"status":"STAGE_FAILED_NO_SCIENCE","error_type":type(exc).__name__,
            "error":str(exc)[:2000],"root_created":created,"written":written,
            "existing_checks_completed":len(existing),"raw_bytes_hashed":budget[0],
            "failed_input_check":CURRENT_CHECK,
            "partial_bytes_preserved":True,"automatic_retry":False,
            "elapsed_seconds":time.monotonic()-started,"new_native":0,"new_DP":0,"new_model":0}
        if created and (ROOT/"byte_stage_v1").is_dir():
            try:write_new(ROOT/"byte_stage_v1/FAILURE.json",data(failure))
            except BaseException:pass
        print(json.dumps(failure),flush=True);traceback.print_exc()
        return 1
    finally:signal.alarm(0)
if __name__=="__main__":raise SystemExit(main())
