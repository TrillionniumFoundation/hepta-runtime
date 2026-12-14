"""Restore exact retained bytes, then exec one metadata-only NOT_READY proposal.

No checkpoint gzip is decompressed, no tensor word is interpreted, no original
model/solver/native/DP/build module is imported or executed. Registered images
are restored as opaque bytes. Original preparation and qualifications do not run.
"""
import hashlib,io,json,math,os,re,resource,signal,stat,sys,time,urllib.request,zipfile
from pathlib import Path,PurePosixPath
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
OUT=BASE/"profile_context_v1"
ADAPTER=BASE/"source_v2"
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
ADAPTER_SHA="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
CORE_SHA="c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce"
WIRING_SHA="1c0b64eb20ae3b579c39079d5ed6c07d2c75faa9c3f5c698a0ed3849f4f8361b"
BINDING_SHA="8b543328a1aba47c4be2b470014fd5d1dc2bff687fc9d53630f09d64518aa881"
PROPOSE_SHA="a5409310c6c4691a6cee0af8ecc6724495fd8fd0e29587eef16800d59905a037"
HOST_RESULT_SHA="e3fc2b01786e729a7b33cf61dd28480387b7acfe605450d534dcadca7fa8e166"
PUBLIC_COMMIT="9b77c858af3d2cc2d756ffc93bd40a92f825658c"
URL_ROOT="https://raw.githubusercontent.com/TrillionniumFoundation/hepta-runtime/"+PUBLIC_COMMIT+"/examples/wsp_native_candidate_transaction/"
PUBLIC={
 "controller":{"path":"evidence/build_v1/complete_build_artifacts.zip","bytes":47268,"sha256":"bdee3effdaa0613e2457b37bf3c52d45d2b528c8ac1b4a6c668310c1d34a63bf"},
 "patch":{"path":"evidence/patch_image_recovery_v1/hepta_wsp_patch_recovery_complete_5177_v1.zip","bytes":25781,"sha256":"7baf009a13c62252d310ed711f52c65807aa1f46f6ee4a1a014508849131b442"},
 "authority":{"path":"real_checkpoint_qualification_v2/source/AUTHORITY_SOURCES.zip","bytes":122413,"sha256":"3a73f7f10077e35647d84e3c26fd5aabf2d4edac95076c7c82e5bb797005d3c1"},
}
PRIVATE={
 "native":{"path":"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_native_qualification_v2_20261214_private.zip","bytes":1438921,"sha256":"fcf8d147028aac55feab7ae5946c79e9845d83dc221453bcdc4acdc2956c77a9"},
 "Q26_ARCHIVE":{"path":"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip","bytes":606632,"sha256":"7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a"},
 "B35_ARCHIVE":{"path":"/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/q26_b35_four_arm_science_attempt_v3/four_arm_evidence_private.zip","bytes":1188391,"sha256":"0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2"},
}
counts={"private_archives_read":0,"private_archive_bytes":0,"public_downloads":0,"public_download_bytes":0,"archive_members_authenticated":0,"archive_member_bytes":0,"patch_transcript_JSON_decodes":0,"metadata_documents_reconstructed":0,"prepared_files_restored":0,"checkpoint_JSON_decodes":0,"tensor_elements_interpreted":0,"native_model_solver_DP_build_calls":0,"original_preparation_or_qualification_reexecuted":False}
reads=[]
def need(test,msg):
    if not test:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def pretty(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def exact(p,spec=None,cap=4194304):
    p=Path(p);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and st.st_size<=cap,"bounded owned regular file:"+p.name)
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(cap+1)
        after=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and len(b)==st.st_size,"stable complete input")
        observed={"bytes":len(b),"sha256":sha(b)}
        if spec is not None:need(observed==spec,"exact source or proof identity:"+p.name)
        reads.append({"path":str(p),**observed});return b
    finally:os.close(fd)
def newfile(p,b):
    p=Path(p);rel=p.relative_to(OUT)
    need(".." not in rel.parts and p!=OUT,"task-owned output")
    parent=OUT
    for component in rel.parts[:-1]:
        child=parent/component
        try:
            child.mkdir(mode=0o700,exist_ok=False);syncdir(parent)
        except FileExistsError:
            st=child.lstat()
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid==os.getuid() and not(st.st_mode&0o077),"private owned output directory")
        parent=child
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        need(f.write(b)==len(b),"short durable write");f.flush();os.fsync(f.fileno())
    syncdir(p.parent)
def checked_archive(raw,expected,label):
    need(len(expected)<=104,"bounded archive population")
    data={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        need(len(infos)==len(expected) and len({i.filename for i in infos})==len(expected),"archive member population:"+label)
        need({i.filename for i in infos}==set(expected),"exact complete member set:"+label)
        for info in infos:
            name=info.filename;p=PurePosixPath(name);mode=(info.external_attr>>16)&0xffff
            need(not info.is_dir() and not p.is_absolute() and ".." not in p.parts and
                 (not stat.S_IFMT(mode) or stat.S_ISREG(mode)),"regular archive member")
            item=expected[name]
            need(info.file_size==item["bytes"] and info.file_size<=1048576,"bounded member extent")
            b=z.read(info)
            need({"bytes":len(b),"sha256":sha(b)}==item,"archive member identity:"+label+":"+name)
            counts["archive_members_authenticated"]+=1
            counts["archive_member_bytes"]+=len(b)
            need(counts["archive_members_authenticated"]<=178 and counts["archive_member_bytes"]<=8388608,"complete archive read budget")
            data[name]=b
    return data
def alarm(signum,frame):raise TimeoutError("fixed transport plus proposal deadline")
def main():
    need(len(sys.argv)==4 and all(re.fullmatch("[0-9a-f]{64}",x) for x in sys.argv[1:3]) and re.fullmatch("[0-9a-f]{40}",sys.argv[3]),"source/payload/publication pins")
    need(Path(sys.executable).resolve()==PYTHON.resolve() and not PYTHON.is_symlink(),"fixed Python path")
    # Opaque interpreter bytes, no dependency or model import.
    h=hashlib.sha256();elf_bytes=0
    with PYTHON.open("rb") as f:
        while True:
            b=f.read(65536)
            if not b:break
            elf_bytes+=len(b);need(elf_bytes<=67108864,"Python ELF byte ceiling");h.update(b)
    need(h.hexdigest()==PYTHON_SHA,"fixed Python ELF")
    need(0 in os.sched_getaffinity(0),"fixed CPU0 available")
    os.sched_setaffinity(0,{0})
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    signal.signal(signal.SIGALRM,alarm);signal.alarm(105);started=time.monotonic()
    raw=sys.stdin.buffer.read(1048577)
    need(len(raw)<=1048576 and sha(raw)==sys.argv[2],"exact public transport packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","files","proposal_request","outer_source"} and packet["schema"]=="wsp-local-hia-profile-source-packet-rog-v1","transport packet")
    source=packet["outer_source"].encode()
    need(sha(source)==sys.argv[1] and sys.orig_argv[sys.orig_argv.index("-c")+1].encode()==source,"actual transport source identity")
    request_raw=packet["proposal_request"].encode();need(sha(request_raw)==PROPOSE_SHA,"frozen metadata proposal request")
    request=json.loads(request_raw)
    need(request["mode"]=="propose" and request["actual_execution_count"]==0 and request["source_protocol"]["sha256"]==ADAPTER_SHA and
         request["source_root"]==str(ADAPTER) and request["python"]=={"path":str(PYTHON),"sha256":PYTHON_SHA},"proposal-only source/interpreter")
    need(request["budgets"]=={"NPZ_arrays_decoded":0,"address_space_bytes":268435456,"checkpoint_JSON_decodes":0,"cpu_seconds":30,"execution_zip_metadata_members_read":1,"native_model_solver_DP_calls":0,"processes":1,"proof_byte_read_cap":33554432,"proof_input_file_reads":22,"retry":0,"source_protocol_plus_source_file_reads":15,"wall_seconds":60},"unchanged proposal budget")
    actual_protocol=exact(ADAPTER/"SOURCE_PROTOCOL.json",request["source_protocol"])
    ap=json.loads(actual_protocol)
    need(len(ap["files"])==14,"frozen adapter population")
    for name,spec in ap["files"].items():
        need(Path(name).name==name,"flat adapter");exact(ADAPTER/name,spec)
    actual_host=exact(BASE/"attempt_v2/host_control/RESULTS.json",{"bytes":1962,"sha256":HOST_RESULT_SHA})
    host=json.loads(actual_host);need(host["status"]=="PASS" and host["count"]==8 and host["native_model_solver_DP_calls"]==0,"retained new host boundary qualification")
    items=packet["files"]
    need(len(items)==39 and len({x["path"] for x in items})==39,"exact public dependency population")
    texts={}
    for item in items:
        name=item["path"];p=PurePosixPath(name);b=item["content"].encode()
        need(not p.is_absolute() and ".." not in p.parts and p.as_posix()==name,"normalized source path")
        need({"bytes":len(b),"sha256":sha(b)}=={k:item[k] for k in ("bytes","sha256")} and len(b)<=262144,"exact dependency bytes")
        texts[name]=b
    corekey="dependencies/core/wsp_native_candidate_transaction/"
    wiringkey="dependencies/wiring/"
    need(sha(texts[corekey+"SOURCE_PROTOCOL.json"])==CORE_SHA and sha(texts[wiringkey+"QUALIFICATION_PROTOCOL.json"])==WIRING_SHA and sha(texts["prepared/INPUT_BINDING.json"])==BINDING_SHA,"original fixed authorities")
    core=json.loads(texts[corekey+"SOURCE_PROTOCOL.json"]);wiring=json.loads(texts[wiringkey+"QUALIFICATION_PROTOCOL.json"])
    expected={corekey+"SOURCE_PROTOCOL.json",wiringkey+"QUALIFICATION_PROTOCOL.json","prepared/INPUT_BINDING.json","metadata/NATIVE_QUALIFICATION_ARCHIVE_MANIFEST.json","metadata/CONTROLLER_ARCHIVE_AUDIT.json","metadata/PATCH_ARCHIVE_AUDIT.json"}
    for name,digest in core["source_sha256"].items():
        key=corekey+name;expected.add(key);need(sha(texts[key])==digest,"original core source")
    for name,digest in core["support_sha256"].items():
        key="dependencies/core/"+name;expected.add(key);need(sha(texts[key])==digest,"original author support")
    for name,spec in wiring["files"].items():
        key=wiringkey+name;expected.add(key);b=texts[key];need({"bytes":len(b),"sha256":sha(b)}==spec,"original owner wiring")
    need(set(texts)==expected,"exact dependency whitelist")
    binding=json.loads(texts["prepared/INPUT_BINDING.json"]);pins=json.loads(texts[wiringkey+"INPUT_PINS.json"])
    need(binding["qualification_protocol_sha256"]==WIRING_SHA and binding["input_pins_sha256"]==sha(texts[wiringkey+"INPUT_PINS.json"]),"unchanged input binding")
    for role,rel in (("core-root","dependencies/core/wsp_native_candidate_transaction"),("wiring-root","dependencies/wiring"),("prepared-root","prepared"),("controller-target","dependencies/controller_target"),("patch-target","dependencies/patch_target"),("journal-root","journal"),("output","proposal")):
        need(request["arguments"][role]==str(OUT/rel),"fixed proposal output and proof layout")
    need(request["arguments"]["protocol-sha256"]==ADAPTER_SHA,"proposal protocol argument")
    root=BASE.lstat();need(stat.S_ISDIR(root.st_mode) and not stat.S_ISLNK(root.st_mode) and root.st_uid==os.getuid(),"owned task parent")
    os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False);syncdir(BASE)
    newfile(OUT/"RESTORE_PROPOSE.py",source)
    newfile(OUT/"PUBLIC_SOURCE_PACKET.json",raw)
    newfile(OUT/"PROPOSAL_REQUEST_FROZEN.json",request_raw)
    newfile(OUT/"TRANSPORT_STARTED.json",pretty({"publication_commit":sys.argv[3],"source_sha256":sys.argv[1],"payload_sha256":sys.argv[2],"proposal_request_sha256":PROPOSE_SHA,"new_native_model_solver_DP_build_calls":0,"retry":False}))
    try:
        for name,b in sorted(texts.items()):newfile(OUT/name,b)
        downloads={}
        for role,spec in PUBLIC.items():
            url=URL_ROOT+spec["path"]
            with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"Hepta-WSP-retained-proof-transport"}),timeout=10) as response:
                need(response.geturl()==url,"fixed public source URL without redirection")
                b=response.read(spec["bytes"]+1)
            need({"bytes":len(b),"sha256":sha(b)}=={k:spec[k] for k in ("bytes","sha256")},"exact immutable public archive:"+role)
            downloads[role]=b;counts["public_downloads"]+=1;counts["public_download_bytes"]+=len(b)
            newfile(OUT/"archives"/(role+".zip"),b)
        private={}
        for role,spec in PRIVATE.items():
            b=exact(spec["path"],{k:spec[k] for k in ("bytes","sha256")})
            private[role]=b;counts["private_archives_read"]+=1;counts["private_archive_bytes"]+=len(b)
        controller_audit=json.loads(texts["metadata/CONTROLLER_ARCHIVE_AUDIT.json"])
        patch_audit=json.loads(texts["metadata/PATCH_ARCHIVE_AUDIT.json"])
        native_audit=json.loads(texts["metadata/NATIVE_QUALIFICATION_ARCHIVE_MANIFEST.json"])
        need(controller_audit["archive_sha256"]==PUBLIC["controller"]["sha256"] and patch_audit["archive_sha256"]==PUBLIC["patch"]["sha256"] and pins["authority_sources"]["sha256"]==PUBLIC["authority"]["sha256"],"archive manifest lineage")
        controller_members=checked_archive(downloads["controller"],{x["path"]:{k:x[k] for k in ("bytes","sha256")} for x in controller_audit["members"]},"controller")
        patch_members=checked_archive(downloads["patch"],{x["name"]:{k:x[k] for k in ("bytes","sha256")} for x in patch_audit["verified"]},"patch")
        checked_archive(downloads["authority"],pins["authority_sources"]["members"],"authority source")
        native_members=checked_archive(private["native"],native_audit["members"],"original native qualification")
        need(counts["archive_members_authenticated"]==178 and counts["public_downloads"]==3 and counts["public_download_bytes"]==195462 and counts["private_archives_read"]==3 and counts["private_archive_bytes"]==3233944,"fixed restoration read budget")
        for label,data in (("controller",controller_members),("patch",patch_members)):
            for name,b in data.items():
                if name.startswith("target/"):
                    newfile(OUT/"dependencies"/(label+"_target")/name.removeprefix("target/"),b)
        prepared={
          "private/A.json.gz":native_members["run/q26_scoped_accept/parent_original.bin"],
          "private/Q26.json.gz":native_members["run/q26_scoped_accept/candidate_staged.bin"],
          "private/B35.json.gz":native_members["run/b35_finite_value_reject/candidate_staged.bin"],
          "private/Q26_ARCHIVE.zip":private["Q26_ARCHIVE"],
          "private/B35_ARCHIVE.zip":private["B35_ARCHIVE"],
          "private/AUTHORITY_SOURCES.zip":downloads["authority"],
        }
        for kind,forward_id,inverse_id in (("Q26",1,5),("B35",2,3)):
            facts=binding["fixtures"][kind]["facts"]
            for direction,number in (("forward",forward_id),("inverse",inverse_id)):
                transcript=json.loads(native_members["run/private_native/patch_"+str(number).zfill(3)+".json"])
                counts["patch_transcript_JSON_decodes"]+=1
                b=bytes.fromhex(transcript["patch_before_hex"])
                need(transcript["extents"]==[1568,len(b),1568] and transcript["status"]==1568 and transcript["patch_before_hex"]==transcript["patch_after_hex"] and transcript["base_before_hex"]==transcript["base_after_hex"],"original returned patch transcript")
                need(sha(b)==facts[direction+"_patch_sha256"],"exact original patch packet")
                prepared["private/"+kind+"/"+direction+"_patch.bin"]=b
            support=canonical({"schema":"fit53-physical-head-support-v1","word_dtype":"binary64-little-endian","head_words":196,"indices":facts["allowed_indices"]})
            plan=canonical({"schema":"wsp-offline-native-edit-plan-v1","parent":facts["parent_triplet"],"candidate":facts["candidate_triplet"],"support_sha256":facts["support_sha256"],"forward_patch_sha256":facts["forward_patch_sha256"],"inverse_patch_sha256":facts["inverse_patch_sha256"],"changed_words":facts["changed_words"],"container_action":"reuse exact retained target only after native payload and full canonical match","production_adoption":False})
            prepared["private/"+kind+"/SUPPORT.json"]=support
            prepared["private/"+kind+"/PLAN.json"]=plan
            counts["metadata_documents_reconstructed"]+=2
        need(set(prepared)==set(binding["prepared_private_files"]) and len(prepared)==14,"complete original prepared file set")
        for name,b in sorted(prepared.items()):
            need({"bytes":len(b),"sha256":sha(b)}==binding["prepared_private_files"][name],"original prepared file bytes:"+name)
            newfile(OUT/"prepared"/name,b);counts["prepared_files_restored"]+=1
        need(counts["patch_transcript_JSON_decodes"]==4 and counts["metadata_documents_reconstructed"]==4 and counts["prepared_files_restored"]==14,"restoration action budget")
        (OUT/"journal").mkdir(mode=0o700,exist_ok=False);syncdir(OUT)
        for name,b in texts.items():need(exact(OUT/name)==b,"restored source readback")
        for name,b in prepared.items():need(exact(OUT/"prepared"/name)==b,"restored retained bytes readback")
        for role,names in (("controller",("BUILD_BINDING.json","transaction.so","transaction.hepta","build.json")),("patch",("word_patch.so","build.json"))):
            data=controller_members if role=="controller" else patch_members
            for name in names:need(exact(OUT/"dependencies"/(role+"_target")/name)==data["target/"+name],"restored native image and receipt bytes")
        argv=[str(PYTHON),"-B",str(ADAPTER/"prepare_profile.py"),"propose"]
        for key,value in sorted(request["arguments"].items()):argv.extend(["--"+key,value])
        need(argv[3:4]==["propose"] and "--admission" not in argv,"only NOT_READY proposal")
        newfile(OUT/"TRANSPORT_COMPLETE.json",pretty({"schema":"wsp-local-hia-profile-byte-restoration-rog-v1","status":"retained_bytes_restored","publication_commit":sys.argv[3],"source_sha256":sys.argv[1],"payload_sha256":sys.argv[2],"proposal_request_sha256":PROPOSE_SHA,"input_binding_sha256":BINDING_SHA,"counts":counts,"file_read_ledger":reads,"original_prepared_files":binding["prepared_private_files"],"new_preparation_run":False,"original_48_native_qualification_reexecuted":False,"proposal_started":False,"profile_activated":False,"effect_admission":False,"production_adoption":False,"wall_seconds":time.monotonic()-started}))
        remaining=105-(time.monotonic()-started)
        need(remaining>1,"remaining fixed metadata wall budget")
        newfile(OUT/"PROPOSAL_EXEC_INTENT.json",pretty({"schema":"wsp-local-hia-metadata-proposal-exec-intent-v1","argv":argv,"same_pid_exec":True,"max_wall_seconds":min(60,remaining),"CPU":1,"RLIMIT_CPU":30,"RLIMIT_AS":268435456,"native_model_solver_DP_build_calls":0,"always_NOT_READY":True,"retry":False}))
        need(not {"ctypes","numpy","scipy","torch","api","controller","native_ledger"} & set(sys.modules),"no numerical/native production module import")
        env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME")}
        env.update(PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1")
        signal.alarm(max(1,math.floor(min(60,remaining))))
        os.chdir(OUT)
        os.execve(PYTHON,argv,env)
    except BaseException as error:
        newfile(OUT/"TRANSPORT_FAILURE.json",pretty({"type":type(error).__name__,"message":str(error)[:4096],"counts":counts,"file_read_ledger":reads,"profile_activated":False,"effect_admission":False,"production_adoption":False,"retry":False}))
        raise
if __name__=="__main__":main()
