"""Fresh byte-only metadata context, gated by a reviewed durable application fence.

This is a new operation and new OUT, not an original-job retry. It reads only
the 39 public dependency texts from the exact retained old packet; its old
source and request are never run. Images/checkpoints remain opaque bytes.
The unchanged proposal program produces NOT_READY and grants no native effect.
"""
import hashlib,io,json,math,os,re,resource,signal,stat,sys,time,urllib.request,zipfile
from pathlib import Path,PurePosixPath
BASE=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2")
OUT=BASE/"profile_context_after_application_fence_v1"
ADAPTER=BASE/"source_v2"
PYTHON=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
PYTHON_SHA="869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
ADAPTER_SHA="6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4"
CORE_SHA="c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce"
WIRING_SHA="1c0b64eb20ae3b579c39079d5ed6c07d2c75faa9c3f5c698a0ed3849f4f8361b"
BINDING_SHA="8b543328a1aba47c4be2b470014fd5d1dc2bff687fc9d53630f09d64518aa881"
PROPOSE_SHA="805298d1248661b2ab9d66e67fb5a84def0516677fe3a46360b8563c437cfd37"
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
counts.update(fence_validation_attempts=0,fence_file_reads=0,fence_bytes_read=0,legacy_packet_reads=0,legacy_packet_bytes=0,bounded_restoration_file_bytes=0,output_create_attempts=0,output_logical_bytes_requested=0)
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
        counts["bounded_restoration_file_bytes"]+=len(b)
        need(counts["bounded_restoration_file_bytes"]<=16777216,"restoration/readback byte ceiling")
        after=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and len(b)==st.st_size,"stable complete input")
        observed={"bytes":len(b),"sha256":sha(b)}
        if spec is not None:need(observed==spec,"exact source or proof identity:"+p.name)
        reads.append({"path":str(p),**observed});return b
    finally:os.close(fd)
def newfile(p,b):
    p=Path(p);rel=p.relative_to(OUT)
    counts["output_create_attempts"]+=1;counts["output_logical_bytes_requested"]+=len(b)
    need(counts["output_create_attempts"]<=128 and counts["output_logical_bytes_requested"]<=16777216,"new-context logical output ceiling")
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

FENCE_OUT=BASE/"profile_context_v1"
LEGACY_PACKET=Path("/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a276d4f0d9-10ced-1b637/stdin.bin")
LEGACY_PACKET_SPEC={"bytes":338324,"sha256":"84b10f1633150e40b5ed0c8ccae16387381225eb17dcef37329626accc14d6fd"}
ORIGINAL_JOB="1a276d4f0d9-10ced-1b637"
ORIGINAL_DIGEST="c39198c4ca0c6a14752dd3609db093340fd95b37ac3cc9413fd187b44266a4a6"
ORIGINAL_SOURCE_SHA="5d3bb46e806634fbe6a76322c5c74691782094f2f955312b610624df5bdd67d1"
FENCE_SOURCE_SHA="e81a6947a8ff64ae4c331653163470131830ea1e75f2a0f70ca7c6971e0e4e8f"
FENCE_PROTOCOL_SHA="80922dd4aa1b897a060aedc15edc0f47321d7f832de528419bbf675a82a0d935"
FENCE_PROOF_SHA="8638dbd106ab754a5be10d19da36eff6391cd0e36f50fc2969fa0c38c83fde65"
def directory_identity(st):
    return {"device":st.st_dev,"inode":st.st_ino,"uid":st.st_uid,"mode":stat.S_IMODE(st.st_mode)}
def open_directory_chain(path):
    text=str(path)
    need(text.startswith("/") and all(p not in ("",".","..") for p in text[1:].split("/")),"absolute fixed directory")
    fds=[os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)]
    try:
        for part in text[1:].split("/"):
            fds.append(os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1]))
        return fds
    except BaseException:
        for fd in reversed(fds):os.close(fd)
        raise
def verify_fence(binding_raw,phase):
    # The sealed, independently reviewed request supplies expected facts; hashes are not signatures.
    need(isinstance(binding_raw,str) and len(binding_raw.encode())<=16384,"bounded actual fence binding")
    binding=json.loads(binding_raw)
    need(set(binding)=={"schema","status","original_job_id","original_request_digest","original_out",
         "fence_source_sha256","fence_protocol_sha256","fence_publication_commit","files",
         "parent_identity","gate_identity","root_review_receipt","trust_mode"},"complete fence binding fields")
    need(binding["schema"]=="wsp-root-reviewed-application-fence-binding-v1"
         and binding["status"]=="ROOT_REVIEWED_DURABLE_APPLICATION_FENCE"
         and binding["original_job_id"]==ORIGINAL_JOB
         and binding["original_request_digest"]==ORIGINAL_DIGEST
         and binding["original_out"]==str(FENCE_OUT)
         and binding["fence_source_sha256"]==FENCE_SOURCE_SHA
         and binding["fence_protocol_sha256"]==FENCE_PROTOCOL_SHA
         and re.fullmatch("[0-9a-f]{40}",binding["fence_publication_commit"])
         and binding["trust_mode"]=="sealed_root_reviewed_request_not_cryptographic_signature",
         "actual limited application fence provenance")
    review=binding["root_review_receipt"]
    need(set(review)=={"bytes","sha256"} and type(review["bytes"]) is int and 0<review["bytes"]<=262144
         and re.fullmatch("[0-9a-f]{64}",review["sha256"]),"explicit independent review receipt identity")
    for key in ("parent_identity","gate_identity"):
        ident=binding[key]
        need(set(ident)=={"device","inode","uid","mode"} and all(type(v) is int for v in ident.values())
             and ident["device"]>=0 and ident["inode"]>0 and ident["uid"]==1000
             and 0<=ident["mode"]<=0o7777 and not(ident["mode"]&0o022),"actual owned immutable directory identity")
    need(set(binding["files"])=={"APPLICATION_OUTPUT_FENCE.json","FENCE_COMMIT.json"},"two complete fence file pins")
    counts["fence_validation_attempts"]+=1
    need(counts["fence_validation_attempts"]<=3,"three phase-specific fence checks")
    fds=open_directory_chain(BASE);gatefd=None
    try:
        need(directory_identity(os.fstat(fds[-1]))==binding["parent_identity"],"fenced parent identity")
        gatefd=os.open(FENCE_OUT.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1])
        need(directory_identity(os.fstat(gatefd))==binding["gate_identity"],"fenced output identity")
        need(set(os.listdir(gatefd))==set(binding["files"]),"fence-only original output")
        docs={}
        for name,spec in binding["files"].items():
            need(set(spec)=={"bytes","sha256"} and type(spec["bytes"]) is int and 0<spec["bytes"]<=16384
                 and re.fullmatch("[0-9a-f]{64}",spec["sha256"]),"actual complete fence file identity")
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=gatefd)
            try:
                before=os.fstat(fd)
                need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==1000
                     and stat.S_IMODE(before.st_mode)==0o600 and before.st_size==spec["bytes"],"owned complete fence record")
                with os.fdopen(os.dup(fd),"rb") as f:data=f.read(spec["bytes"]+1)
                after=os.fstat(fd);live=os.stat(name,dir_fd=gatefd,follow_symlinks=False)
                stamp=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
                need(stamp(before)==stamp(after)==stamp(live)
                     and {"bytes":len(data),"sha256":sha(data)}==spec,"complete stable fence bytes")
                counts["fence_file_reads"]+=1;counts["fence_bytes_read"]+=len(data)
                need(counts["fence_file_reads"]<=6 and counts["fence_bytes_read"]<=98304,"fence byte budget")
                docs[name]=json.loads(data)
            finally:os.close(fd)
        record=docs["APPLICATION_OUTPUT_FENCE.json"];commit=docs["FENCE_COMMIT.json"]
        need(record["schema"]=="wsp-application-output-gate-fence-v1"
             and record["phase"]=="ATOMIC_DIRECTORY_CREATED_PARENT_SYNCED"
             and record["original_job_id"]==ORIGINAL_JOB and record["original_request_digest"]==ORIGINAL_DIGEST
             and record["original_source_sha256"]==ORIGINAL_SOURCE_SHA
             and record["original_packet_sha256"]==LEGACY_PACKET_SPEC["sha256"]
             and record["original_out"]==str(FENCE_OUT)
             and record["parent_identity"]==binding["parent_identity"]
             and record["gate_identity"]==binding["gate_identity"]
             and record["source_sha256"]==FENCE_SOURCE_SHA and record["protocol_sha256"]==FENCE_PROTOCOL_SHA
             and record["publication_commit"]==binding["fence_publication_commit"]
             and record["static_proof_sha256"]==FENCE_PROOF_SHA
             and record["operator_history"]=="UNKNOWN"
             and record["operator_retirement_claim"] is False and record["global_quiescence_claim"] is False
             and record["native_or_profile_authority_granted"] is False,"fence record semantics")
        need(commit["schema"]=="wsp-application-output-gate-commit-v1"
             and commit["phase"]=="FENCE_RECORD_READ_BACK_AND_FILE_GATE_PARENT_SYNC_OBSERVED"
             and commit["fence_record"]==dict(name="APPLICATION_OUTPUT_FENCE.json",**binding["files"]["APPLICATION_OUTPUT_FENCE.json"])
             and commit["parent_identity"]==binding["parent_identity"]
             and commit["gate_identity"]==binding["gate_identity"]
             and commit["protocol_sha256"]==FENCE_PROTOCOL_SHA
             and commit["operator_history"]=="UNKNOWN"
             and commit["native_or_profile_authority_granted"] is False,"durable fence link semantics")
        check=open_directory_chain(BASE)
        try:
            need(directory_identity(os.fstat(check[-1]))==binding["parent_identity"]
                 and directory_identity(os.stat(FENCE_OUT.name,dir_fd=check[-1],follow_symlinks=False))==binding["gate_identity"],
                 "live parent/gate identity at fence-check completion")
        finally:
            for fd in reversed(check):os.close(fd)
        return {"phase":phase,"binding_sha256":sha(binding_raw.encode()),"files":binding["files"],
                "parent_identity":binding["parent_identity"],"gate_identity":binding["gate_identity"],
                "original_operator_history":"UNKNOWN","operator_retirement_claim":False}
    finally:
        if gatefd is not None:os.close(gatefd)
        for fd in reversed(fds):os.close(fd)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise ValueError("immutable public archive redirect refused")

def main():
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,105.0)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    started=time.monotonic()
    need(sys.platform=="linux" and os.getuid()==os.geteuid()==1000 and tuple(sys.version_info[:2])==(3,12),"fixed ROG account/platform")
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
    raw=sys.stdin.buffer.read(131073)
    need(len(raw)<=131072 and sha(raw)==sys.argv[2],"exact new metadata transport packet")
    packet=json.loads(raw)
    need(set(packet)=={"schema","proposal_request","outer_source","fence_binding","protocol"} and packet["schema"]=="wsp-local-hia-metadata-after-application-fence-packet-v1","closed new context packet")
    source=packet["outer_source"].encode()
    need(sha(source)==sys.argv[1] and sys.orig_argv[sys.orig_argv.index("-c")+1].encode()==source,"actual transport source identity")
    protocol_raw=packet["protocol"].encode();protocol=json.loads(protocol_raw)
    need(len(protocol_raw)<=32768 and protocol["schema"]=="wsp-local-hia-metadata-after-application-fence-protocol-v1"
         and protocol["source_files"]["new_context.py"]=={"bytes":len(source),"sha256":sys.argv[1]}
         and protocol["proposal_request_sha256"]==PROPOSE_SHA,"new source/protocol binding")
    need(protocol["actual_fence_binding"]=={"bytes":len(packet["fence_binding"].encode()),"sha256":sha(packet["fence_binding"].encode())},"exact protocol-bound predecessor fence")
    first_fence=verify_fence(packet["fence_binding"],"BEFORE_LEGACY_PACKET_OR_PROOF_READS")
    legacy_raw=exact(LEGACY_PACKET,LEGACY_PACKET_SPEC,338324)
    counts["legacy_packet_reads"]=1;counts["legacy_packet_bytes"]=len(legacy_raw)
    legacy=json.loads(legacy_raw)
    need(set(legacy)=={"schema","files","proposal_request","outer_source"}
         and legacy["schema"]=="wsp-local-hia-profile-source-packet-rog-v1"
         and sha(legacy["outer_source"].encode())==ORIGINAL_SOURCE_SHA,"old packet is byte-only public source evidence")
    request_raw=packet["proposal_request"].encode();need(sha(request_raw)==PROPOSE_SHA,"frozen NEW metadata proposal request")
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
    items=legacy["files"]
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
    before_create_fence=verify_fence(packet["fence_binding"],"IMMEDIATELY_BEFORE_NEW_OUT_MKDIR")
    root=BASE.lstat();need(stat.S_ISDIR(root.st_mode) and not stat.S_ISLNK(root.st_mode) and root.st_uid==os.getuid(),"owned task parent")
    os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False);syncdir(BASE)
    newfile(OUT/"NEW_CONTEXT.py",source)
    newfile(OUT/"FENCE_BINDING.json",packet["fence_binding"].encode())
    newfile(OUT/"PUBLIC_SOURCE_PACKET.json",raw)
    newfile(OUT/"PROPOSAL_REQUEST_FROZEN.json",request_raw)
    newfile(OUT/"TRANSPORT_STARTED.json",pretty({"publication_commit":sys.argv[3],"source_sha256":sys.argv[1],"payload_sha256":sys.argv[2],"protocol_sha256":sha(protocol_raw),"proposal_request_sha256":PROPOSE_SHA,"first_fence":first_fence,"before_create_fence":before_create_fence,"original_operator_history":"UNKNOWN","original_request_replayed":False,"new_native_model_solver_DP_build_calls":0,"retry":False}))
    try:
        for name,b in sorted(texts.items()):newfile(OUT/name,b)
        downloads={}
        for role,spec in PUBLIC.items():
            url=URL_ROOT+spec["path"]
            with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(url,headers={"User-Agent":"Hepta-WSP-fenced-new-metadata"}),timeout=10) as response:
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
        final_fence=verify_fence(packet["fence_binding"],"BEFORE_NOT_READY_PROPOSAL_EXEC")
        newfile(OUT/"TRANSPORT_COMPLETE.json",pretty({"schema":"wsp-local-hia-new-fenced-context-byte-restoration-v1","status":"retained_bytes_restored_in_new_context","original_operator_history":"UNKNOWN","original_request_replayed":False,"operator_retirement_claim":False,"final_fence":final_fence,"counter_scope":"Through completed restoration and final fence read; the following COMPLETE and EXEC_INTENT create-only writes add two records.","publication_commit":sys.argv[3],"source_sha256":sys.argv[1],"payload_sha256":sys.argv[2],"proposal_request_sha256":PROPOSE_SHA,"input_binding_sha256":BINDING_SHA,"counts":counts,"file_read_ledger":reads,"original_prepared_files":binding["prepared_private_files"],"new_preparation_run":False,"original_48_native_qualification_reexecuted":False,"proposal_started":False,"profile_activated":False,"effect_admission":False,"production_adoption":False,"wall_seconds":time.monotonic()-started}))
        remaining=105-(time.monotonic()-started)
        need(remaining>1,"remaining fixed metadata wall budget")
        newfile(OUT/"PROPOSAL_EXEC_INTENT.json",pretty({"schema":"wsp-local-hia-metadata-proposal-exec-intent-v1","argv":argv,"same_pid_exec":True,"max_wall_seconds":min(60,remaining),"CPU":1,"RLIMIT_CPU":30,"RLIMIT_AS":268435456,"native_model_solver_DP_build_calls":0,"always_NOT_READY":True,"retry":False}))
        need(not {"ctypes","numpy","scipy","torch","api","controller","native_ledger"} & set(sys.modules),"no numerical/native production module import")
        env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME")}
        env.update(PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1")
        signal.setitimer(signal.ITIMER_REAL,min(60.0,remaining))
        os.chdir(OUT)
        os.execve(PYTHON,argv,env)
    except BaseException as error:
        newfile(OUT/"TRANSPORT_FAILURE.json",pretty({"type":type(error).__name__,"message":str(error)[:4096],"counts":counts,"file_read_ledger":reads,"profile_activated":False,"effect_admission":False,"production_adoption":False,"retry":False}))
        raise
if __name__=="__main__":main()
