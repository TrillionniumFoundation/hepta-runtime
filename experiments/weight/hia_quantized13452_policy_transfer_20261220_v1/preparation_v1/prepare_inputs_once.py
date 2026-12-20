"""Serialize one frozen quantized candidate and saved H; no forward/DP/oracle."""
from pathlib import Path
import ast, copy, gzip, hashlib, io, json, os, resource, signal, stat, struct, time, zipfile
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent.parent
ORIGINAL=BASE/"f64_original_mapping_recovery"
QUANT=BASE/"external_quantization_robust_recovery"
OUT=ROOT/"private_inputs"
KEY="wsp601614-quantized13452-native-policy-transfer-20261220-v1"
R3_NAME="Hepta_Joint196_Analytic_Ray_20261220_R3_Private_Evidence.zip"
QUANT_NAME="Hepta_Q147_Quantization_Robust_LP_20261220_R1_Private_Result.zip"
R3_SHA="36b37500c7bd5ac54b82895366613cc4b5afe485d5cd16dc7abad9941d5cd51f"
QUANT_SHA="ae66811a96bcf1bbfb8f7f8ad34689584ef4bd9399de0a67d12c5f3d36a065a0"
MODEL_SHA="57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156"
MAG=0x7fffffffffffffff
ONE=0x3ff0000000000000
SOURCE_READS=[]
OUTPUT_FILES=[]
def need(x,message):
    if not x:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def unique_pairs(items):
    out={}
    for key,value in items:
        need(key not in out,"duplicate JSON key");out[key]=value
    return out
def parse(raw):
    return json.loads(raw,object_pairs_hook=unique_pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def read(path,limit=32<<20):
    path=Path(path);need(path.is_absolute() and path.resolve()==path and not path.is_symlink(),"canonical source path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=limit,"bounded regular source")
        chunks=[]
        while True:
            x=os.read(fd,65536)
            if not x:break
            chunks.append(x)
        b=os.fstat(fd)
        need(all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")),"stable source")
        raw=b"".join(chunks);need(len(raw)==a.st_size,"complete source");return raw
    finally:os.close(fd)
def put(name,raw):
    path=OUT/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    pin={"path":"private_inputs/"+name,"bytes":len(raw),"sha256":sha(raw)}
    OUTPUT_FILES.append(pin);return pin
def record(path,raw):
    pin={"path":str(path),"bytes":len(raw),"sha256":sha(raw)};SOURCE_READS.append(pin);return pin
def member(z,name,pin=None):
    info=z.getinfo(name);need(info.file_size<=16<<20 and not info.is_dir(),"bounded archive member")
    raw=z.read(info);need(len(raw)==info.file_size,"complete archive member")
    if pin is not None:need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"archive identity "+name)
    return raw
def gz_json(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
        decoded=g.read((8<<20)+1);need(len(decoded)<=8<<20 and g.read(1)==b"","gzip JSON extent")
    return parse(decoded)
def npy(z,name,shape,descr):
    info=z.getinfo(name+".npy");need(info.file_size<=16<<20,"NPY extent")
    raw=z.read(info);need(raw[:6]==b"\x93NUMPY" and raw[6:8] in (b"\x01\x00",b"\x02\x00"),"NPY version")
    count=2 if raw[6]==1 else 4
    size=struct.unpack_from("<H" if count==2 else "<I",raw,8)[0];need(size<=4096,"NPY header bound")
    header=ast.literal_eval(raw[8+count:8+count+size].decode("latin1"))
    need(header=={"descr":descr,"fortran_order":False,"shape":shape},"NPY typed shape "+name)
    data=raw[8+count+size:];extent=1
    for n in shape:extent*=n
    need(len(data)==extent*(1 if descr=="|b1" else 8),"NPY complete data");return data
def body(model):
    value=copy.deepcopy(model);value["network"].pop("w2");value["network"].pop("b2")
    return canonical(value)
def nonQ(model):
    value=copy.deepcopy(model);value["network"]["w2"]=value["network"]["w2"][3:]
    value["network"]["b2"]=value["network"]["b2"][3:]
    return canonical(value)
def head(model):
    n=model["network"];need(len(n["w2"])==len(n["b2"])==4,"four head rows");words=[]
    for row,bias in zip(n["w2"],n["b2"]):
        need(len(row)==48,"48 coefficients")
        for value in list(row)+[bias]:
            need(type(value) in (float,int),"finite model literal type")
            word=struct.unpack("<Q",struct.pack("<d",value))[0]
            need((word&MAG)<=0x5f30000000000000,"declared finite model word range");words.append(word)
    return words,struct.pack("<196Q",*words)
def exact_lift_f32(word):
    # Identity of an already frozen F32 word, not rounding or candidate choice.
    need(type(word) is int and 0<=word<1<<32,"F32 word range")
    sign=(word>>31)<<63;exp=(word>>23)&255;frac=word&0x7fffff
    need(exp!=255,"finite F32 word")
    if exp:return sign|((exp+896)<<52)|(frac<<29)
    if frac==0:return sign
    k=frac.bit_length()-1
    return sign|((k-149+1023)<<52)|((frac-(1<<k))<<(52-k))
def expire(_s,_f):raise TimeoutError("data preparation wall20")

def main():
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    signal.signal(signal.SIGALRM,expire);signal.alarm(20)
    started=time.monotonic();cpu=time.process_time()
    OUT.mkdir(mode=0o700,exist_ok=False)
    intent={"key":KEY,"source_sha256":sha(read(Path(__file__))),"scope":"byte identity, saved-word lift, serialization only","native_compiler_head_Actor_DP_optimizer":0}
    put("PREPARATION_INTENT.json",canonical(intent)+b"\n")
    result={"schema":"hepta.quantized13452.saved-input-binding.v1","key":KEY,"passed":False,
            "head_calls":0,"Actor_calls":0,"DP_calls":0,"optimizer_calls":0,"native_calls":0,"compiler_calls":0,
            "new_parameter_roundings":0,"old_group_partition_repeated":False,"current_platform_body_forward_identity_claimed":False}
    try:
        mapping_path=ORIGINAL/"mapping_execution_v1/RESULT.json";mr=read(mapping_path)
        mapping=parse(mr);mapping_pin=record(mapping_path,mr)
        need(mapping["status"]=="SAVED_ORIGINAL_MAPPING_VERIFIED" and mapping["full_13452_saved_membership_and_order_verified"] is True,"prior completed mapping")
        need(mapping["states"]==13452 and len(mapping["worlds"])==33,"prior 13452/33 mapping")
        mapping_source_path=ORIGINAL/"verify_saved_mapping_once.py";mapping_source_raw=read(mapping_source_path)
        need(sha(mapping_source_raw)=="c070796232f8ecc35f08042ac867decb3b10b0c506ce2c911469efe24e30b5c4","same completed mapping source")
        record(mapping_source_path,mapping_source_raw)
        recovery_path=QUANT/"ORIGINAL_EVIDENCE_RECOVERY.json";rr=read(recovery_path);recovery=parse(rr);recovery_pin=record(recovery_path,rr)
        need(recovery["all184_manifest_files_verified"] is True and recovery["archive_sha256"]==QUANT_SHA,"retained quantized archive audit")
        originals=[]
        for name,count,digest in ((R3_NAME,23396976,R3_SHA),(QUANT_NAME,8187931,QUANT_SHA)):
            path=ORIGINAL/name;raw=read(path);need((len(raw),sha(raw))==(count,digest),"original whole archive");originals.append(record(path,raw))
        with zipfile.ZipFile(ORIGINAL/R3_NAME) as r3,zipfile.ZipFile(ORIGINAL/QUANT_NAME) as quant:
            need(len(set(r3.namelist()))==len(r3.namelist()) and len(set(quant.namelist()))==len(quant.namelist()),"unique ZIP names")
            evidence=parse(member(quant,"event/private/COMPLETED_EVIDENCE_MANIFEST.private.json"))
            qfiles=evidence["files"]
            def qm(path):
                raw=member(quant,"event/"+path,qfiles[path])
                return raw
            qresult_raw=qm("public/RESULT.json");qresult=parse(qresult_raw)
            need(sha(qresult_raw)=="c63b0baba60161009cb4cd472de1457b080036ceaa31657de9be8362e0846f05" and qresult["accepted"] is True,"fixed accepted quantized RESULT")
            put("ORIGINAL_QUANTIZED_RESULT.json",qresult_raw)
            q_manifest=qm("public/INPUT_MANIFEST.json");qinput=parse(q_manifest)
            put("ORIGINAL_QUANTIZED_INPUT_MANIFEST.json",q_manifest)
            need(len(qinput["files"])==137,"original137 input binding")
            r3_pins={(x["archive"],x["member"]):x for x in mapping["members_read"]}
            def rm(name):return member(r3,name,r3_pins[(R3_NAME,name)])
            candidate_raw=qm("private/CANDIDATE_FROZEN.private.json.gz")
            need((len(candidate_raw),sha(candidate_raw))==(162025,MODEL_SHA),"fixed quantized candidate")
            root_candidate_path=QUANT/"private/CANDIDATE_FROZEN.private.json.gz"
            root_candidate_raw=read(root_candidate_path)
            need(root_candidate_raw==candidate_raw,"root extracted candidate identity")
            record(root_candidate_path,root_candidate_raw)
            candidate=gz_json(candidate_raw)
            r3_raw=rm("r3/candidate/CANDIDATE_FROZEN_PRIVATE.json.gz");source=gz_json(r3_raw)
            cw,cbytes=head(candidate);sw,sbytes=head(source)
            need(sha(sbytes)==mapping["R3_head_raw_sha256"],"same mapped R3 F64 head")
            need(body(candidate)==body(source) and sha(body(candidate))==mapping["original_body_canonical_sha256"],"same original saved-H body")
            need(nonQ(candidate)==nonQ(source) and cbytes[1176:]==sbytes[1176:],"all non-Q literals and49 Belief words")
            rounding_raw=qm("private/ROUNDING_WORDS.private.json");rounding=parse(rounding_raw)
            need(len(rounding["rows"])==147,"exactly147 frozen quantizer records")
            f32=[]
            for i,row in enumerate(rounding["rows"]):
                need(row["head_index"]==i and len(row["F32_hex"])==8 and len(row["lifted_F64_hex"])==16,"fixed ordered raw words")
                word=int(row["F32_hex"],16);lift=int(row["lifted_F64_hex"],16)
                need(exact_lift_f32(word)==lift==cw[i],"frozen F32 word widens exactly to candidate F64 word")
                f32.append(word)
            f32wire=struct.pack("<147Q",*f32)
            put("CANDIDATE_FROZEN.private.json.gz",candidate_raw)
            put("R3_FROZEN.private.json.gz",r3_raw)
            put("ROUNDING_WORDS.private.json",rounding_raw)
            put("CANDIDATE_HEAD196_F64.bin",cbytes)
            put("Q147_F32_ZERO_EXTENDED_WORDS.bin",f32wire)
            representation=rm("r3/inputs/base/diagnostics_v1/DESIGN_REPRESENTATIONS.npz")
            with zipfile.ZipFile(io.BytesIO(representation)) as npz:
                hidden=npy(npz,"hidden49",(13452,49),"<f8")
                masks=npy(npz,"masks",(13452,6),"|b1")
            need(sha(hidden)==mapping["hidden_raw_sha256"]=="1ad85edbb4a1d95df1403a6e61a6b7eecdfe0d0d77631ea01b92c46ea1747df4","same complete H raw bytes")
            need(sha(masks)==mapping["masks_raw_sha256"] and all(x in (0,1) for x in masks),"same complete mask raw bytes")
            input_index={}
            for row in qinput["files"]:
                if row["root"]=="r3":input_index[row["path"]]=row
            worlds=[];score_parts=[];action_parts=[];fixed_parts=[];mask_words=[]
            replay_raw=qm("private/COMPLETE_REPLAY_RESULT.private.json");replay=parse(replay_raw)
            need(replay["all_gates_pass"] is True and len(replay["world_summaries"])==33,"original complete replay succeeded")
            put("ORIGINAL_COMPLETE_REPLAY_RESULT.json",replay_raw)
            for wi,old in enumerate(mapping["worlds"]):
                need(old["world"]==wi,"saved world sequence")
                n,first=old["states"],old["first"];prefix="%02d_%s_%02d"%(wi,old["phase"],old["index"])
                summary=replay["world_summaries"][wi]
                need(all(summary[k]==old[k] for k in ("world","phase","index","states")),"original candidate replay order")
                original_world="inputs/base/private/worlds/%s_%02d_inputs.json.gz"%(old["phase"],old["index"])
                pin=input_index[original_world]
                need(pin["sha256"]==old["world_sha256"],"new candidate binds the same original world")
                world_raw=rm("r3/"+original_world)
                need((len(world_raw),sha(world_raw))==(pin["bytes"],pin["sha256"]),"same complete DAG/law input bytes")
                world_pin=put("worlds/"+prefix+".json.gz",world_raw)
                qraw=qm("private/replay/"+prefix+"_forward.private.npz")
                original_forward_pin=put("original_forward/"+prefix+".npz",qraw)
                oldraw=rm("r3/replay/"+prefix+"_forward.npz")
                with zipfile.ZipFile(io.BytesIO(qraw)) as qz,zipfile.ZipFile(io.BytesIO(oldraw)) as oz:
                    q=npy(qz,"q",(n,6),"<f8");oldq=npy(oz,"q",(n,6),"<f8")
                    actions=npy(qz,"actions",(n,),"<i8")
                    fixed_outputs={}
                    for field,shape in (("belief",(n,)),("logit",(n,)),("mass",(n,33)),("bank",(n,9))):
                        value=npy(qz,field,shape,"<f8");before=npy(oz,field,shape,"<f8")
                        need(value==before,"same saved "+field+" output")
                        fixed_outputs[field]=sha(value)
                action8=bytearray();fixed=bytearray()
                for si in range(n):
                    a=struct.unpack_from("<q",actions,si*8)[0]
                    mb=masks[(first+si)*6:(first+si+1)*6]
                    need(0<=a<6 and mb[a]==1,"saved legal action")
                    action8.append(a);mw=sum(v<<j for j,v in enumerate(mb))
                    need(1<=mw<=63,"nonempty legal mask");mask_words.append(mw)
                    for action in (0,4,5):
                        value=q[(si*6+action)*8:(si*6+action+1)*8]
                        need(value==oldq[(si*6+action)*8:(si*6+action+1)*8],"fixed terminal same as R3")
                        word=struct.unpack("<Q",value)[0]
                        need(word==0 if action==0 else (word&MAG)<=ONE,"old native fixed-score domain")
                        fixed.extend(value)
                value_raw=qm("private/replay/"+prefix+"_values.private.json.gz")
                value_pin=put("original_values/"+prefix+".json.gz",value_raw)
                score_parts.append(q);action_parts.append(bytes(action8));fixed_parts.append(bytes(fixed))
                worlds.append(dict(old,original_candidate_forward=original_forward_pin,original_values=value_pin,
                                   original_world=world_pin,expected_actions_sha256=sha(bytes(action8)),
                                   candidate_q_sha256=sha(q),fixed_output_raw_sha256=fixed_outputs))
            scores=b"".join(score_parts);actions=b"".join(action_parts);fixed=b"".join(fixed_parts)
            need(len(scores)==13452*48 and len(actions)==13452 and len(fixed)==13452*24 and len(mask_words)==13452,"complete saved extents")
            scores_pin=put("EXPECTED_Q6_F64.bin",scores);actions_pin=put("EXPECTED_ACTIONS_U8.bin",actions)
            masks_pin=put("EXPECTED_MASKS_U64.bin",struct.pack("<13452Q",*mask_words))
            batches=[]
            for batch,first in enumerate(range(0,13452,2048)):
                n=min(2048,13452-first)
                wire=bytearray(struct.pack("<8Q",int.from_bytes(b"HFHEAD01","little"),1,n,49,3,424,147,0)+f32wire)
                for row in range(first,first+n):
                    h=hidden[row*392:(row+1)*392]
                    need(h[-8:]==struct.pack("<Q",ONE),"copied bias +1")
                    wire.extend(h);wire.extend(fixed[row*24:(row+1)*24]);wire.extend(struct.pack("<Q",mask_words[row]))
                need(len(wire)==1240+424*n and len(wire)<=1048576,"old head borrowed ABI extent")
                pin=put("head_batch_%02d.bin"%batch,bytes(wire))
                batches.append({"batch":batch,"first":first,"rows":n,"head_wire":pin,"head_output_bytes":48+56*n,"argmax_output_bytes":n})
            need(len(batches)==7 and sum(x["rows"] for x in batches)==13452,"seven fixed complete batches")
            original_q_sha=sha(scores)
            result.update(passed=True,status="SAVED_INPUTS_SERIALIZED_WITHOUT_FORWARD",
                          mapping_audit=mapping_pin,mapping_source_sha256="c070796232f8ecc35f08042ac867decb3b10b0c506ce2c911469efe24e30b5c4",
                          original_quantized_recovery=recovery_pin,original_archives=originals,
                          model_sha256=MODEL_SHA,candidate_head196_raw_sha256=sha(cbytes),
                          R3_head196_raw_sha256=sha(sbytes),same_non_Q_literals=True,same_Belief49_words=True,
                          original_body_canonical_sha256=sha(body(candidate)),
                          frozen_F32_words_lifted_exactly=147,new_parameter_roundings=0,head_words_projected_without_forward=392,
                          hidden_raw_sha256=sha(hidden),masks_bool_raw_sha256=sha(masks),
                          old_head_H_domain_inherited_from_exact_same_completed_mapping=True,
                          same_fixed_terminal_words=40356,same_saved_fixed_field_rows=4*13452,
                          same_saved_fixed_F64_words=44*13452,
                          fixed_terminal_old_native_domain_passed=True,
                          states=13452,worlds=worlds,batches=batches,expected_actions=actions_pin,
                          expected_scores=scores_pin,expected_masks=masks_pin,
                          expected_scores_raw_sha256=original_q_sha,source_state_partition_recomputed=False,
                          full_body_H_recomputed=False,new_model_artifacts_created=False,
                          existing_complete_candidate_copied_byte_identically=True,
                          original_value_documents_copied=33,value_DP_passes=0,
                          original_exact_constraint_checks_repeated=0,original_quality_result_reused=True)
        for pin in SOURCE_READS:
            raw=read(Path(pin["path"]));need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"originals unchanged after binding")
        for pin in OUTPUT_FILES:
            raw=read(ROOT/pin["path"]);need((len(raw),sha(raw))==(pin["bytes"],pin["sha256"]),"copied output identity")
    except BaseException as error:
        result.update(passed=False,status="INPUT_BINDING_FAILED",error_type=type(error).__name__,error=str(error))
    finally:
        signal.alarm(0)
        result.update(source_reads=SOURCE_READS,input_files=OUTPUT_FILES,
                      preparation_CPU_seconds=time.process_time()-cpu,preparation_wall_seconds=time.monotonic()-started,
                      preparation_maxrss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        raw=(json.dumps(result,indent=2,ensure_ascii=False,allow_nan=False)+"\n").encode()
        with (ROOT/"DATA_BINDING_RESULT.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps({k:result.get(k) for k in ("passed","status","error","states","frozen_F32_words_lifted_exactly","preparation_CPU_seconds","preparation_wall_seconds")}))
    return 0 if result["passed"] else 2
if __name__=="__main__":raise SystemExit(main())

