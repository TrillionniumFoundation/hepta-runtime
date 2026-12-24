"""Capture a declared NativeRead subject from actual products under an independent source selection."""
import hashlib,json,os,stat,struct,sys,time,traceback,types
from pathlib import Path

B3={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
CORE_VALIDATOR="hepta/hia_native_read_release_subject.py"
RUNTIME_EVIDENCE="src/mcp/runtime/hia_native_read_evidence.py"
def need(ok,msg):
    if not ok: raise ValueError(msg)
def pin(raw): return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pairs(items):
    out={}
    for k,v in items:
        need(k not in out,"duplicate field");out[k]=v
    return out
def invalid(value): raise ValueError("non-finite number")
def decode(raw): return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def closed(value,keys,label):
    need(type(value)is dict and set(value)==set(keys),"closed "+label+" required");return value
def canonical(value): return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()
def stamp(s): return tuple(getattr(s,k)for k in("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
def regular(path,maximum=64<<20):
    path=Path(path);need(path.is_absolute()and path.parent.resolve(strict=True)==path.parent,"canonical input path")
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        first=os.fstat(fd);need(stat.S_ISREG(first.st_mode)and first.st_nlink==1 and 0<=first.st_size<=maximum,"bounded single-link file")
        parts=[];remaining=first.st_size
        while remaining:
            block=os.read(fd,min(65536,remaining));need(bool(block),"truncated input");parts.append(block);remaining-=len(block)
        need(not os.read(fd,1)and stamp(first)==stamp(os.fstat(fd))==stamp(path.lstat()),"input changed")
        return b"".join(parts),stamp(first)
    finally: os.close(fd)
def selected(row,label):
    closed(row,("path","bytes","sha256"),label)
    need(type(row["path"])is str and type(row["bytes"])is int and row["bytes"]>=0 and type(row["sha256"])is str,"typed input selection")
    raw,custody=regular(row["path"]);need(pin(raw)=={k:row[k]for k in("bytes","sha256")},label+" pin differs")
    return raw,custody
def module(raw,name,path):
    m=types.ModuleType(name);m.__file__=str(path);sys.modules[name]=m
    exec(compile(raw,str(path),"exec"),m.__dict__);return m
def save(path,raw,mode=0o400):
    path=Path(path);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
    try:need(os.write(fd,raw)==len(raw),"short output");os.fchmod(fd,mode);os.fsync(fd)
    finally:os.close(fd)
    got,custody=regular(path);need(got==raw and stat.S_IMODE(custody[2])==mode,"output readback")
    return {"path":str(path),**pin(raw)}

c=decode(os.environ["HEPTA_DECLARED_SUBJECT_AUTHOR_CONFIG"])
closed(c,("schema","mode","output","source_observer","base_inputs","core_validator","runtime_evidence","retained_b3","independent_domain","products"),"subject author configuration")
need(c["schema"]=="hepta.audit.declared-native-read-subject-author-input.v1"and c["mode"]in("domain","subject"),"subject author protocol")
out=Path(c["output"]);need(out.is_absolute()and out.parent.resolve(strict=True)==out.parent and not out.exists(),"fresh private output")
observer_raw,observer_stamp=selected(c["source_observer"],"source observer")
h=module(observer_raw,"declared_subject_source_observer",c["source_observer"]["path"])
need(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,"original isolated interpreter")
inputs=h.Inputs();inputs.read(c["source_observer"]["path"],pin(observer_raw))
def capture(row,label):
    closed(row,("path","bytes","sha256"),label)
    return inputs.read(row["path"],{k:row[k]for k in("bytes","sha256")})
base=decode(capture(c["base_inputs"],"base inputs"))
context,core,runtime,core_rows,runtime_rows,phase=h.admit(base,inputs,out)
need(phase is None,"base source selection required")
runtime_id={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]}
need(c["core_validator"]["path"]==str(core/CORE_VALIDATOR)and c["runtime_evidence"]["path"]==str(runtime/RUNTIME_EVIDENCE),"validator must be from selected source trees")
for row,expected in((c["core_validator"],core_rows[CORE_VALIDATOR]),(c["runtime_evidence"],runtime_rows[RUNTIME_EVIDENCE])):
    need({k:row[k]for k in("bytes","sha256")}=={k:expected[k]for k in("bytes","sha256")},"validator source pin differs")
    raw=capture(row,"validator source");need(h.blob(raw)==expected["blob"],"validator Git bytes differ")
vraw=capture(c["core_validator"],"Core validator");eraw=capture(c["runtime_evidence"],"Runtime evidence checker")
v=module(vraw,"declared_subject_core_validator",c["core_validator"]["path"])
e=module(eraw,"declared_subject_runtime_evidence",c["runtime_evidence"]["path"])
need({k:c["retained_b3"][k]for k in("bytes","sha256")}==B3 and pin(capture(c["retained_b3"],"retained B3"))==B3,"retained bootstrap identity differs")
if c["mode"]=="domain": need(c["independent_domain"]is None and c["products"]is None,"domain selection cannot depend on product evidence")
else:
    closed(c["products"],("collection","installed_root","capsule","native_identity","reports"),"actual product selection")
    closed(c["products"]["reports"],v.EVIDENCE_ORDER,"actual report selection")
    need(c["independent_domain"]is not None,"independently selected declaration required")
out.mkdir(mode=0o700);started=time.monotonic_ns()
report={"schema":"hepta.audit.declared-native-read-subject-author.v1","mode":c["mode"],"status":"RUNNING",
        "core":h.CORE,"runtime":runtime_id,"source_rows":{"core":h.pin(inputs.read(context["core_source_rows"])),"runtime":h.pin(inputs.read(context["runtime_source_rows"]))},
        "source_observer":c["source_observer"],"core_validator":c["core_validator"],"runtime_evidence":c["runtime_evidence"],
        "native_executed":False,"runtime_owner_executed":False,"release_authorized":False,"whole_worker_release_qualified":False,
        "original_resource_limits_changed":False,"products":{},"evidence_errors":[]}
before=None;directories=[];products=[]
def external(row,label,maximum):
    raw=capture(row,label);need(0<len(raw)<=maximum,label+" extent")
    custody=inputs.captured[row["path"]][1];mode=stat.S_IMODE(custody[2])
    need(mode in(0o400,0o600),label+" immutable data mode")
    return raw,{"path":row["path"],**pin(raw),"mode":mode}
def checked_collection(raw,files,inventory):
    need(128<=len(raw)<=64<<20,"bounded complete collection")
    magic,version,volumes,count,manifest_bytes,total,payload_bytes,reserved=struct.unpack_from("<8s7Q",raw,0)
    need((magic,version,volumes,count,total,reserved)==(b"HIASET01",1,1,27,len(raw),0),"collection header differs")
    offset,length,first,members=struct.unpack_from("<4Q",raw,64)
    need((offset,length,first,members)==(manifest_bytes,len(raw)-manifest_bytes,0,27),"collection volume directory differs")
    need(128<manifest_bytes<len(raw),"collection manifest extent")
    volume=raw[manifest_bytes:];need(hashlib.sha256(volume).digest()==raw[96:128],"complete volume digest differs")
    vmagic,vcount,vreserved=struct.unpack_from("<8s2Q",volume,0)
    need((vmagic,vcount,vreserved)==(b"HIAREL01",27,0),"inner volume header differs")
    mc,vc,total_payload=128,24,0
    for row in inventory["files"]:
        name=row["path"].encode();body=files[row["path"]]
        need(mc+72+len(name)<=manifest_bytes and vc+24+len(name)+len(body)<=len(volume),"collection record extent")
        nl,mode,size,vol,body_offset=struct.unpack_from("<5Q",raw,mc)
        need((nl,mode,size,vol,body_offset)==(len(name),row["mode"],len(body),0,vc+24+len(name)),"manifest record differs")
        need(raw[mc+40:mc+72]==hashlib.sha256(body).digest()and raw[mc+72:mc+72+len(name)]==name,"manifest name/content digest differs")
        vnl,vmode,vsize=struct.unpack_from("<3Q",volume,vc)
        need((vnl,vmode,vsize)==(len(name),row["mode"],len(body))and volume[vc+24:vc+24+len(name)]==name,"inner member declaration differs")
        need(volume[body_offset:body_offset+len(body)]==body,"installed complete member bytes differ")
        mc+=72+len(name);vc+=24+len(name)+len(body);total_payload+=len(body)
    need(mc==manifest_bytes and vc==len(volume)and payload_bytes==total_payload,"complete collection tails/payload differ")
    return {"format":"HIASET01",**pin(raw),"volumes":1,"members":27,"manifest_bytes":manifest_bytes,"manifest_sha256":hashlib.sha256(raw[:manifest_bytes]).hexdigest()}
try:
    before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
    save(out/"SOURCE_BEFORE.json",h.pretty(before))
    source={"core":h.CORE,"core_snapshot":h.pin(h.pretty({n:{k:r[k]for k in("bytes","sha256")}for n,r in core_rows.items()})),
            "retained_b3":B3,"catalog":h.CATALOG_PIN,"source_profiles":{name:dict(runtime_id)for name in v.COMPONENTS}}
    expected_domain={"schema":v.DECLARED_DOMAIN_SCHEMA,"profile":v.DECLARED_DOMAIN_PROFILE,
            "source_prefix":v.DECLARED_SOURCE_PREFIX,"source_files":len(core_rows),"source":source,
            "evidence":{name:{"schema":v.DECLARED_REPORT_CONTRACTS[name][0],"profile":v.DECLARED_REPORT_CONTRACTS[name][1],"producer":dict(runtime_id)}for name in v.EVIDENCE_ORDER}}
    expected_raw=v.canonical(expected_domain)
    v._validate_declared_domain(expected_raw,pin(expected_raw)["sha256"])
    if c["mode"]=="domain":
        report["products"]["independent_domain"]=save(out/"EVIDENCE_DOMAIN.json",expected_raw)
        report["domain_derived_from_reports"]=False
    else:
        domain_raw=external(c["independent_domain"],"independent declaration",65536)[0]
        need(domain_raw==expected_raw,"independent declaration differs from explicitly selected complete source")
        domain_sha=c["independent_domain"]["sha256"];v._validate_declared_domain(domain_raw,domain_sha)
        p=c["products"];root=Path(p["installed_root"])
        need(root.is_absolute()and root.resolve(strict=True)==root and root.is_dir(),"canonical installed root")
        need(all(not root.is_relative_to(x)and not x.is_relative_to(root)for x in(core,runtime,out)),"installation overlaps source/output")
        ds=root.lstat();need(stat.S_ISDIR(ds.st_mode)and stat.S_IMODE(ds.st_mode)==0o500,"installed root original mode")
        names=sorted(x.name for x in root.iterdir());need(names==list(v.PHYSICAL_NAMES),"all 27 installed members required")
        directories.append((root,stamp(ds),names))
        files={};inventory={"files":[],"directories":[{"path":"","mode":0o500}]}
        for name in v.PHYSICAL_NAMES:
            path=root/name;raw=inputs.read(path);custody=inputs.captured[str(path)][1]
            kind,component,mode=v._kind(name)
            need(64<=len(raw)<=8<<20 and stat.S_IMODE(custody[2])==mode,"installed member extent/mode differs: "+name)
            files[name]=raw;inventory["files"].append({"path":name,**pin(raw),"mode":mode,"kind":kind,"component":component})
        collection_raw=external(p["collection"],"actual collection",64<<20)[0]
        collection=checked_collection(collection_raw,files,inventory)
        need(root.name==collection["sha256"],"installed root is not complete collection digest")
        capsule_raw,capsule=external(p["capsule"],"actual capsule",1<<20)
        identity_raw,identity_ref=external(p["native_identity"],"actual native identity",65536)
        identity=decode(identity_raw)
        need(v.canonical(identity,newline=False)==identity_raw,"native identity canonical bytes differ")
        launcher=files["hia-agent-read-launcher"]
        need(176+6192<len(launcher)<=176+6192+(1<<20),"complete launcher extent")
        platform=pin(launcher[176:176+6192]);authority=pin(launcher[176+6192:])
        need(platform=={"bytes":6192,"sha256":v.PLATFORM_SHA256},"original launcher platform differs")
        reports={};evidence={}
        for name in v.EVIDENCE_ORDER:
            reports[name],row=external(p["reports"][name],"original "+name+" report",16<<20)
            evidence[name]={"schema":expected_domain["evidence"][name]["schema"],"producer":dict(runtime_id),"report":row}
        table={row["path"]:row for row in inventory["files"]}
        subject={"schema":v.SCHEMA,"profile":v.DECLARED_PROFILE,"selection_kind":v.DECLARED_SELECTION_KIND,
                 "implementation":"native-hia-read","target":v.TARGET,"source":source,
                 "collection":collection,"installation":{"root":str(root),"inventory":inventory,
                    "inventory_sha256":pin(v.canonical(inventory))["sha256"],"launcher":table["hia-agent-read-launcher"]},
                 "roles":[{"ordinal":i,"name":name,"bytes":table[name]["bytes"],"sha256":table[name]["sha256"]}for i,name in enumerate(v.ROLE_NAMES,1)],
                 "capsule":capsule,"native_identity":identity_ref,"identity":identity["bindings"],
                 "capsule_authority":authority,"launcher_platform":platform,"evidence":evidence,
                 "limits":dict(v.LIMITS),"evidence_domain":{"bytes":len(domain_raw),"sha256":domain_sha,"declaration":expected_domain}}
        subject_raw=v.canonical(subject)
        need(v.validate_subject_in_domain(subject_raw,domain_raw,domain_sha)==subject,"Core declared subject projection differs")
        need(v.canonical(v._native_identity(subject),newline=False)==identity_raw,"complete actual native identity differs")
        checked=e.check_native_read_component_evidence_in_domain(subject,reports,domain_raw,domain_sha)
        binding=v.journal_binding_in_domain(subject_raw,domain_raw,domain_sha)
        report["checked_component_reports"]=checked
        report["journal_binding"]={"subject_sha256":binding.subject_sha256,"collection_sha256":binding.collection_sha256,"inventory_sha256":binding.inventory_sha256}
        report["independent_domain"]=c["independent_domain"];report["actual_products"]=p
        report["products"]["subject"]=save(out/"SUBJECT.json",subject_raw)
        report["complete_installed_members"]=27
        report["native_owner_identities_checked_by_original_checker"]=21
        report["native_business_calls_reexecuted"]=False
    inputs.recheck()
    report["status"]="PASS"
except BaseException as error:
    report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
finally:
    try:
        inputs.recheck()
        for path,initial,names in directories:
            need(stamp(path.lstat())==initial and sorted(x.name for x in path.iterdir())==names,"installed directory changed")
        if before is not None:
            after={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
            save(out/"SOURCE_AFTER.json",h.pretty(after));need(after==before,"source physical closure changed")
            report["complete_source_unchanged"]=True
        need(regular(c["source_observer"]["path"])==(observer_raw,observer_stamp),"observer changed")
    except BaseException as error:
        report["status"]="FAIL";report["evidence_errors"].append({"type":type(error).__name__,"message":str(error)})
    report["wall_seconds"]=(time.monotonic_ns()-started)/1e9
    report_row=save(out/"REPORT.json",h.pretty(report),0o600)
print(json.dumps({"status":report["status"],"report":report_row,"products":report["products"],"error":report.get("error"),"evidence_errors":report["evidence_errors"]},sort_keys=True))
raise SystemExit(0 if report["status"]=="PASS"else 1)
