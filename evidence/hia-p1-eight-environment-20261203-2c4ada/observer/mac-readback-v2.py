import hashlib,io,json,os,stat,subprocess,sys,time,zipfile
from pathlib import Path
inputs=json.load(sys.stdin);inputroot=Path("/Users/qianqi/HeptaRuntimeTasks/hia-p1-eight-environment-evidence-20261203-2c4ada-v1");root=Path("/Users/qianqi/HeptaRuntimeTasks/hia-p1-eight-environment-evidence-20261203-2c4ada-v2");root.mkdir(mode=0o700)
started=time.monotonic()
def sha(data):return hashlib.sha256(data).hexdigest()
def save(name,data):
    path=root/name;fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(data);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    return {"path":str(path),"bytes":len(data),"sha256":sha(data)}
transfer=[]
for row in inputs["files"]:
    target=inputroot/row["name"]
    st=target.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.getuid():raise ValueError("retained copied file identity")
    data=target.read_bytes()
    after=target.lstat()
    if (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_mode,after.st_nlink,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError("retained copied file changed")
    if len(data)!=row["bytes"] or sha(data)!=row["sha256"]:raise ValueError("retained copy bytes "+row["name"])
    transfer.append({k:v for k,v in row.items() if k!="source"})
outer_raw=(inputroot/"original-evidence.zip").read_bytes();outer_manifest=(inputroot/"MANIFEST.json").read_bytes();manifest=json.loads(outer_manifest)
def read_zip(data,rows,metadata,profile):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos=z.infolist();expected={r["name"]:r for r in rows}
        if len(expected)!=len(rows) or len(infos)!=len(rows)+len(metadata) or len({x.filename for x in infos})!=len(infos):raise ValueError("zip member set")
        allbytes={}
        for info in infos:
            name=info.filename
            if name.startswith("/") or ".." in Path(name).parts or "\\" in name or info.flag_bits&1 or info.file_size>16777216:raise ValueError("unsafe ZIP extent/name")
            content=z.read(info)
            if name in metadata:
                if content!=metadata[name]:raise ValueError("metadata bytes")
            else:
                row=expected.pop(name)
                if len(content)!=row["bytes"] or sha(content)!=row["sha256"]:raise ValueError("full member bytes")
                mode=(info.external_attr>>16)&0xffff
                if profile=="outer-source-modes":
                    if mode!=(row["identity"][2]&0xffff):raise ValueError("outer original mode")
                elif profile=="original-five-readonly-0400":
                    if mode!=0o100400 or row["identity"][2] not in (0o100400,0o100600):raise ValueError("original five explicit readonly container mode")
                else:raise ValueError("unknown archive mode profile")
            allbytes[name]=content
        if expected or z.testzip() is not None:raise ValueError("ZIP EOF/CRC")
        return allbytes
outer=read_zip(outer_raw,manifest["files"],{"MANIFEST.json":outer_manifest},"outer-source-modes")
inner_raw=outer["five/original-evidence.zip"]
if len(inner_raw)!=1350850 or sha(inner_raw)!="791b50f0eeccc11a8050602d586deb699536785ad27f8b9edd900393e424a08e":raise ValueError("original five archive")
inner_manifest=outer["five/MANIFEST.json"];context=outer["five/CONTEXT.json"];inner_rows=json.loads(inner_manifest)["files"]
inner=read_zip(inner_raw,inner_rows,{"MANIFEST.json":inner_manifest,"CONTEXT.json":context},"original-five-readonly-0400")
five=json.loads(context);three=json.loads(outer["three/REPORT.json"])
if five["status"]!="PASS_ORIGINAL_FIVE_CONFIG_TESTS_PRIVATE_TMPDIR" or five["success"]["tests"]!=5 or five["complete_project_qualified"] is not False or five["common_parent_qualified"] is not False:raise ValueError("five scope")
if three["status"]!="PASS_ORIGINAL_THREE_SANDBOX_TESTS_C_LOCALE" or three["source_before_after_equal"] is not True or three["complete_projects_qualified"] is not False:raise ValueError("three scope")
if len(three["junit"]["cases"])!=3 or any(x["failed"] or x["error"] or x["skipped"] for x in three["junit"]["cases"]):raise ValueError("three junit")
original_junit=[{"name":name,"bytes":len(data),"sha256":sha(data)} for name,data in outer.items() if name.startswith("three/") and sha(data)==three["junit"]["sha256"]]
if len(original_junit)!=1:raise ValueError("original locale JUnit copy absent or ambiguous")
report={"schema":"hia.p1-eight-environment-independent-readback.v1","status":"PASS_COMPLETE_INDEPENDENT_READBACK","native_executions":0,"model_requests":0,"transferred":transfer,"outer_members":len(outer),"outer_original_files":len(manifest["files"]),"inner_original_members":len(inner),"inner_original_files":len(inner_rows),"outer_all_bytes_modes_crc_verified":True,"inner_all_bytes_readonly_archive_modes_crc_verified":True,"original_source_modes_retained_in_manifest":True,"original_reader_mode_mismatch_preserved":True,"five_tests":5,"three_tests":3,"five_out_of_scope_skips":five["success"]["out_of_scope_skipped"],"three_out_of_scope_skips":3438,"original_full_project_failure":five["original_failed_full_gate"],"locale_original_junit":original_junit,"complete_project_qualified":False,"common_parent_qualified":False,"remote_linux_stat_independently_verified":False,"original_producer_stat_evidence_retained":True,"elapsed_seconds":time.monotonic()-started}
save("INDEPENDENT-READBACK.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode());print(json.dumps(report,sort_keys=True))
