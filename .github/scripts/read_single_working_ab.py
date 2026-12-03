"""Read the complete original materializer A/B artifact and all six full relations."""
import gzip,hashlib,io,json,os,pathlib,signal,stat,subprocess,time,urllib.error,urllib.parse,urllib.request,zipfile
REPO="TrillionniumFoundation/hepta-runtime";HEAD="769c931c514549281157050c678d90a5a3255fac";RUN=47122839198
SOURCE="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186";TREE="ded40a3fbe5edc83a0b9ae56b5b1927fe65b2b53"
PARENTS=["0f72a0a8c777c1c0545f83ee7d23b51299517ed7","4cb9f5beb73fe82394f38f5568a225419fc8ad80"]
ART={"id":15729764159,"name":"single-working-full-source-ab-v1","bytes":205258863,"sha256":"ef197295c3495d11b65f8affcf6235cb07b502af0af43e34843591460ee13152"}
ORIGINALS=json.loads("{\"report.json\":{\"bytes\":7225,\"sha256\":\"51e6aa759d853d1e881f53ec2ee8754c1c9aeb1feba5ec1b51c3675d763f8613\",\"git_blob\":\"5aa7882fc679f29a2dc5cba97bf109f5a6ca9afb\"},\"baseline/owner.json\":{\"bytes\":1581,\"sha256\":\"986be53cfc6f17e99efc3df87a5818ce710005741dadfe06b900e7e40ae27c31\",\"git_blob\":\"5f672133dad0bf90d707ad151f01ee0d8f59b45e\"},\"baseline/child.stdout\":{\"bytes\":108856,\"sha256\":\"2da0f6ec4fd1f2fc1ceb26a479876d650c1b915b790a9da5fce7bb1d5ec3e4fc\",\"git_blob\":\"255a8401b6aa64d27603e0373b93689ecab23c61\"},\"baseline/child.stderr\":{\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"},\"candidate/owner.json\":{\"bytes\":1600,\"sha256\":\"ba7fda05e42b1a51193885f78edde01dd893b06c6d959417da225f5d6d264b36\",\"git_blob\":\"d70fdb053a7fa657385938d01f4371e0b6829f55\"},\"candidate/child.stdout\":{\"bytes\":103519,\"sha256\":\"3ac616ed02873370bb2535c6477e25e02b882a608b0baabc9d8db744e3f5e368\",\"git_blob\":\"027b662e56cd3b7f665611e01187596e01cc61db\"},\"candidate/child.stderr\":{\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"}}")
HELPER={"bytes":39455,"sha256":"cbc15d5141eae343393f4939b91511590fae19c40eaca26d3fe31a211f326b49"}
OBSERVER={"bytes":14550,"sha256":"9b7233c25b9ccc0b924f7b8d404f58090b67d01299d1ef4cb504b370d2f04e14"}
def need(ok,message):
    if not ok:raise ValueError(message)
def check():need(time.monotonic()<=deadline,"complete original artifact read exceeded 300 seconds")
def encoded(value):return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def content_map(rows):return {n:{k:r[k] for k in ("bytes","sha256","git_blob","mode")} for n,r in rows.items()}
def same_pin(got,wanted):need(all(got[k]==v for k,v in wanted.items() if k in ("bytes","sha256","git_blob")),"complete original bytes/SHA/Git pin")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
def api(path,redirect=False):
    token=os.environ["GITHUB_TOKEN"]
    if not token or "\r" in token or "\n" in token:raise ValueError("invalid credential")
    request=urllib.request.Request("https://api.github.com/repos/"+REPO+"/"+path,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-fixed-source-failure-readback"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request,timeout=20) as response:
            if redirect or response.status!=200:raise ValueError("unexpected API response")
            raw=response.read(1048577)
            if len(raw)>1048576:raise ValueError("metadata cap exceeded")
            return json.loads(raw)
    except urllib.error.HTTPError as error:
        if redirect and error.code in (301,302,303,307,308):
            url=error.headers["Location"];p=urllib.parse.urlsplit(url);host=p.hostname or ""
            if not(p.scheme=="https" and p.username is None and p.password is None and p.port in (None,443) and not p.fragment):raise ValueError("invalid signed URL")
            if not(host.endswith((".blob.core.windows.net",".githubusercontent.com",".s3.amazonaws.com")) or host=="objects.githubusercontent.com"):raise ValueError("unexpected official storage")
            return url
        raise RuntimeError("GitHub API status "+str(error.code)) from None

def alarm(signum,frame):raise TimeoutError("complete materializer readback deadline")
started=time.monotonic();deadline=started+300;signal.signal(signal.SIGALRM,alarm);signal.alarm(300)
out=pathlib.Path(os.environ["RUNNER_TEMP"])/"single-working-independent-readback";out.mkdir(mode=0o700)
report={"schema":"hepta.runtime.single-working-ab-full-artifact-readback.v1","status":"HOLD",
        "original_head":HEAD,"original_run":RUN,"original_source":SOURCE,"budget_seconds":300,
        "original_gate_failure_reclassified":False,"native_or_rust_executed":False,"whole_runtime_qualified":False}
try:
    meta=api("actions/artifacts/"+str(ART["id"]))
    need((meta["id"],meta["name"],meta["size_in_bytes"],meta["digest"],meta["expired"])==
         (ART["id"],ART["name"],ART["bytes"],"sha256:"+ART["sha256"],False),"official complete artifact identity")
    need((meta["workflow_run"]["id"],meta["workflow_run"]["head_sha"])==(RUN,HEAD),"original workflow source")
    url=api("actions/artifacts/"+str(ART["id"])+"/zip",True)
    archive_path=pathlib.Path(os.environ["RUNNER_TEMP"])/"single-working-official.zip"
    total=0;digest=hashlib.sha256()
    with urllib.request.urlopen(url,timeout=20) as response,archive_path.open("xb") as target:
        while True:
            check();block=response.read(min(1<<20,ART["bytes"]+1-total))
            if not block:break
            target.write(block);digest.update(block);total+=len(block)
            need(total<=ART["bytes"],"official ZIP exceeded fixed extent")
        target.flush();os.fsync(target.fileno())
    need(total==ART["bytes"] and digest.hexdigest()==ART["sha256"],"entire original ZIP hash")
    report["official_artifact"]=meta;report["whole_zip"]={"bytes":total,"sha256":digest.hexdigest()}
    with zipfile.ZipFile(archive_path) as archive:
        infos=archive.infolist();names=[i.filename for i in infos]
        need(len(names)==len(set(names)) and all(not n.startswith("/") and ".." not in pathlib.PurePosixPath(n).parts for n in names),"unique ordinary artifact paths")
        members={};logical_bytes=0
        for item in infos:
            check();h=hashlib.sha256();g=hashlib.sha1(b"blob "+str(item.file_size).encode()+b"\0");count=0
            with archive.open(item) as stream:
                while True:
                    block=stream.read(1<<20)
                    if not block:break
                    check();count+=len(block);h.update(block);g.update(block)
            need(count==item.file_size and not item.is_dir(),"complete ordinary member")
            need(stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG),"ordinary member archive mode")
            logical_bytes+=count
            members[item.filename]={"bytes":count,"sha256":h.hexdigest(),"git_blob":g.hexdigest(),
                                    "crc32":format(item.CRC,"08x"),"zip_mode":item.external_attr>>16}
        def unique(suffix):
            matches=[n for n in names if n==suffix or n.endswith("/"+suffix)]
            need(len(matches)==1,"unique complete evidence path "+suffix);return matches[0]
        root=unique("single-working-full-ab-v1/report.json")[:-len("report.json")]
        def relative(path):
            marker="/single-working-full-ab-v1/"
            need(marker in path,"original artifact evidence root");return root+path.split(marker,1)[1]
        def read(name,wanted=None):
            check();raw=archive.read(name);same_pin(pin(raw),members[name])
            if wanted is not None:same_pin(pin(raw),wanted)
            return raw
        raw_originals={name:read(root+name,wanted) for name,wanted in ORIGINALS.items()}
        result=json.loads(raw_originals["report.json"]);report["original_report"]=result
        need(result["status"]=="PASS" and result["source_head"]==SOURCE and result["source_tree"]==TREE
             and result["source_files"]==29893 and result["source_bytes"]==1185697089
             and result["final_files"]==13387 and result["source_only_not_prepare_native_qualification"]
             and not result["whole_runtime_qualified"] and not result["old_gate_failure_reclassified"],"original A/B result domain")
        need(result["all_final_bytes_modes_git_equal"] and result["all_original_source_eight_fields_unchanged"]
             and result["original_default_materializer_actually_executed"] and result["explicit_new_profile_actually_executed"],"actual both original arms")
        for arm,owner in result["arms"].items():
            need(arm in ("baseline","candidate") and json.loads(raw_originals[arm+"/owner.json"])==owner,"entire actual owner receipt")
            need(owner["status"]=="PASS" and owner["returncode"]==0 and owner["error"] is None
                 and owner["work_seconds"]==900 and owner["cleanup_seconds"]==3
                 and owner["work_elapsed_seconds"]<900,"original actual arm budget")
            cleanup=owner["cleanup"]
            need(cleanup["complete"] and cleanup["observed_echild"] and not cleanup["errors"] and not cleanup["remaining_children"]
                 and cleanup["elapsed_seconds"]<3,"original actual complete process cleanup")
            need(not raw_originals[arm+"/child.stderr"],"original complete empty stderr")
            for name in ("stdout","stderr"):same_pin(pin(raw_originals[arm+"/child."+name]),owner["streams"][name])
        decoded_members={}
        def compressed(row):
            name=relative(row["path"])
            raw=read(name,row.get("compressed",row));decoded=gzip.decompress(raw);same_pin(pin(decoded),row["decoded"])
            decoded_members[name]={"compressed":pin(raw),"decoded":pin(decoded)}
            return json.loads(decoded),decoded
        before,before_raw=compressed(result["source_before"]);after,after_raw=compressed(result["source_after"])
        need(before_raw==after_raw and before==after and len(before)==29893
             and sum(v["bytes"] for v in before.values())==1185697089,"entire physical Runtime source unchanged")
        product=pathlib.Path(os.environ["GITHUB_WORKSPACE"])/"source"
        def git(*args):return subprocess.check_output(["git","-C",str(product),*args],timeout=min(30,max(.001,deadline-time.monotonic())))
        need(git("rev-parse","HEAD").decode().strip()==SOURCE and git("rev-parse","HEAD^{tree}").decode().strip()==TREE,"independent exact Git source")
        commit=git("cat-file","commit","HEAD")
        need([r[7:].decode() for r in commit.split(b"\n") if r.startswith(b"parent ")]==PARENTS,"exact ordered source parents")
        authority={}
        for entry in git("ls-tree","-rz","--full-tree",SOURCE).split(b"\0"):
            if not entry:continue
            metadata,name=entry.split(b"\t",1);mode,kind,blob=metadata.decode().split();name=name.decode()
            need(kind=="blob" and mode in ("100644","100755") and name not in authority,"ordinary full Git tree")
            authority[name]={"git_blob":blob,"mode":int(mode[-3:],8)}
        need(set(before)==set(authority),"all actual source paths equal independent Git tree")
        for name,wanted in authority.items():need(all(before[name][k]==v for k,v in wanted.items()),"actual whole source Git and modes")
        a,_=compressed(result["baseline_final"]);b,_=compressed(result["candidate_final"]);common,_=compressed(result["complete_final_map"])
        need(len(a)==len(b)==len(common)==13387 and content_map(a)==content_map(b)==common,"all final declared source files byte/mode/Git equal")
        # The original selection is 13,387 source files. Three separately pinned
        # HISTORICAL*.json receipts contain distinct private paths and are not
        # relabelled as byte-identical source.
        receipts={}
        receipt_names={"base":"HISTORICAL_PUBLIC_SOURCE.json","recipe":"HISTORICAL_RECIPE_SOURCE.json","batch":"HISTORICAL_BATCH_ROUTING_SOURCE.json"}
        for arm in ("baseline","candidate"):
            receipts[arm]={}
            for kind,name in receipt_names.items():
                raw=read(root+arm+"-source/"+name,result[arm+"_original_receipts"][kind])
                value=json.loads(raw);receipts[arm][kind]={"pin":pin(raw),"schema":value.get("schema"),"keys":sorted(value)}
        candidate=json.loads(raw_originals["candidate/child.stdout"])
        baseline=json.loads(raw_originals["baseline/child.stdout"])
        need(candidate["status"]==baseline["status"]=="SOURCE_PROFILE_MATERIALIZED","both original complete source receipts")
        profile=candidate["single_working_source_profile"]
        need(profile["status"]=="SINGLE_WORKING_SOURCE_MATERIALIZED" and profile["profile"]=="single-working-v1"
             and profile["work_seconds"]==900 and profile["cleanup_seconds"]==3 and profile["elapsed_seconds"]<900
             and profile["final_files"]==13387 and profile["source_files"]==25384
             and profile["original_admission_and_base_recipe_batch_executed"]
             and profile["original_copy_projection_entrypoints_executed"] is False
             and not profile["whole_runtime_qualified"] and not profile["installed_qualified"],"explicit new execution profile only")
        evidence=root+"candidate-source.single-working-evidence/"
        p_raw=read(evidence+"report.json",profile["receipt"])
        need(json.loads(p_raw)=={k:v for k,v in profile.items() if k!="receipt"},"entire original helper receipt")
        need(evidence+"late-outcome.json" not in names and root+"candidate-source.preparation-evidence/single-working-outer-late.json" not in names,"no late result")
        inner_before,ib_raw=compressed(profile["source_before"]);inner_after,ia_raw=compressed(profile["source_after"])
        working,_=compressed(profile["fresh_working_copy"])
        need(ib_raw==ia_raw and inner_before==inner_after and len(inner_before)==25384
             and content_map(inner_before)==content_map(working),"original historical input and independent complete working copy")
        for name in inner_before:
            x=inner_before[name]["stat"];y=working[name]["stat"]
            need((x["dev"],x["ino"])!=(y["dev"],y["ino"]),"copy reused a source inode")
        stages=[];previous=working
        need(len(profile["stages"])==6,"all original six relations")
        for expected_label,row in zip(("01-inode","02-workflow","03-upload","04-public-routes","05-writer","06-current"),profile["stages"]):
            value,_=compressed(row);before_stage=value["input_files"];after_stage=value["output_files"]
            need(value["stage"]==expected_label and value["original_admission_used"] and value["original_copy_project_or_verify_called"] is False,"explicit relation execution identity")
            need(before_stage==previous,"complete actual relation input equals previous physical output")
            restored=value["restored_paths"];deleted=value["excluded_paths"]
            need(len(restored)==len(set(restored)) and len(deleted)==len(set(deleted))
                 and not set(restored)&set(deleted) and set(restored)|set(deleted)<=set(before_stage),"exact disjoint relation edits")
            need(set(after_stage)==set(before_stage)-set(deleted),"exact complete relation path set")
            untouched=set(before_stage)-set(restored)-set(deleted)
            need(all(before_stage[n]==after_stage[n] for n in untouched),"relation changed an undeclared physical field")
            prefix=evidence+expected_label+"/preimages/"
            actual_preimages={name[len(prefix):] for name in names if name.startswith(prefix)}
            need(actual_preimages==set(restored)|set(deleted),"all exact replacement/deletion preimages")
            for name in sorted(actual_preimages):same_pin(members[prefix+name],before_stage[name])
            stages.append({"stage":expected_label,"input_files":len(before_stage),"output_files":len(after_stage),
                           "restored_paths":restored,"excluded_paths":deleted,"unchanged_files_all_eight_fields":len(untouched),
                           "whole_compressed_and_decoded_pin":decoded_members[relative(row["path"])]})
            previous=after_stage
        inner_final,inner_final_raw=compressed(profile["complete_final_source"])
        need(inner_final==b,"entire final actual candidate physical map")
        original_base=profile["original_base"]
        need(original_base["returncode"]==0,"original base actual return code")
        read(evidence+"original-base.stdout",original_base["stdout"]);base_stderr=read(evidence+"original-base.stderr",original_base["stderr"])
        need(not base_stderr,"original base complete stderr")
        outer=json.loads(read(root+"candidate-source.preparation-evidence/single-working-outer-result.json"))
        need(outer["status"]=="PASS" and outer["profile"]=="single-working-v1"
             and outer["original_normalize_and_verify_executed"] and outer["work_seconds"]==900
             and outer["cleanup_seconds"]==3 and outer["elapsed_seconds"]<903,"actual original outer normalize/verify and budget")
        for side in (baseline,candidate):
            mapping=side["current_preparation_historical_input_mapping"]
            need(mapping["complete_input_and_output_bytes_and_modes_checked"]
                 and not mapping["current_workflow_qualified"] and not mapping["native_or_rust_executed"],"complete original source mapping scope")
        helper=unique("observer/.github/scripts/hia_native_single_working_source.py")
        observer=unique("observer/.github/scripts/observe_single_working_ab.py")
        read(helper,HELPER);read(observer,OBSERVER)
        reduction=(result["arms"]["baseline"]["work_elapsed_seconds"]-result["arms"]["candidate"]["work_elapsed_seconds"])/result["arms"]["baseline"]["work_elapsed_seconds"]
        need(reduction==result["wall_reduction_fraction"],"actual full-arm wall difference")
        report.update(status="COMPLETE_ORIGINAL_AB_AND_ALL_SIX_RELATIONS_READ",member_count=len(members),
             logical_member_bytes=logical_bytes,members=members,decoded_inventory_members=decoded_members,
             full_physical_source_files=29893,full_physical_source_bytes=1185697089,full_source_all_eight_fields_unchanged=True,
             all_final_declared_source_files=13387,final_declared_source_maps_equal=True,
             separate_original_receipts=receipts,complete_relation_stages=stages,
             independent_original_git_tree_verified=True,inner_profile=profile,outer_profile=outer,
             full_original_stdout_stderr_and_owners_read=True,wall_reduction_fraction=reduction)
    check();report["elapsed_seconds"]=time.monotonic()-started
    final=encoded(report)
    with (out/"readback.json").open("xb") as stream:stream.write(final);stream.flush();os.fsync(stream.fileno())
    check();need((out/"readback.json").read_bytes()==final,"entire readback result publication")
    summary={k:v for k,v in report.items() if k not in ("members","original_report","inner_profile","outer_profile","complete_relation_stages","decoded_inventory_members")}
    summary["report"]=pin(final)
    print("MATERIALIZER_COMPLETE_READBACK "+json.dumps(summary,sort_keys=True),flush=True);check()
    # The complete member index is retained in the official reader artifact.
except BaseException as error:
    report.update(status="HOLD",error_type=type(error).__name__,error=str(error),elapsed_seconds=time.monotonic()-started)
    with (out/"failure.json").open("xb") as stream:stream.write(encoded(report));stream.flush();os.fsync(stream.fileno())
    print("MATERIALIZER_READBACK_HOLD "+json.dumps({"error_type":type(error).__name__,"error":str(error)}),flush=True)
    raise
finally:signal.alarm(0)
