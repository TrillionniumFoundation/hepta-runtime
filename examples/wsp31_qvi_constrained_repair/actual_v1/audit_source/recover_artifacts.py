#!/usr/bin/env python3
"""Read-only fixed-version recovery using the installed account guard and downloader."""
import concurrent.futures,datetime,hashlib,importlib.util,json,os,pathlib,sys,time
BASE=pathlib.Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1")
RELEASE=pathlib.Path("/home/qian-qi/.hepta-kaggle-adoption-releases/batch-private-inputs-196d-20261203-v3")
LAUNCHER=pathlib.Path("/home/qian-qi/.hepta-kaggle-adoption-releases/ordinary-account-private-inputs-196d-20261203-v3/account_launcher.py")
RID="hc-95866511ee48fc42e03aa05595d087d2b24fce9a"
NOTEBOOK="alexqipku/hepta-hc-95866511ee48fc4-93be2db0644f56eab544ade3"
DIGEST="54fae9935867ef8d6665c54478de24c77aed1cc3bcc76d75f17d9939dcd40171"
SOURCE_SHA="40c36f248bf84e13728cfabcc4e864756845672da5eec4ffbfb8daa47a4c20fc"
MANIFEST="hepta-execution-manifest.json"
CAP=134217728
EXPECTED={"wsp31_qvi_public_evidence.zip":{"bytes":39329,"sha256":"9d69f86e5d846c900e8bd57d4011570e49fae5f7bd4ab0ef82a8562b18b668ec"},"wsp31_qvi_private_evidence.zip":{"bytes":2533292,"sha256":"041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe"},"wsp31_qvi_attempt_receipt.json":{"bytes":3647,"sha256":"0385e206922e141e6cfcfb60ee3cad9273b5ba5ea8dd40c65e0af258ba2dcda5"}}
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(x,m):
 if not x:raise RuntimeError(m)
def save(p,d):
 with p.open("x") as f:json.dump(d,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
def identity(p):
 b=p.read_bytes();return {"bytes":len(b),"sha256":sha(b)}
def main():
 os.umask(0o077)
 attempt_no=int(sys.argv[1])
 need(1<=attempt_no<=3,"Recovery pass number outside declared bound")
 cache=BASE/"recovered_cloud_outputs_v1"
 attempt=BASE/("artifact_recovery_pass_"+str(attempt_no))
 attempt.mkdir(mode=0o700,exist_ok=False)
 cache.mkdir(mode=0o700,exist_ok=True)
 need(not cache.is_symlink() and cache.resolve()==cache,"Unsafe cache path")
 (attempt/"download_parts").mkdir(mode=0o700)
 (attempt/"records").mkdir(mode=0o700)
 start=time.monotonic();deadline=start+600
 receipt={"schema":"wsp31-fixed-original-output-recovery-v1","request_id":RID,"notebook_ref":NOTEBOOK,"kernel_id":152127163,"notebook_version":1,"input_digest":DIGEST,"utc_started":utc(),"source_sha256":sha(pathlib.Path(__file__).read_bytes()),"account":"qiqian","maximum_total_bytes":CAP,"download_concurrency":4,"http_timeout_seconds":45,"pass_deadline_seconds":600,"maximum_passes":3,"cloud_mutation_requests":0,"model_forward_calls":0,"solver_calls":0,"cache_is_not_official_collection_receipt":True,"status":"STARTED"}
 save(attempt/"STARTED.json",receipt)
 completed=[];errors=[]
 try:
  need(sha(LAUNCHER.read_bytes())=="ddcaeaea5f7d52c029962b0824ce6f8a29421af6d0a934964d3e40c620752bf2","Account launcher changed")
  need(sha((RELEASE/"kaggle_jobs.py").read_bytes())=="5d509f9dff6498aadae56527752f70aeede62388f67b5e43605ede88c5fb85ef","Installed artifact implementation changed")
  spec=importlib.util.spec_from_file_location("_wsp31_installed_account_launcher",LAUNCHER)
  launcher=importlib.util.module_from_spec(spec);spec.loader.exec_module(launcher)
  config=json.loads(launcher.CONFIG.read_bytes())
  entry,_=launcher.invocation("qiqian","batch",[],config)
  need(entry["username"]=="alexqipku","Host account binding changed")
  need(launcher.RELEASES["batch"]==RELEASE,"Host release binding changed")
  for key in ("KAGGLE_API_TOKEN","KAGGLE_USERNAME","KAGGLE_KEY","KAGGLE_CONFIG_DIR"):os.environ.pop(key,None)
  sys.path.insert(0,str(RELEASE))
  import kaggle_transport
  kaggle_transport.KaggleTransport._load_credentials=launcher.isolated_oauth_load
  from kaggle_create_only import CreateOnlyKaggleAdapter
  from kaggle_transport import AdapterError
  from kaggle_jobs import hash_file
  transport=kaggle_transport.KaggleTransport(timeout=45,credentials_file=entry["credentials_file"],expected_username=entry["username"])
  adapter=CreateOnlyKaggleAdapter(transport,pathlib.Path(entry["batch_state_dir"]))
  with adapter.ledger.locked(RID):
   record=adapter.ledger.load(RID);adapter._account_for(record);adapter.ref_params(record)
   need(record["input_digest"]==DIGEST and record["kernel_id"]==152127163 and record["notebook_version"]==1 and record["notebook_ref"]==NOTEBOOK,"Original request identity changed")
   need(record["submission_state"]=="ACCEPTED","Original request is not accepted")
   reqdir=adapter.ledger.directory(RID)
   need(identity(reqdir/"source.txt")=={"bytes":53335,"sha256":SOURCE_SHA},"Original execution wrapper differs")
   adapter._status(record)
   need(record["remote_state"]=="COMPLETE" and record["identity_verified"] is True,"Original version not verified complete")
   source_identity=transport.call("get",adapter.ref_params(record))
   adapter._check_source_identity(record,source_identity)
   sizes,items,warnings=adapter._artifact_catalog(record,MANIFEST,CAP)
   need(len(items)<=128,"Fixed-version output count exceeds recovery bound")
   receipt["catalog_file_count"]=len(items)
   receipt["source_identity_response_sha256"]=sha(json.dumps(source_identity,sort_keys=True,separators=(",",":")).encode())
   save(attempt/"CATALOG.json",{"request_id":RID,"kernel_id":152127163,"notebook_version":1,"names_and_provider_sizes":[{"name":n,"provider_bytes":sizes[n]} for n in sorted(items)],"signed_urls_persisted":False,"warnings":warnings,"original_source_identity_verified":True})
   mp=attempt/MANIFEST
   mi=transport.download(items[MANIFEST],mp,expected_size=None,max_bytes=4194304,require_content_length=True)
   need(hash_file(mp)=={k:mi[k] for k in ("bytes","sha256")},"Fresh manifest transport/hash differs")
   adapter._require_http_length(mi,hash_file(mp))
   declared=adapter._manifest_entries(attempt,RID,MANIFEST)
   need(set(declared)==set(items)-{MANIFEST},"Full original-version manifest coverage differs")
   need(sum(x["bytes"] for x in declared.values())+mp.stat().st_size<=CAP,"Full output set exceeds frozen collect cap")
   for name,expected in EXPECTED.items():need(declared.get(name)==expected,"Declared science artifact differs from original provider log: "+name)
   pin=sha(mp.read_bytes());receipt["execution_manifest_sha256"]=pin
   receipt["execution_manifest_bytes"]=mp.stat().st_size
   old_manifest=cache/MANIFEST
   if old_manifest.exists():need(identity(old_manifest)==identity(mp),"Original execution manifest changed across recovery passes")
   else:
    with old_manifest.open("xb") as f:f.write(mp.read_bytes())
   save(attempt/"MANIFEST_PIN.json",{"request_id":RID,"kernel_id":152127163,"notebook_version":1,"sha256":pin,"bytes":mp.stat().st_size,"complete_coverage":True,"file_count":len(declared),"payload_bytes":sum(x["bytes"] for x in declared.values()),"http_content_length":mi["http_content_length"]})
   print(json.dumps({"stage":"manifest_verified","pass":attempt_no,"manifest_sha256":pin,"files":len(declared),"payload_bytes":sum(x["bytes"] for x in declared.values())},sort_keys=True),flush=True)
   def download_one(name):
    expected=declared[name];target=cache/name
    out={"name":name,"expected":expected,"utc_started":utc()}
    try:
     need(time.monotonic()<deadline,"Recovery pass deadline reached")
     need(target.resolve().is_relative_to(cache) and not target.is_symlink(),"Unsafe recovered path")
     if target.exists():
      need(hash_file(target)==expected,"Previously recovered bytes changed")
      out.update(status="VERIFIED_REUSE",actual=expected)
     else:
      part=attempt/"download_parts"/name;part.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
      info=transport.download(items[name],part,expected_size=expected["bytes"],max_bytes=expected["bytes"],require_content_length=True)
      actual=hash_file(part);adapter._require_http_length(info,actual)
      need(actual==expected and actual=={k:info[k] for k in ("bytes","sha256")},"Downloaded file identity differs")
      target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
      need(not target.exists() and not target.is_symlink(),"Recovered destination appeared")
      os.replace(part,target)
      out.update(status="VERIFIED_DOWNLOAD",actual=actual,http_content_length=info["http_content_length"])
    except Exception as e:
     out.update(status="RECOVERY_FILE_ERROR",error=e.as_dict() if isinstance(e,AdapterError) else {"type":type(e).__name__,"message":str(e)})
    out["utc_completed"]=utc()
    save(attempt/"records"/(sha(name.encode())+".json"),out)
    return out
   priority=list(EXPECTED)+sorted(set(declared)-set(EXPECTED))
   with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    futures=[pool.submit(download_one,name) for name in priority]
    for f in concurrent.futures.as_completed(futures):
     item=f.result()
     (errors if item["status"]=="RECOVERY_FILE_ERROR" else completed).append(item)
     if item["name"] in EXPECTED or len(completed)%10==0:
      print(json.dumps({"stage":"file_observed","name":item["name"],"status":item["status"],"complete_files":len(completed),"errors":len(errors)},sort_keys=True),flush=True)
   receipt.update(status="ALL_FIXED_VERSION_BYTES_RECOVERED" if not errors and len(completed)==len(declared) else "PARTIAL_BYTES_RETAINED",completed=completed,errors=errors,cache_directory=str(cache),official_adapter_import_pending=True)
 except Exception as e:
  receipt.update(status="RECOVERY_PREPARATION_FAILED",error={"type":type(e).__name__,"code":getattr(e,"code",None),"message":getattr(e,"message",str(e))})
 finally:
  receipt.update(utc_completed=utc(),elapsed_seconds=time.monotonic()-start)
  save(attempt/"RESULT.json",receipt)
  print(json.dumps({"stage":"recovery_pass_complete","status":receipt["status"],"files_complete":len(completed),"file_errors":len(errors),"receipt_path":str(attempt/"RESULT.json"),"receipt_identity":identity(attempt/"RESULT.json"),"error":receipt.get("error")},sort_keys=True),flush=True)
 return 0 if receipt["status"]=="ALL_FIXED_VERSION_BYTES_RECOVERED" else 1
if __name__=="__main__":raise SystemExit(main())
