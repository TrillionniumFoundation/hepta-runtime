from pathlib import Path
import hashlib,json,os,time
P=Path("/tmp/wsp601614-fixed-rows-real319-composition-preparation-20261221-v1")
archive=Path("/tmp/wsp601614-fixed-rows-real319-recovery2-20261221-v1/Hepta_Fixed_Rows_Real319_Complete_Execution_Preparation_20261221.private.zip")
def need(v,m):
 if not v: raise ValueError(m)
def pin(path):
 raw=path.read_bytes();return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(name,value):
 raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
 with (P/name).open("xb") as f:f.write(raw)
 (P/name).chmod(0o600)
 need((P/name).read_bytes()==raw,"complete readback")
 return pin(P/name)
original=json.loads((P/"PREPARATION_LIBRARY_SAVE_ORIGINAL.json").read_bytes())
s=original["structuredContent"]
need(original.get("isError") is False and s["status"]=="succeeded" and s["current_version_number"]==0,
     "actual Library create success")
actual=pin(archive)
need(actual=={"bytes":11200691,"sha256":"2445fdff307655390552e37d8cb3215c87646f7e6b7b5a6294220a5061d2eae4"}
     and s["file_size_bytes"]==actual["bytes"] and s["file_name"]==archive.name,"actual full archive identity")
attrs={v["name"]:v["value"] for v in s["xattrs"]}
attrs["user.library-file-id"]=s["library_file_id"]
for name,value in attrs.items():
 try: old=os.getxattr(archive,name).decode()
 except OSError as error:
  need(error.errno==61,"only absent metadata may be added")
 else: need(old==value,"never replace another Library identity")
 os.setxattr(archive,name,value.encode())
for name,value in attrs.items():need(os.getxattr(archive,name).decode()==value,"readback actual xattr")
protocol_pin=pin(P/"PROTOCOL_FROZEN.json")
retention={"schema":"hepta.preparation-library-retention.normalized.v1",
 "status":s["status"],"current_version_number":s["current_version_number"],
 "library_file_id":s["library_file_id"],"file_id":s["file_id"],"file_name":s["file_name"],
 "path":s["path"],"local_archive":str(archive),"archive":actual,
 "protocol_sha256":protocol_pin["sha256"],"xattrs":attrs,
 "returned_metadata_and_xattrs_verified":True,
 "original_response":pin(P/"PREPARATION_LIBRARY_SAVE_ORIGINAL.json"),
 "full_archive_readback":pin(P/"PREPARATION_ARCHIVE_BYTE_REVIEW.json"),
 "normalization_only_from_actual_create_result_and_OS_readback":True,
 "scientific_module_imports":0,"scientific_calls":0,"child_created":False}
retention_pin=save("PREPARATION_LIBRARY_RETENTION.json",retention)
ready=json.loads((P/"READY_SOURCE_AND_INPUTS.json").read_bytes())
need(not Path(ready["claim_root"]).exists() and not Path(ready["execution_root"]).exists(),
     "unique target remains undispatched")
ready.update(status="FINAL_READY_FOR_ROOT_REVIEW_NOT_DISPATCHED",
 library_file_id=s["library_file_id"],preparation_library=retention_pin,
 archive=actual,archive_members=161,
 metadata_packaging_failures_retained=["PACKAGE_METADATA_V1_FAILURE_ORIGINAL.json",
                                      "PACKAGE_METADATA_V2_FAILURE_ORIGINAL.json"],
 metadata_packaging_failures_new_scientific_calls=0,
 root_review_and_explicit_admission_required=True)
final=save("FINAL_READY.json",ready)
print(json.dumps({"retention":retention_pin,"final_ready":final,"Library":s["library_file_id"],
 "actual_xattrs":attrs,"protocol":protocol_pin,"method":pin(P/"EXECUTION_METHOD_ZH.md"),
 "claim_absent":True,"execution_absent":True},sort_keys=True))

