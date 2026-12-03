import pathlib,json,base64,hashlib,gzip,tarfile,io
root=pathlib.Path("/Users/qianqi/HeptaRuntimeTasks/hia-E-worker-phase-evidence-20261203-2c4ada-v1")
old=(root/"SUMMARY.json").read_bytes()
try:
 json.loads(old)
 raise AssertionError("the recorded original metadata refusal did not reproduce")
except json.JSONDecodeError:
 pass
assert old[-2:]==bytes([92,110])
s=json.loads(old[:-2]);payload=[]
for p in s["parts"]:
 b64=pathlib.Path(p["base64_path"]).read_bytes()
 assert len(b64)==p["base64_bytes"] and hashlib.sha256(b64).hexdigest()==p["base64_sha256"]
 b=base64.b64decode(b64,validate=True)
 assert len(b)==p["bytes"] and hashlib.sha256(b).hexdigest()==p["sha256"]
 expected=hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()
 p["original_invalid_git_blob_sha"]=p["git_blob_sha"];p["git_blob_sha"]=expected;payload.append(b)
gz=b"".join(payload);assert gz==(root/"phase-originals.tar.gz").read_bytes() and hashlib.sha256(gz).hexdigest()==s["gzip"]["sha256"]
tar=gzip.decompress(gz);assert len(tar)==s["combined_tar"]["bytes"] and hashlib.sha256(tar).hexdigest()==s["combined_tar"]["sha256"]
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
 idxraw=tf.extractfile("REMOTE-INDEX.json").read();assert hashlib.sha256(idxraw).hexdigest()==s["source_index"]["sha256"]
 idx=json.loads(idxraw);rows={x["path"]:x for x in idx["rows"]}
 for m in tf.getmembers():
  assert not m.issym() and not m.islnk()
  if m.name in rows:
   q=rows[m.name];assert m.mode==q["mode"]
   if m.isfile():
    b=tf.extractfile(m).read();assert len(b)==q["size"] and hashlib.sha256(b).hexdigest()==q["sha256"]
s["metadata_correction"]={"original_summary":{"path":str(root/"SUMMARY.json"),"bytes":len(old),"sha256":hashlib.sha256(old).hexdigest(),"json_parse_refused":True},"original_git_blob_hash_used_literal_escape_instead_of_nul":True,"original_payloads_unchanged":True,"correction_changes_no_native_observation":True}
s["status"]="ARCHIVE_PAYLOAD_AND_CORRECTED_METADATA_VERIFIED"
b=(json.dumps(s,sort_keys=True,indent=2)+chr(10)).encode();json.loads(b);(root/"SUMMARY-v2.json").write_bytes(b)
print(json.dumps({"status":s["status"],"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"parts":len(s["parts"]),"gzip":s["gzip"],"prior_metadata_refusal":s["metadata_correction"]},sort_keys=True))
