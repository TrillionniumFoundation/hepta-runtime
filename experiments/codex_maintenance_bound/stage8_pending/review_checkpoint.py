import difflib,hashlib,json,os,pathlib,sys
os.umask(0o077)
root=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage8-frozen-maintenance-tools-v1")
out=root/"review-checkpoint-v1";out.mkdir(mode=0o700,exist_ok=False)
rows=json.loads(sys.stdin.read());groups={1:[],2:[],3:[]}
def sha(b):return hashlib.sha256(b).hexdigest()
manifest=[]
for row in rows:
 path=row["path"];before="" if row["before"] is None else row["before"];after=row["after"]
 group=1 if path.startswith("codex-rs/tools/") else 2 if path.startswith("codex-rs/codex-api/") else 3
 header="diff --git a/"+path+" b/"+path+"\n"
 if row["before"] is None:header+="new file mode 100644\n"
 diff="".join(difflib.unified_diff(before.splitlines(keepends=True),after.splitlines(keepends=True),fromfile="/dev/null" if row["before"] is None else "a/"+path,tofile="b/"+path,n=3))
 groups[group].append(header+diff)
 manifest.append({"path":path,"group":group,"before_sha256":None if row["before"] is None else sha(before.encode()),"sha256":sha(after.encode()),"bytes":len(after.encode()),"mode":"100644"})
r={"schema":"hepta.runtime.codex-maintenance-stage8-review-checkpoint.v1","status":"FORMATTED_SOURCE_CHECKPOINT_NATIVE_PROJECT_TESTS_PENDING","model_requests":0,"input_count_requests":0,"provider_admitted":False,"files":manifest,"patches":[],"upstream":"44918ea10c0f99151c6710411b4322c2f5c96bea","passed_parent_snapshot_sha256":"e6246dedcfe520d66857f2d0387c121db9aa2ab08ef3b731a0d644c50b16b0dc","passed_parent_runtime_evidence_commit":"075c0697ac3bdc3b084dfb8f0c074adc64d578f3","passed_parent_test_count":402,"whole_derived_cli_qualified":False}
for key,parts in groups.items():
 name=f"stage8-{key}.patch";raw="".join(parts).encode();(out/name).write_bytes(raw)
 lines=raw.decode().splitlines();r["patches"].append({"name":name,"bytes":len(raw),"sha256":sha(raw),"added_lines":sum(x.startswith("+") and not x.startswith("+++") for x in lines),"removed_lines":sum(x.startswith("-") and not x.startswith("---") for x in lines)})
for name,source in [("source-preparation-REPORT.json",root/"REPORT.json"),("patch-REPORT.json",root/"patch-v1/REPORT.json"),("formatter-REPORT.json",root/"format-v1/REPORT.json")]:
 raw=source.read_bytes();(out/name).write_bytes(raw)
r["formatter_report_sha256"]=sha((out/"formatter-REPORT.json").read_bytes())
raw=json.dumps(r,sort_keys=True,indent=2).encode()+b"\n";(out/"manifest.json").write_bytes(raw)
print(json.dumps({"status":r["status"],"root":str(out),"manifest_sha256":sha(raw),"manifest_bytes":len(raw),"patches":r["patches"],"files":len(rows)},sort_keys=True),flush=True)
