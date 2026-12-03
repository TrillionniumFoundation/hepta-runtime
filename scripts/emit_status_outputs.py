import base64,hashlib,json,os,pathlib
root=pathlib.Path(os.environ["RUNNER_TEMP"])/"hia-status-v20"
data=json.loads((root/"observed-input.json").read_bytes())
print("STATUS_REFRESH "+json.dumps({"observed_at":data["observed_at"],"github_snapshot":data["github_snapshot"]},sort_keys=False),flush=True)
for name in ("observed-input.json","status.md","status.json"):
 raw=(root/name).read_bytes()
 packet={"path":name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
 if name!="observed-input.json":packet["base64"]=base64.b64encode(raw).decode()
 print("STATUS_COMPLETE_OUTPUT "+json.dumps(packet,sort_keys=True),flush=True)
