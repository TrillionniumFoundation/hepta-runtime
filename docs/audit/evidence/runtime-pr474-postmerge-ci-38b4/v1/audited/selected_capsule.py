from pathlib import Path
import hashlib,io,json,tarfile,zipfile
p=Path("/tmp/runtime-pr474-postmerge-audited-readback-r39")
report=json.loads((p/"AUDITED-READBACK.json").read_text())
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
selected={}
with zipfile.ZipFile(p/"audited.original.zip") as z:
 wanted=[x for x in z.namelist() if x.startswith("hia-common-stage/")]+["hia-common-cold.json","hia-common-cold.cold/process-owner.json","hia-common-cold.cold/process-owner.json.request.json","hia-common-cold.cold/process-owner.json.stdout.log","hia-common-cold.cold/process-owner.json.stderr.log","hia-common-cold.cold/qualification.json","hia-common-language.json","hia-common-language.assertions.json","hia-common-native/report.json","hia-common-native/runtime-catalog-crosscheck.json","hia-common-native/installation.stdout.json","hia-common-native/native-helpers.json","hia-typed-workspace-installed/selection.json","hia-typed-workspace-installed/refusals.json","hia-typed-workspace-agent/selection.json"]
 for name in wanted:
  b=z.read(name);info=z.getinfo(name);selected["originals/"+name]=(b,info.external_attr>>16)
 for name in ["AUDITED-READBACK.json","AUDITED-CANONICAL.json"]:
  selected[name]=((p/name).read_bytes(),0o100644)
manifest={"schema":"hepta-runtime.selected-original-capsule.v1","original_zip":report["archive"],"original_artifact_id":16903033814,"all_original_zip_members_read":True,"all_original_members_inventory":"AUDITED-READBACK.json","scope":"Complete original reports, stage logs, owner/request, Typed selections and full member inventory. This selected capsule does not contain the entire original ZIP or every binary/source payload.","members":[{"path":n,"mode":mode,**pin(b)} for n,(b,mode) in sorted(selected.items())]}
selected["CAPSULE-MANIFEST.json"]=((json.dumps(manifest,indent=2)+"\n").encode(),0o100644)
target=p/"audited.selected-originals.tar.xz"
with tarfile.open(target,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as t:
 for name,(b,mode) in sorted(selected.items()):
  i=tarfile.TarInfo(name);i.size=len(b);i.mode=mode&0o7777;i.mtime=0;i.uid=0;i.gid=0
  t.addfile(i,io.BytesIO(b))
with tarfile.open(target,"r:xz") as t:
 assert set(t.getnames())==set(selected)
 for i in t:
  b=t.extractfile(i).read();expected,mode=selected[i.name]
  assert b==expected and i.mode==mode&0o7777
blob=target.read_bytes()
row={"schema":"hepta-runtime.selected-capsule-custody.v1","status":"COMPLETE_READBACK","archive":pin(blob),"members":len(selected),"expanded_bytes":sum(len(x[0]) for x in selected.values()),"manifest":pin(selected["CAPSULE-MANIFEST.json"][0]),"original_zip_copied_into_capsule":False,"product_executions":0}
(p/"AUDITED-CAPSULE-CUSTODY.json").write_text(json.dumps(row,indent=2)+"\n")
print(json.dumps(row))
