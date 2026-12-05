import hashlib,io,json,zipfile
from pathlib import Path
r=Path("/Users/qianqi/HeptaRuntimeTasks/hia-p1-eight-environment-evidence-20261203-2c4ada-v1")
with zipfile.ZipFile(r/"original-evidence.zip") as z:
    raw=z.read("five/original-evidence.zip");m=json.loads(z.read("five/MANIFEST.json"));ctx=json.loads(z.read("five/CONTEXT.json"))
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    infos={x.filename:x for x in z.infolist()}
    rows=[{"name":x["name"],"bytes":x["bytes"],"manifest_mode":oct(x["identity"][2]),"zip_mode":oct(infos[x["name"]].external_attr>>16),"zip_create_system":infos[x["name"]].create_system,"full_bytes_sha_match":hashlib.sha256(z.read(x["name"])).hexdigest()==x["sha256"]} for x in m["files"]]
print(json.dumps({"original_zip_sha256":hashlib.sha256(raw).hexdigest(),"rows":rows},sort_keys=True))
