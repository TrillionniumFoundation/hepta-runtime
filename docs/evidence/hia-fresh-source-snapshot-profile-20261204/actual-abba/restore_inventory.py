from pathlib import Path
import base64,gzip,hashlib,json,sys
root=Path(__file__).resolve().parent
meta=json.loads((root/'INDEPENDENT-READBACK.json').read_bytes())
parts=[]
for item in meta['inventory_storage']['parts']:
 raw=(root/item['path']).read_bytes()
 assert len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256']
 parts.append(raw)
raw=gzip.decompress(base64.b64decode(b''.join(parts),validate=True))
assert len(raw)==meta['inventory_bytes'] and hashlib.sha256(raw).hexdigest()==meta['inventory_sha256']
value=json.loads(raw)
assert len(value)==meta['selected_files'] and sum(row['bytes'] for row in value.values())==meta['selected_bytes']
assert (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()==raw
abba=json.loads((root/'ABBA.json').read_bytes())
source=(json.dumps({'selected_files':value,'source':abba['source']},sort_keys=True,indent=2)+'\n').encode()
assert {'bytes':len(source),'sha256':hashlib.sha256(source).hexdigest()}==abba['baseline']
if len(sys.argv)==2:
 out=Path(sys.argv[1]);out.mkdir(exist_ok=False)
 (out/'SOURCE.json').write_bytes(source)
 for index in range(4):
  expected=abba['samples'][index]['complete_inventory']
  assert expected=={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
  (out/('sample-%02d.json'%index)).write_bytes(raw)
print(json.dumps({'full_inventory_verified':True,'files':len(value),'bytes':meta['selected_bytes'],'source_bytes':len(source),'native_executed':False,'materializer_executed':False},sort_keys=True))
