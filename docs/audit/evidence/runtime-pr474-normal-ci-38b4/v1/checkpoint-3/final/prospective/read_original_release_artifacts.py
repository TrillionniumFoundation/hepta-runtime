from pathlib import Path
import base64,hashlib,io,json,os,stat,sys,urllib.request,zipfile
ROOT=Path('/tmp/runtime-pr474-release-readback-r37');ROOT.mkdir(exist_ok=True)
INPUTS=json.load(sys.stdin)
def pin(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
results=[]
for item in INPUTS:
 a=item['artifact'];dest=ROOT/(str(a['id'])+'.original.zip')
 if dest.exists():raw=dest.read_bytes()
 else:
  with urllib.request.urlopen(item['download'],timeout=60) as response:raw=response.read(a['size_in_bytes']+1)
  assert len(raw)==a['size_in_bytes']
  assert 'sha256:'+hashlib.sha256(raw).hexdigest()==a['digest']
  dest.write_bytes(raw)
 assert len(raw)==a['size_in_bytes'] and 'sha256:'+hashlib.sha256(raw).hexdigest()==a['digest']
 members=[];json_reports={};seen=set()
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  assert sum(x.file_size for x in z.infolist())<8*1024*1024
  for info in z.infolist():
   assert not info.filename.startswith('/') and '..' not in Path(info.filename).parts and info.filename not in seen
   seen.add(info.filename)
   payload=z.read(info)
   assert len(payload)==info.file_size
   members.append({'path':info.filename,'zip_mode':info.external_attr>>16,'crc32':info.CRC,**pin(payload)})
   if info.filename.endswith('.json'):
    json_reports[info.filename]=json.loads(payload)
  assert z.testzip() is None
 wrapper={'schema':'runtime.original-artifact.base64-transport.v1','scope':'Data-only readback of the original completed CI artifact; no program executed','run':49556252354,'job':152583492985,'source_head':'91eb6262ee4e0d5f3a67eec7325732180b8e5a04','actual_checkout':'331a0a1d705aafc8845c778133d372e2f182f8ba','artifact':a,'archive':pin(raw),'base64':base64.b64encode(raw).decode(),'members':members}
 text=json.dumps(wrapper,indent=2,sort_keys=True)+'\n';(ROOT/(str(a['id'])+'.TRANSPORT.json')).write_text(text)
 results.append({'artifact':a,'archive':pin(raw),'member_count':len(members),'expanded_bytes':sum(x['bytes'] for x in members),'members':members,'json_reports':json_reports,'transport':pin(text.encode()),'local_zip':str(dest),'local_transport':str(ROOT/(str(a['id'])+'.TRANSPORT.json'))})
report={'schema':'runtime.pr474.prospective-release-artifacts-readback.v1','status':'READBACK_PASS','product_rerun':False,'source_head':'91eb6262ee4e0d5f3a67eec7325732180b8e5a04','prospective_merge':'331a0a1d705aafc8845c778133d372e2f182f8ba','run':49556252354,'job':152583492985,'artifacts':results}
text=json.dumps(report,indent=2,sort_keys=True)+'\n';(ROOT/'RESULT.json').write_text(text);print(text)
