from pathlib import Path
import subprocess,json,sys,hashlib,traceback
P=Path('/home/qq/HeptaRuntimeTasks/hia-native-continuation-4e3a-v262')
S=P/'checkout-transfer/observation-two-successors-v264-r1'
B=P/'component-build/observation-two-successors-v264-r1'
O=P/'component-execution/observation-two-successors-v264-r1'
assert not S.exists()and not B.exists()and not O.exists()
O.mkdir(mode=0o700)
commands=[
[sys.executable,'-I','-B','-S',str(P/'unpack_owner_inspect_source_v264_r1.py'),'--package',str(P/'observation-two-normal-source-v264-r1.json'),'--bytes','868573','--sha256','c6e87aa42c414fd718d1b3591ca709a33ebc1d8edd1f82075dcedd181f79cf84','--output',str(S)],
[sys.executable,'-I','-B','-S',str(S/'run_observation_two_normal.py'),'--source',str(S),'--hepta','/home/qq/hia-rewrite-20261205-2c241863-runtime-review/compiler6056-source','--cold','/home/qq/hia-rewrite-20261205-2c241863-runtime-review/service6056-cold-ai395-v1/cold.json','--output',str(B)]]
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_oid=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
report={'schema':'hia.observation-two-successors-root-normal.v264-r1','status':'RUNNING','commands':[]}
try:
 for i,argv in enumerate(commands):
  with(O/(str(i)+'.stdout')).open('xb')as so,(O/(str(i)+'.stderr')).open('xb')as se:
   p=subprocess.Popen(argv,cwd='/tmp',stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True)
   (O/(str(i)+'.process.json')).write_text(json.dumps({'pid':p.pid,'argv':argv,'aggregate_timeout':None})+'\n')
   rc=p.wait()
  report['commands'].append({'argv':argv,'pid':p.pid,'exit_code':rc,'stdout':pin((O/(str(i)+'.stdout')).read_bytes()),'stderr':pin((O/(str(i)+'.stderr')).read_bytes())});assert rc==0
 raw=(B/'RESULT.json').read_bytes();r=json.loads(raw);assert r['status']=='PASS'and r['source_bookends']
 report.update(status='PASS',actual_result={'path':str(B/'RESULT.json'),**pin(raw)},construction=r['construction'],native=r['native'])
except BaseException:report.update(status='FAIL',error=traceback.format_exc());print(report['error'],file=sys.stderr,flush=True)
raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();(O/'RESULT.json').write_bytes(raw)
print(json.dumps({'status':report['status'],'path':str(O/'RESULT.json'),'pin':pin(raw),'actual_result':report.get('actual_result')}),flush=True)
raise SystemExit(0 if report['status']=='PASS'else 1)
