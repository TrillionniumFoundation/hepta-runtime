import ast,difflib,hashlib,json
from pathlib import Path
ROOT=Path('/tmp/runtime-installed-native-owner-binding-003')
PATHS=('tests/hia_native_helper_mcp_integration.py','tests/test_hia_native_helper_mcp_integration.py')
OLD=('eeece5057ccd60df24c1ca48fd91a95d99f0bcf4','9584ccacd92a6e30ab310f3b425658573b9d4bd9')
NEW=('7e23e7eb58df9ec1fd527420434504e5f603a275','a5e588c2632aeda991910b335fb4363984e7d364')
def pin(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def definitions(s):
 lines=s.splitlines(True)
 return {n.name:''.join(lines[n.lineno-1:n.end_lineno]) for n in ast.parse(s).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
report={'schema':'runtime.installed-native-owner-evidence.static.v1','parent':'21c1573ab20e0185d174f7d5c53ea84a89bc3914',
 'old_controls_rerun':False,'new_controls_executed':False,'native_or_installed_executed':False,'files':{}}
diff=[]
for path,old,new in zip(PATHS,OLD,NEW):
 a=(ROOT/'before'/path).read_bytes();b=(ROOT/'source'/path).read_bytes()
 assert pin(a)['git_blob']==old and pin(b)['git_blob']==new
 x,y=definitions(a.decode()),definitions(b.decode())
 unchanged=set(x)-{'retain_installed_slot_report'}
 assert all(x[k]==y[k] for k in unchanged)
 report['files'][path]={'before':pin(a),'after':pin(b),'complete_definitions_unchanged':len(unchanged),'new_definitions':sorted(set(y)-set(x))}
 diff.append(''.join(difflib.unified_diff(a.decode().splitlines(True),b.decode().splitlines(True),fromfile='a/'+path,tofile='b/'+path)))
raw=''.join(diff).encode();(ROOT/'SOURCE.diff').write_bytes(raw);report['diff']=pin(raw)
(ROOT/'STATIC.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,sort_keys=True))
