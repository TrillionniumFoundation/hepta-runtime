import sys,os,json,base64,hashlib,pathlib,termios,resource
root=pathlib.Path('/dev/shm/wsp_q_bias_axis_inputs_5177_v1')
root.mkdir(exist_ok=False)
(root/'incoming').mkdir()
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
a=termios.tcgetattr(0);a[3]&=~(termios.ECHO|termios.ICANON);termios.tcsetattr(0,termios.TCSANOW,a)
print(json.dumps({'ready':True,'root':str(root)}),flush=True)
ledger=[]
for line in sys.stdin:
 x=json.loads(line)
 if x.get('op')=='finish':break
 n=x['name']
 if not n or '/' in n or n in ('.','..'):raise ValueError('safe leaf')
 b=base64.b64decode(x['base64'],validate=True)
 if len(b)>8000000:raise ValueError('bounded file')
 h=hashlib.sha256(b).hexdigest()
 if x.get('sha256') is not None and h!=x['sha256']:raise ValueError('SHA')
 with (root/'incoming'/n).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 ledger.append({'name':n,'bytes':len(b),'sha256':h})
 print(json.dumps(ledger[-1]),flush=True)
with (root/'BYTE_INGRESS.json').open('x') as f:json.dump({'files':ledger,'science':0},f,sort_keys=True,indent=2)
print(json.dumps({'complete':True,'files':len(ledger),'science':0}),flush=True)
