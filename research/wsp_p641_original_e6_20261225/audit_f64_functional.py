"""Independent stdlib audit; no native image is loaded and no model is run."""
import gzip,json,hashlib,sqlite3,struct
from pathlib import Path

ROOT=Path(__file__).resolve().parent/'f64_patch_v1/run_q1'
OUT=ROOT.parent/'READ_ONLY_AUDIT.json'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(v):return pin(canonical(v))['sha256']
def network(raw):
    m=json.loads(gzip.decompress(raw));n=m['network'];v=[x for r in n['w1'] for x in r]+n['b1']+[x for r in n['w2'] for x in r]+n['b2']
    assert len(v)==4324;return m,struct.pack('<4324d',*v)
def protected(m):
    n=json.loads(canonical(m));n['network']['w2'][:3]=['EDITABLE']*3;n['network']['b2'][:3]=['EDITABLE']*3;return canonical(n)
def journal(name):
    v=json.loads((ROOT/'native'/name).read_bytes());assert set(v)=={'payload','sha256'} and digest(v['payload'])==v['sha256'];return v['payload']

assert not OUT.exists()
dbpath=ROOT/'service/state.sqlite3';before_db=pin(dbpath.read_bytes());assert not dbpath.with_name(dbpath.name+'-wal').exists()
db=sqlite3.connect(dbpath.as_uri()+'?mode=ro&immutable=1',uri=True);db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON')
artifacts={r['id']:dict(r) for r in db.execute('SELECT * FROM artifacts')};data={}
for key,row in artifacts.items():
    raw=(ROOT/'service/artifacts'/row['sha256']).read_bytes();meta=json.loads(row['metadata'])
    assert pin(raw)['sha256']==row['sha256'] and digest({'sha256':row['sha256'],'kind':row['kind'],'metadata':meta})==row['content_key']
    data[key]=(raw,meta)
def artifact(ref,kind):
    row=artifacts[ref['id']];assert row['kind']==kind and ref=={k:row[k] for k in ('id','sha256','uri')};return data[ref['id']]

p=json.loads((ROOT/'PROTOCOL.json').read_bytes());base=Path(p['before']['path']).read_bytes();model,old=network(base)
assert pin(base)=={'bytes':172222,'sha256':'da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d'}
stage_raw=(ROOT/'native/ACTUAL_STAGE.private.json.gz').read_bytes();stage_model,stage=network(stage_raw)
assert protected(stage_model)==protected(model)
allowed=set(range(4128,4272))|set(range(4320,4323));changed=[i for i in range(4324) if old[8*i:8*i+8]!=stage[8*i:8*i+8]]
assert set(changed)==allowed
protected_old=b''.join(old[8*i:8*i+8] for i in range(4324) if i not in allowed)
assert len(protected_old)==4177*8 and protected_old==b''.join(stage[8*i:8*i+8] for i in range(4324) if i not in allowed)
non_network=lambda m:canonical({k:v for k,v in m.items() if k!='network'})
assert non_network(model)==non_network(stage_model)
calls=[dict(r) for r in db.execute('SELECT * FROM hia_owned_lease_calls_v1 ORDER BY CAST(started_ns AS INTEGER)')]
leases=[dict(r) for r in db.execute('SELECT * FROM hia_owned_leases_v1')];owners=[dict(r) for r in db.execute('SELECT * FROM hia_owned_lease_owners_v1')]
assert len(calls)==2 and len(leases)==1 and len(owners)==1 and owners[0]['state']=='closed' and leases[0]['state']=='released'
lease=json.loads(leases[0]['lease']);assert lease['generation']=='1'
outputs=[]
for index,row in enumerate(calls):
    assert row['state']=='complete' and row['owner']==owners[0]['owner'] and row['acquire_request_id']=='acquire/p641'
    request,result=json.loads(row['request']),json.loads(row['result']);label=('forward','inverse')[index]
    intent=journal(label+'.intent.json');assert request['arguments']==intent['arguments'] and request['function']==intent['function']
    assert result==journal(label+'.terminal.json') and result['values']==[0] and result['termination_confirmed'] is True
    assert result['generation']==lease['generation'] and result['artifact']==lease['artifact'] and request['lease']==lease
    patches,payload=[bytes.fromhex(v['bytes_hex']) for v in request['arguments']]
    magic,count,words=struct.unpack_from('<4sII',patches);assert (magic,count,words)==(b'P641',147,4324) and len(patches)==2952
    expected=bytearray(payload);previous=-1
    for j in range(count):
        coordinate,bits_before,bits_after=struct.unpack_from('<IQQ',patches,12+j*20)
        assert coordinate in allowed and coordinate>previous and struct.unpack_from('<Q',payload,coordinate*8)[0]==bits_before
        struct.pack_into('<Q',expected,coordinate*8,bits_after);previous=coordinate
    observed=[]
    for n,b in enumerate(result['buffers']):
        raw,meta=artifact(b['artifact'],'invocation-buffer')
        assert b['argument']==n and b['byte_length']==len(raw) and b['sha256']==pin(raw)['sha256'] and b['kind']==('readbuf' if n==0 else 'mutbuf')
        assert meta=={'argument':n,'artifact':lease['artifact'],'function':request['function'],'generation':'1','lease':lease['id'],'termination_confirmed':True}
        observed.append(raw)
    assert observed[0]==patches and observed[1]==bytes(expected)
    assert payload==(old if index==0 else outputs[0]) and observed[1]==(stage if index==0 else old)
    outputs.append(observed[1])
assert (ROOT/'native/ACTUAL_STAGE.f64le').read_bytes()==outputs[0]
assert (ROOT/'native/ACTUAL_INVERSE.f64le').read_bytes()==outputs[1]
assert (ROOT/'native/RESTORED.private.json.gz').read_bytes()==base
workload=json.loads((ROOT/'WORKLOAD.json').read_bytes());admission=json.loads((ROOT/'ADMISSION.json').read_bytes())
measurement=json.loads(artifact(admission['evaluation']['measurements'],'measurements')[0]);counts={'Core':0,'native':0}
for side in ('baseline','candidate'):
    for kind,entry in [('Core',measurement['reference_runs'][side]),('native',measurement['native_runs'][side]['normal'])]:
        report=entry['report'];assert entry['termination_confirmed'] is True and report['complete'] is True
        assert report['completed_cases']==18 and report['warmup']==0 and len(report['observations'])==18
        for expected,actual in zip(workload['cases'],report['observations']):
            for name in ('status','values','buffers'):assert actual[name]==expected['expected'][name]
            if kind=='native':assert actual['mismatch'] is False
            else:assert actual['ledger']['external_buffers'] if 'external_buffers' in actual['ledger'] else True
        counts[kind]+=18
assert counts=={'Core':36,'native':36}
done=journal('DONE.json');assert done['native_calls']==2 and done['actual_stage_used_as_inverse_input'] is True
assert done['before']==done['restored']==pin(base) and done['staged']==pin(stage_raw)
assert done['bridge']['protected_network_words']==pin(protected_old)
assert done['bridge']['non_network_fields']==pin(non_network(model)+b'\n')
for desc in p['sources'].values():assert pin(Path(desc['path']).read_bytes())=={k:desc[k] for k in ('bytes','sha256')}
db.close();assert pin(dbpath.read_bytes())==before_db
result={'passed':True,'new_Core_calls':0,'new_native_calls':0,'new_Actor_calls':0,'database_unchanged':True,'database':before_db,
        'artifact_rows_verified':len(artifacts),'original_owner_closed':True,'released_leases':1,'generation':'1','owned_complete_calls':2,
        'admission_calls':counts,'total_native_calls':38,'all18_Core_and_native_case_statuses_and_buffer_hashes_verified':True,
        'inverse_consumes_actual_forward_bytes':True,'original_network_restored':pin(old),'original_gzip_restored':pin(base),
        'protected4177_words_unchanged':pin(protected_old),'all_nonnetwork_fields_unchanged':pin(non_network(model)+b'\n'),
        'actual147_F64_words_changed':len(changed),'quality_claim':False,'audit_script':pin(Path(__file__).read_bytes())}
OUT.write_bytes(json.dumps(result,sort_keys=True,indent=2).encode()+b'\n');print(json.dumps(result,sort_keys=True))
