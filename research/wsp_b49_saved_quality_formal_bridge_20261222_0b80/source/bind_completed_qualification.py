"""Bind retained small qualification records; never load a model or decode Q arrays."""
from pathlib import Path
import hashlib,json

ROOT=Path(__file__).resolve().parent
QUAL=ROOT/'slot_fault_qualification'

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2)+'\n').encode()
def put(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:f.write(raw)

paths={'protocol':QUAL/'PROTOCOL_FROZEN.json','result':QUAL/'downloaded_output/RESULT.json',
       'start':QUAL/'H_ORIGINAL_START.json','terminal':QUAL/'H_ORIGINAL_TERMINAL.json'}
raws={key:path.read_bytes() for key,path in paths.items()}
assert sum(map(len,raws.values()))<=65536
qualified=json.loads(raws['result']);assert qualified['passed'] is True
records=[]
for case in ('original_qp','exact_repair'):
    root=ROOT/'cases'/case
    before=(root/'PROTOCOL_DRAFT.json').read_bytes();p=json.loads(before)
    stage=json.loads((root/'STAGE_INPUT_INDEX_DRAFT.json').read_bytes())
    sources={row['path']:{key:row[key] for key in ('bytes','sha256')} for row in p['sources']}
    for name in ('common.py','slot_state.py'):
        assert qualified['shared_sources'][name]==sources[name]==pin((ROOT/'source'/name).read_bytes())
    refs={}
    for key,raw in raws.items():
        name='SLOT_QUALIFICATION_'+key.upper()+'.json'
        target=root/'metadata'/name;put(target,raw)
        refs[key]={'staged_name':name,**pin(raw)}
        item={'path':'inputs/'+name,**pin(raw)};p['inputs'].append(item)
        stage.append({**item,'source_local':str(target),'source_host':None,'source_remote':None,'preparation_read':True})
    p['slot_fault_qualification']=refs
    p['pending_qualification_binding']['must_fill_before_actual_protocol_freeze']=False
    p['pending_qualification_binding']['actual_total_four_bytes']=sum(map(len,raws.values()))
    p['pending_qualification_binding']['retained_job_id']='1a29ee28b56-d253-beee'
    assert p['execution_authorized'] is False and p['native_load_authorized'] is False
    assert len(p['inputs'])==34 and sum(row['bytes'] for row in p['inputs'])<=4*1024*1024
    after=encode(p);put(root/'PROTOCOL_COMPLETE_DRAFT.json',after)
    put(root/'STAGE_INPUT_INDEX_COMPLETE.json',encode(stage))
    records.append({'case':case,'original_draft':pin(before),'complete_draft':pin(after),
                    'input_files':len(p['inputs']),'input_bytes':sum(row['bytes'] for row in p['inputs']),
                    'changed_top_fields':['inputs','slot_fault_qualification','pending_qualification_binding'],
                    'sources_science_resources_unchanged':True,'case_execution_authorized':False})
put(ROOT/'QUALIFICATION_BINDING_RECEIPT.json',encode({'records':records,'qualification_refs':{k:pin(v) for k,v in raws.items()},
    'qualification_source_not_rerun':True,'scientific_payload_arrays_opened':0,'native_MCP_calls':0}))
print(json.dumps(records))
