"""Read only the exact original private-input owner; emit allowlisted metadata.
Never opens credential files, binary inputs, upload acknowledgements or URLs.
"""
from pathlib import Path
import datetime
import hashlib
import json
import os
import re
import stat

EXPECTED=json.loads(r'''{"request_id":"hc-94a29ee612d669f3a9e1274a67ca4bdbdf327383-inputs","task_id":"wsp31-label-repair-kaggle-20261214-5177-v1","task_intent_sha256":"d875dca5da2e2cf0b8957a1a714d5c2f7db1e94b800a080808960d86e36ef184","manifest_sha256":"0c71649411dfc5dd559c49909e9bf6f1bc64860f05826796fe982b20674105f3","account_identity_sha256":"4fcb4f97b7d29803f8581df82e872f7673990776ba71a151fff8a0a6897c6325","dataset_ref":"alexqipku/hepta-input-36d6c00ec7e6d66edb816cb9","files":[{"name":"trained_raw__baseline.npz","bytes":1181417,"sha256":"3fd868a5c6cb366759f2f0dc1e64279f508585ad0a5f59b26c36958fc4f11a7b"},{"name":"trained_raw__selection.json","bytes":111561,"sha256":"c9b3c7335740bd0ebb04225ceaa2a95ef25c342daf875c2aa5746f951bb7dbc9"},{"name":"trained_anchored_folded__baseline.npz","bytes":1177444,"sha256":"99242d1911394e0116d07b5f091c4787b6eaf382fe2ee17b057a67b66ca3ce4c"},{"name":"trained_anchored_folded__selection.json","bytes":134493,"sha256":"986a00a3e230e8786ee87ba7d6036a6b3e364468527d8e22960e6820a4bff59c"}]}''')
ROOT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1")

def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(ok,message):
    if not ok:raise ValueError(message)
def read(path,limit):
    need(path.is_absolute() and path.resolve(strict=True)==path,'Noncanonical path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and
             before.st_nlink==1 and before.st_size<=limit,'Unsafe input metadata')
        body=stream.read(limit+1)
        after=os.fstat(stream.fileno())
    need(len(body)<=limit and all(getattr(before,k)==getattr(after,k) for k in
         ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')),'Metadata changed while reading')
    return body
def safe_error_details(value):
    if not isinstance(value,dict):return {}
    out={}
    for key in ('http_status','api_error_code'):
        if type(value.get(key)) is int and 0<=value[key]<=599:out[key]=value[key]
    for key in ('api_error_status','rpc_action'):
        if isinstance(value.get(key),str) and re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,127}',value[key]):
            out[key]=value[key]
    if type(value.get('remote_effect_unknown')) is bool:out['remote_effect_unknown']=value['remote_effect_unknown']
    return out

def main():
    os.umask(0o077)
    config=json.loads(read(Path('/home/qian-qi/.config/hepta-kaggle/accounts.json'),131072))
    state=Path(config['accounts']['qiqian']['batch_state_dir'])
    need(state.is_absolute() and state.resolve(strict=True)==state,'Configured account state differs')
    folder=state/'private-inputs/requests'/EXPECTED['request_id']
    path=folder/'request.json';raw=read(path,1048576);record=json.loads(raw)
    for key in ('request_id','task_id','task_intent_sha256','manifest_sha256','account_identity_sha256','dataset_ref'):
        need(record[key]==EXPECTED[key],'Original owner binding differs: '+key)
    public_files=[{k:row[k] for k in ('name','bytes','sha256')} for row in record['files']]
    need(public_files==EXPECTED['files'],'Original four member identities differ')
    allowed_states={'NOT_STARTED','STARTED','UNKNOWN','ACKNOWLEDGED'}
    need(record.get('create_state') in allowed_states,'Unexpected create state')
    files=[]
    for row in record['files']:
        need(row.get('start') in allowed_states,'Unexpected blob start state')
        need(type(row.get('acknowledged')) is int and 0<=row['acknowledged']<=row['bytes'],'Unexpected acknowledgement')
        files.append({**{k:row[k] for k in ('name','bytes','sha256','start','acknowledged')},
                      'complete':row.get('complete') is True})
    result={'schema':'wsp31-label-original-input-owner-metadata-v1',
            'observed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            **{key:EXPECTED[key] for key in ('request_id','task_id','task_intent_sha256','manifest_sha256','account_identity_sha256','dataset_ref')},
            'owner_record_path':str(path),'owner_record_bytes':len(raw),'owner_record_sha256':sha(raw),
            'state':record.get('state'),'create_state':record['create_state'],
            'remote_effect_unknown':record.get('remote_effect_unknown'),
            'absence_verified':record.get('absence_verified') is True,
            'event_count':record.get('event_count'),'files':files,
            'ack_stage_names':sorted(record.get('ack_sha256',{})),
            'dataset_id_recorded':record.get('dataset_id') is not None,
            'dataset_version_recorded':record.get('dataset_version') is not None,
            'binary_input_files_read':0,'credential_file_contents_read':0,
            'network_calls':0,'ledger_writes':0,'solver_calls':0,'model_calls':0,
            'source_sha256':sha(Path(__file__).read_bytes())}
    error=record.get('last_error')
    if isinstance(error,str) and re.fullmatch('[A-Z][A-Z0-9_]{0,127}',error):result['last_error']=error
    result['last_error_details']=safe_error_details(record.get('last_error_details'))
    result['owner_directory_entries']=sorted(p.name for p in folder.iterdir())
    events=[]
    for event_path in (folder/'events.jsonl',folder/'events.json'):
        if not event_path.exists():continue
        event_raw=read(event_path,1048576)
        values=[json.loads(line) for line in event_raw.splitlines() if line] if event_path.suffix=='.jsonl' else json.loads(event_raw)
        if isinstance(values,dict):values=[values]
        need(isinstance(values,list),'Unexpected event metadata')
        rows=[]
        for event in values:
            if not isinstance(event,dict):continue
            row={}
            for key in ('event','stage','action','error_code'):
                value=event.get(key)
                if isinstance(value,str) and re.fullmatch('[A-Za-z0-9_-]{1,128}',value):row[key]=value
            for key in ('at','timestamp'):
                value=event.get(key)
                if isinstance(value,str) and re.fullmatch('[0-9T:.+Z-]{1,64}',value):row[key]=value
            if type(event.get('seq')) is int:row['seq']=event['seq']
            rows.append(row)
        events.append({'name':event_path.name,'bytes':len(event_raw),'sha256':sha(event_raw),'events':rows})
    result['event_logs']=events
    result['all_original_blob_starts_not_started']=all(row['start']=='NOT_STARTED' for row in files)
    result['total_acknowledged_bytes']=sum(row['acknowledged'] for row in files)
    result['original_dataset_create_not_started']=record['create_state']=='NOT_STARTED'
    result['original_notebook_owner_directory_exists']=(state/'requests'/'hc-94a29ee612d669f3a9e1274a67ca4bdbdf327383').exists()
    need(read(path,1048576)==raw,'Original owner changed during metadata observation')
    result['owner_record_unchanged']=True
    with (ROOT/'ORIGINAL_INPUT_OWNER_METADATA.json').open('x') as stream:
        json.dump(result,stream,indent=2,sort_keys=True,allow_nan=False);stream.write('\n')
    print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
    return 0

if __name__=='__main__':raise SystemExit(main())
