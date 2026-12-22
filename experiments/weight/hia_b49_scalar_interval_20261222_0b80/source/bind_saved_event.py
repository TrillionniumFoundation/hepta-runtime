"""Unexecuted verifier for the completed B49 interval event metadata."""
import json

def need(ok,why):
    if not ok:raise ValueError(why)

def jb(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()

def jload(raw):
    def pairs(rows):
        answer={}
        for k,v in rows:
            need(k not in answer,'unique saved JSON keys');answer[k]=v
        return answer
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False,'finite saved JSON'))

def unwrap(value):
    if type(value) is dict and value.get('status')=='fulfilled':value=value['value']
    need(type(value) is dict and value.get('isError') is not True,'successful original receipt')
    if 'content' not in value:return value
    text=[x['text'] for x in value['content'] if x.get('type')=='text']
    need(len(text)==1,'one original JSON tool object');return jload(text[0].encode())

def bind(protocol,read):
    src=protocol['source_event']
    data={k:jload(read(src[k])) for k in ('h_terminal','protocol','result','terminal','manifest','aggregate')}
    need(type(data['h_terminal']) is list and len(data['h_terminal'])==2,'two original H observations')
    status,logs=map(unwrap,data['h_terminal'])
    need(status['job_id']==logs['job_id']==src['job_id'] and status['state']=='succeeded' and
         status['exit_code']==0 and status['output_complete'] is True and status['output_durable'] is True and
         status['terminal_publication_confirmed'] is True and not status['cancelled'] and not status['timed_out'],
         'exact original durable successful identity')
    channels={}
    for name in ('stdout','stderr'):
        item=logs[name];raw=bytes.fromhex(item['bytes_hex'])
        need(item['offset']==0 and item['eof'] is True and item['size']==item['next_offset']==len(raw) and
             status['log_bytes'][name]==dict(seen=len(raw),stored=len(raw)) and
             status['log_synced'][name] is True and status['log_truncated'][name] is False and
             status['log_errors'][name] is None,'entire synchronized original log channel')
        channels[name]=raw
    lines=[jload(line) for line in channels['stdout'].splitlines() if line]
    need(len(lines)==2 and lines[-1]['phase']=='terminal' and lines[-1]['complete'] is True and
         lines[-1]['resource_pass'] is True and lines[-1]['terminal']==src['terminal'] and
         lines[-1]['result']==src['result'],'original final log binds saved output')
    result,terminal,aggregate=data['result'],data['terminal'],data['aggregate']
    need(data['protocol']['event_key']==src['event_key'] and
         src['protocol']['sha256']==src['protocol_sha256'],'original frozen protocol identity')
    need(result['complete'] is True and result['event_key']==terminal['event_key']==src['event_key'] and
         result['protocol_sha256']==terminal['protocol_sha256']==src['protocol_sha256'] and
         terminal['analysis_complete'] is True and terminal['resource_pass_at_observation'] is True and
         terminal['manifest']==src['manifest'] and terminal['result']==src['result'] and
         result['complete_aggregate_artifact']==src['aggregate'],
         'same complete source result, protocol and aggregate')
    need(type(data['manifest']) is list and len(data['manifest'])<=351,'bounded original manifest')
    manifest={}
    for item in data['manifest']:
        need(type(item) is dict and item['name'] not in manifest and '/' not in item['name'],
             'unique flat original manifest')
        manifest[item['name']]=item
    def bound(ref):
        name=ref['path'].rsplit('/',1)[1]
        need(manifest.get(name)==dict(name=name,**ref),'exact original manifest membership')
    bound(src['result']);bound(src['aggregate'])
    need(aggregate['complete'] is True and aggregate['worlds']==177 and aggregate['states']==76984 and
         aggregate['teacher']=='filtered_direct_belief49' and len(aggregate['cases'])==177 and
         aggregate['counts']['support_traversals']==177 and aggregate['counts']['complete_axis_states']==76984,
         'complete fixed original supported-world analysis')
    need(aggregate['counts']['teacher_support_states']==protocol['expected_support_records']==1236 and
         aggregate['new_forward']==aggregate['new_LP']==aggregate['new_DP_or_PMF']==0,
         'one fixed completed supported record axis, no new producer')
    need(len(protocol['case_reports'])==177,'frozen complete report read allowlist')
    for i,summary in enumerate(aggregate['cases']):
        need(summary['ordinal']==i and summary['output']==protocol['case_reports'][i],
             'exact frozen ordered report source');bound(summary['output'])
    return aggregate
