import gzip,hashlib,json,time,zipfile,zlib
from pathlib import Path

BASE=Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1')
ROOT=Path(__file__).resolve().parent
ARCHIVE=BASE/'actual-ab-v5/original.zip'
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
start=time.monotonic();h=hashlib.sha256();n=0
with ARCHIVE.open('rb') as stream:
    for block in iter(lambda:stream.read(1<<20),b''):n+=len(block);h.update(block)
assert n==57483779 and h.hexdigest()=='3279710d821518576be704de597d553251c401fb707752a3ac25371cdbcbc6bb'
report={'schema':'runtime.r8.v5.root-independent-actual-readback.v1',
        'archive':{'bytes':n,'sha256':h.hexdigest()},'members':[],'arms':{},
        'original900_qualified':False,'current_f23_qualified':False,'r9_qualified':False}
plan_raw=(BASE/'parent-overlap-ab-v5/plan.json').read_bytes()
assert pin(plan_raw)['git_blob']=='fe70609007ce198d24ba023a87e72f9f96fb04d8'
groups=json.loads(plan_raw)['check_input_pins']['groups'];raw_checks={}
with zipfile.ZipFile(ARCHIVE) as z:
    names=z.namelist();assert len(names)==len(set(names))==47
    for member in z.infolist():
        data=z.read(member);assert len(data)==member.file_size and zlib.crc32(data)&0xffffffff==member.CRC
        report['members'].append({'path':member.filename,'crc32':member.CRC,**pin(data)})
    controls=json.loads(z.read(next(n for n in names if n.endswith('/controls-ci/report.json'))))
    assert controls['actual_pass_methods']==controls['expected_test_methods'] and len(controls['actual_pass_methods'])==71
    assert controls['source_before']==controls['source_after'] and len(controls['source_before'])==24 and controls['returncode']==0
    for arm in ('serial','parallel'):
        prefix='_temp/hia-r8-reader-'+arm+'/'
        profile=json.loads(z.read(prefix+'profile.json'));owner=json.loads(z.read(prefix+'reader-execution/owner.json'))
        assert profile['status']=='COMPLETE_FIXED_CORPUS_READER_ARM' and profile['selected_entry_returncode']==0
        assert profile['diagnostic_seconds']==600 and profile['cleanup_seconds']==3 and profile['original_collector_qualified'] is False
        assert owner['status']=='COMPLETE_ORIGINAL_READER_STATEMENTS' and owner['owner_binding']['all_method_code_equal']
        assert owner['owner_binding']['source']['git_blob']=='921f73913d8682f033e16c64faf5b6943b3b0c65'
        cleanup=owner['cleanup'];assert cleanup['complete'] and cleanup['observed_echild']
        assert cleanup['errors']==cleanup['remaining_children']==[] and 0<=cleanup['elapsed_seconds']<3
        assert owner['exit_codes'] and all(v==0 for v in owner['exit_codes'].values())
        values={};statements=[];stream_details=[]
        for group in owner['complete_results']:
            expected=sorted(groups['readers_a']+groups['readers_b']) if group=='readers_serial' else groups[group]
            gp=prefix+'reader-execution/'+group+'/'
            terminal_raw=z.read(gp+'terminal.json');stream_raw=z.read(gp+'readers.jsonl');terminal=json.loads(terminal_raw)
            assert pin(terminal_raw)==owner['complete_results'][group]['terminal']
            assert pin(stream_raw)==owner['complete_results'][group]['readers']==terminal['results']
            assert terminal['completed_statements']==terminal['entered_statements']==expected
            stream=[json.loads(line) for line in stream_raw.splitlines()]
            assert [r['index'] for r in stream if r['event']=='statement_begin']==expected
            assert [r['index'] for r in stream if r['event']=='statement_complete']==expected
            assert not any(r['event']=='reader_error' for r in stream)
            begins=[(r['id'],r['occurrence']) for r in stream if r['event']=='reader_begin']
            ends=[r for r in stream if r['event']=='reader_result']
            assert len(begins)==len(set(begins))==len(ends)==terminal['completed_reader_results']
            assert set(begins)=={(r['id'],r['occurrence']) for r in ends}
            for row in ends:
                key=row['id']+':'+str(row['occurrence']);assert key not in values;values[key]=row['value']
            statements+=expected
            stream_details.append({'group':group,'stream':pin(stream_raw),'terminal':pin(terminal_raw),'statements':len(expected),'returns':len(ends)})
        assert sorted(statements)==list(range(144)) and len(statements)==144 and len(values)==84
        reconstructed=canonical({'source':owner['source'],'plan':owner['plan'],'input_report':owner['input_report'],
                                 'completed_statements':sorted(statements),'complete_reader_values':values})
        actual=gzip.decompress(z.read(prefix+'complete-semantic-values.json.gz'))
        assert reconstructed==actual and pin(actual)==profile['complete_semantic_values']
        if 'values' in raw_checks:assert raw_checks['values']==actual
        else:raw_checks['values']=actual
        snapshot_pins={}
        for name in ('complete-before.json','complete-after.json','original-native-report.json','original-native.json'):
            actual=gzip.decompress(z.read(prefix+name+'.gz'))
            key='snapshot' if name.startswith('complete-') else name
            if key in raw_checks:assert raw_checks[key]==actual
            else:raw_checks[key]=actual
            snapshot_pins[name]=pin(actual)
        children=[]
        for group,identity in owner['children'].items():
            terminal=json.loads(z.read(prefix+'reader-execution/'+group+'/terminal.json'))
            assert terminal['identity']==identity and identity['parent_pid']==owner['identity']['pid']
            assert identity['pid']==identity['group']==identity['session'] and identity['start_ticks']>0
            a=[x for x in owner['events'] if x['kind']=='reader_fork_admitted' and x['pid']==identity['pid']]
            b=[x for x in owner['events'] if x['kind']=='reaped' and x['pid']==identity['pid']]
            assert len(a)==len(b)==1 and b[0]['returncode']==0 and a[0]['at_ns']<b[0]['at_ns']
            children.append({'group':group,'identity':identity,'admitted_ns':a[0]['at_ns'],'reaped_ns':b[0]['at_ns']})
        materialization=None
        if arm=='parallel':
            assert profile['parent_materialization_overlap'] is True
            assert owner['materialization_inputs']['complete_before'] and owner['materialization_inputs']['complete_after']
            a=[x for x in owner['events'] if x['kind']=='parent_materialization_started']
            b=[x for x in owner['events'] if x['kind']=='parent_materialization_finished']
            assert len(a)==len(b)==1 and b[0]['complete']
            assert max(c['admitted_ns'] for c in children)<=a[0]['at_ns']<b[0]['at_ns']<=min(c['reaped_ns'] for c in children)
            materialization={'seconds':(b[0]['at_ns']-a[0]['at_ns'])/1e9,'events':[a[0],b[0]],'cpu_overlap_claimed':False}
        report['arms'][arm]={'entry_seconds':profile['entry_seconds'],'outer_seconds':profile['elapsed_before_save'],
                             'groups':stream_details,'children':children,'cleanup':cleanup,'materialization':materialization,'full_pins':snapshot_pins}
report['semantic_values']=pin(raw_checks['values']);report['all_four_snapshots_byte_equal']=True
report['decoded_bytes']=sum(m['bytes'] for m in report['members']);assert report['decoded_bytes']==93326720
report['entry_seconds_saved']=report['arms']['serial']['entry_seconds']-report['arms']['parallel']['entry_seconds']
report['observed_single_fixed_serial_then_parallel_sample']=True
report['causal_generalization_claimed']=False
report['elapsed_seconds']=time.monotonic()-start
report['conclusion']='FULL_FIXED_CORPUS_AB_CONFIRMED_NO_900_OR_F23_OR_R9_TRANSFER'
out=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();(ROOT/'root-actual-v5.json').write_bytes(out)
print(json.dumps({'report':pin(out),'members':47,'decoded_bytes':report['decoded_bytes'],'seconds':report['elapsed_seconds'],
                  'serial_entry':report['arms']['serial']['entry_seconds'],'parallel_entry':report['arms']['parallel']['entry_seconds'],
                  'saved':report['entry_seconds_saved'],'full_values':report['semantic_values']}))
