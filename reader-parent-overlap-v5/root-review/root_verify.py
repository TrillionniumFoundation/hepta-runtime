import ast, hashlib, json, zipfile, zlib
from pathlib import Path

HERE=Path(__file__).resolve().parent
SRC=Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1')
BASE=SRC/'service-boundary-v4'
V5=SRC/'parent-overlap-v5'
AB=SRC/'parent-overlap-ab-v5'

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def inverse_check(before,after,edits):
    v=before.decode()
    for e in edits:
        assert v.count(e['before'])==1
        v=v.replace(e['before'],e['after'],1)
    assert v.encode()==after
    for e in reversed(edits):
        assert v.count(e['after'])==1
        v=v.replace(e['after'],e['before'],1)
    assert v.encode()==before

report={'schema':'runtime.v5.root-independent-review.v1','source_execution':False,
        'ab_permission_scope':'one complete original fixed-corpus serial/parallel diagnostic',
        'original900_qualified':False,'r9_owner_qualified':False,'production_activated':False}
helper_before=(BASE/'parallel_reader.py').read_bytes()
helper_after=(AB/'parallel_reader.py').read_bytes()
transform=json.loads((HERE/'v5-inverse').read_bytes())
assert pin(helper_before)==transform['before'] and pin(helper_after)==transform['after']
inverse_check(helper_before,helper_after,transform['edits'])
assert len(transform['edits'])==13
report['helper']={'before':pin(helper_before),'after':pin(helper_after),'inverse_edits':13}
ab_transform=json.loads((HERE/'v5-ab-inverse').read_bytes())
ab_reviews={}
for name,v in ab_transform['files'].items():
    old=(BASE/name).read_bytes();new=(AB/name).read_bytes()
    assert pin(old)==v['before'] and pin(new)==v['after']
    if 'edits' in v: inverse_check(old,new,v['edits'])
    else:
        assert name=='ab-manifest.json'
        old_j=json.loads(old);new_j=json.loads(new)
        changed={k for k in old_j.keys()|new_j.keys() if old_j.get(k)!=new_j.get(k)}
        assert changed=={'files','scope'}
        assert old_j['scope']=='same fixed corpus diagnostic only; explicit parent materialization closure; original collector900 remains cancelled'
        assert new_j['scope']=='same fixed corpus diagnostic only; serial admission then explicit parent22/readonly-reader overlap in the parallel arm; original collector900 remains cancelled'
        for fname,entry in new_j['files'].items():
            assert pin((AB/fname).read_bytes())==entry
        changed_files={k for k in old_j['files'].keys()|new_j['files'].keys() if old_j['files'].get(k)!=new_j['files'].get(k)}
        assert changed_files=={'parallel_reader.py','reader_profile.py','observe_ab.py'}
    ab_reviews[name]={'before':pin(old),'after':pin(new),'whole_inverse':True}
report['ab_files']=ab_reviews
plan_raw=(AB/'plan.json').read_bytes();assert plan_raw==(BASE/'plan.json').read_bytes()
plan=json.loads(plan_raw)['check_input_pins']
checker_raw=(AB/'frozen_compare.py').read_bytes();assert checker_raw==(BASE/'frozen_compare.py').read_bytes()
checker=next(n for n in ast.parse(checker_raw).body if isinstance(n,ast.FunctionDef) and n.name=='check_input_pins')
assert len(checker.body)==len(plan['statements'])==144
assert hashlib.sha256(ast.dump(checker,include_attributes=False).encode()).hexdigest()==plan['original_function_ast_sha256']
last_store={};edges=[];owners={}
for group,indexes in plan['groups'].items():
    assert indexes==sorted(indexes)
    for i in indexes:
        assert i not in owners; owners[i]=group
assert sorted(owners)==list(range(144))
for i,node in enumerate(checker.body):
    p=plan['statements'][i]
    assert hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest()==p['ast_sha256']
    loads=sorted({n.id for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load)})
    bound={n.id for n in ast.walk(node) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)}
    for nested in ast.walk(node):
        if isinstance(nested,ast.Import):
            bound.update(alias.asname or alias.name.split('.')[0] for alias in nested.names)
        elif isinstance(nested,ast.ImportFrom):
            bound.update(alias.asname or alias.name for alias in nested.names)
    stores=sorted(bound)
    assert loads==p['load_names'] and stores==p['store_names'] and owners[i]==p['owner']
    edges.extend({'consumer':i,'name':name,'producer':last_store[name]} for name in loads if name in last_store and name not in bound)
    for name in stores: last_store[name]=i
assert edges==plan['dependencies'] and len(edges)==51
assert all(e['producer']<e['consumer'] and owners[e['producer']]==owners[e['consumer']] for e in edges)
report['complete_original_plan']={'pin':pin(plan_raw),'checker':pin(checker_raw),'statements':144,'independently_derived_edges':edges,
                                  'groups':plan['groups'],'all_original_dependency_orders_preserved':True,
                                  'whole_cross_group_event_order_preserved':False}
owner=(AB/'prepare.py').read_bytes();assert owner==(BASE/'prepare.py').read_bytes()
owner_class=next(n for n in ast.parse(owner).body if isinstance(n,ast.ClassDef) and n.name=='Owner')
methods=[n for n in owner_class.body if isinstance(n,ast.FunctionDef)]
assert len(methods)==8
report['owner']={'whole_file':pin(owner),'methods':{n.name:pin(ast.get_source_segment(owner.decode(),n).encode()) for n in methods}}
for name in ('test_parallel_reader.py','test_reader_profile.py'):
    assert (AB/name).read_bytes()==(BASE/name).read_bytes()
report['old52_tests_unchanged']=True
boundary=json.loads((V5/'retained-boundary-controls-v2/report.json').read_bytes())
assert boundary['status']=='PASS_SOURCE_CONTROLS_ONLY' and boundary['returncode']==0
assert boundary['source_before']==boundary['source_after']
assert len(boundary['actual_pass_methods'])==6
all_zip={}
for name,v in boundary['retained_failure_controls'].items():
    path=V5/'retained-boundary-controls-v2'/name/'raw-control.zip'
    raw=path.read_bytes();assert pin(raw)==v['raw_archive']
    assert v['remaining_actual_direct_children']==[]
    members={};owners_raw=[]
    with zipfile.ZipFile(path) as z:
        names=z.namelist();assert len(names)==len(set(names))
        for n in names:
            data=z.read(n);info=z.getinfo(n)
            assert not info.is_dir()
            entry={'crc32':zlib.crc32(data)&0xffffffff,'pin':pin(data)}
            assert entry==v['complete_zip_members'][n]
            assert entry['pin']==v['original_owned_files'][n]['pin']
            members[n]=entry
            if n.endswith('/owner.json') or n=='owner.json':
                actual=json.loads(data);cleanup=actual['cleanup']
                assert actual['status']=='HOLD' and cleanup['complete'] and cleanup['observed_echild']
                assert cleanup['errors']==cleanup['remaining_children']==[] and cleanup['elapsed_seconds']<3
                assert actual['owner_binding']['source']==pin(owner) and actual['owner_binding']['all_method_code_equal']
                assert set(actual['direct_children'].values())=={int(p) for p in actual['exit_codes']}
                owners_raw.append({'path':n,'pin':pin(data),'error':actual['error'],
                                   'cleanup':cleanup,'direct_children':actual['direct_children'],'exit_codes':actual['exit_codes']})
    assert set(members)==set(v['complete_zip_members'])==set(v['original_owned_files'])
    all_zip[name]={'raw':pin(raw),'members':members,'actual_owners':owners_raw,
                   'remaining_actual_direct_children':v['remaining_actual_direct_children']}
assert len(all_zip)==6
report['retained_boundary_zip_full_read']=all_zip
for where,count in [(V5/'source-controls-v5',68),(AB/'source-controls-final-v1',71)]:
    result=json.loads((where/'report.json').read_bytes())
    assert result['status']=='PASS_SOURCE_CONTROLS_ONLY' and result['returncode']==0
    assert result['source_before']==result['source_after'] and len(result['actual_pass_methods'])==count
    assert result['elapsed_seconds']<result['budget_seconds']==60
report['recorded_source_controls']=[68,71]
api=json.loads((HERE/'api-original.json').read_text())
commit=json.loads(api[0]['value']['structuredContent']['content']);comparison=json.loads(api[1]['value']['structuredContent']['content'])
assert commit['sha']=='1227a815d28b1d1cd82e73f4718567d8ac1f96d1'
assert commit['tree']['sha']=='c4da5b0739a0400ee70bba782da15995bd8e2dca'
assert [p['sha'] for p in commit['parents']]==['2ed60e86a4b3c8c3808422c76d9bcfd10cfede7f']
assert len(comparison['files'])==9
for row in comparison['files']:
    name='reader_ab_workflow.yml' if row['filename'].startswith('.github/workflows/') else Path(row['filename']).name
    assert pin((AB/name).read_bytes())['git_blob']==row['sha']
assert sum(x['status']=='modified' for x in comparison['files'])==7
assert sum(x['status']=='added' for x in comparison['files'])==2
assert api[2]['value']['isError'] and '404' in api[2]['value']['content'][0]['text']
report['fresh_candidate']={'commit':commit['sha'],'tree':commit['tree']['sha'],'parent':commit['parents'][0]['sha'],
                           'files':[{k:x[k] for k in ('filename','sha','status')} for x in comparison['files']],
                           'target_ref_observation':'404 before publication'}
report['source_review_conclusion']='ACCEPT_EXACT_CANDIDATE_FOR_ONE_FULL_FIXED_CORPUS_AB'
report['limitations']=['Retained controls are finite source controls; full corpus has not yet run.',
                      'Input guards detect and refuse observed mutation; no atomic external swap prevention claim.',
                      'No source/read/result omission, no original900 deadline or R9 qualification transfer.']
raw=(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
(HERE/'root-review.json').write_bytes(raw)
print(json.dumps({'root_review':pin(raw),'files':9,'edits':13,'statements':144,'edges':51,
                  'full_zip_count':6,'full_zip_member_count':sum(len(v['members']) for v in all_zip.values()),
                  'conclusion':report['source_review_conclusion']}))
