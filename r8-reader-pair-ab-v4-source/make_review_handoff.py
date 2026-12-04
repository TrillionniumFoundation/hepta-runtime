"""Record complete reversible source changes and actual bounded controls."""
import ast
import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
def edits(before,after):
    left,right=before.splitlines(keepends=True),after.splitlines(keepends=True)
    rows=[]
    for tag,i,j,a,b in difflib.SequenceMatcher(None,left,right,autojunk=False).get_opcodes():
        if tag!='equal': rows.append({'before_start_line':i,'before_end_line':j,'after_start_line':a,'after_end_line':b,
                                     'before':''.join(left[i:j]),'after':''.join(right[a:b])})
    generated=list(left)
    for r in reversed(rows):generated[r['before_start_line']:r['before_end_line']]=r['after'].splitlines(keepends=True)
    assert ''.join(generated)==after
    inverse=list(right)
    for r in reversed(rows):inverse[r['after_start_line']:r['after_end_line']]=r['before'].splitlines(keepends=True)
    assert ''.join(inverse)==before
    return rows

changed=['parallel_reader.py','test_parallel_reader.py','run_controls_all.py','ab-manifest.json','reader_ab_workflow.yml']
rows=[];patch=[]
for name in changed:
    a,b=(OLD/name).read_bytes(),(ROOT/name).read_bytes()
    assert a!=b
    record={'path':name,'before':pin(a),'after':pin(b),'before_text':a.decode(),'after_text':b.decode(),
            'exact_line_edits':edits(a.decode(),b.decode()),'full_forward_inverse_equal':True}
    rows.append(record)
    patch.extend(difflib.unified_diff(a.decode().splitlines(keepends=True),b.decode().splitlines(keepends=True),
                                    fromfile='v3/'+name,tofile='v4/'+name))
(ROOT/'candidate.patch').write_text(''.join(patch))

old_plan=(OLD/'plan.json').read_bytes();new_plan=(ROOT/'plan.json').read_bytes()
inverse=json.loads(new_plan);service=inverse.pop('service_constructor_successor')
inverse['schema']=service['previous_schema'];inverse['check_input_pins']['groups']=service['previous_groups']
for i in service['complete_connected_closure']:inverse['check_input_pins']['statements'][i]['owner']='readers_b'
assert encoded(inverse)==old_plan
old_original=(OLD/'plan-original-v1.json').read_bytes()
provenance=inverse.pop('partition_successor');inverse['schema']=provenance['original_schema']
inverse['elapsed_seconds']=provenance['original_author_elapsed_seconds']
inverse['check_input_pins']['groups']=provenance['original_groups']
for i in provenance['complete_connected_closure']:inverse['check_input_pins']['statements'][i]['owner']='readers_a'
assert encoded(inverse)==old_original

def methods(raw):
    text=raw.decode();tree=ast.parse(raw)
    return {cls.name+'.'+n.name:ast.get_source_segment(text,n) for cls in tree.body if isinstance(cls,ast.ClassDef)
            for n in cls.body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')}
a=methods((OLD/'test_parallel_reader.py').read_bytes());b=methods((ROOT/'test_parallel_reader.py').read_bytes())
changed_methods=[k for k in a if a[k]!=b.get(k)]
assert changed_methods==['OriginalSourceControls.test_complete_plan_inverse_preserves_all_144_asts_and_51_edges']
assert (ROOT/'test_reader_profile.py').read_bytes()==(OLD/'test_reader_profile.py').read_bytes()
def member(raw, cls, name):
    text=raw.decode();node=next(n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name==cls)
    if name is None:return ast.get_source_segment(text,node)
    node=next(n for n in node.body if isinstance(n,ast.FunctionDef) and n.name==name)
    return ast.get_source_segment(text,node)
assert member((ROOT/'parallel_reader.py').read_bytes(),'ReadOnlyCalls',None)==member((OLD/'parallel_reader.py').read_bytes(),'ReadOnlyCalls',None)

evidence=ROOT/'controls-v9-service-constructors'
control_raw=(evidence/'report.json').read_bytes();control=json.loads(control_raw)
assert control['status']=='PASS_SOURCE_CONTROLS_ONLY' and control['returncode']==0
assert len(control['expected_test_methods'])==len(control['actual_pass_methods'])==52
assert control['expected_test_methods']==control['actual_pass_methods']
assert control['source_before']==control['source_after'] and len(control['source_before'])==22
assert control['budget_seconds']==60 and control['cleanup_seconds']==3
assert control['elapsed_seconds']<60 and not control.get('timed_out')
for name in ('stdout','stderr'):
    raw=(evidence/name).read_bytes()
    assert len(raw)==control[name]['bytes'] and hashlib.sha256(raw).hexdigest()==control[name]['sha256']
    assert raw.decode()==control[name]['text']
assert control['stdout']['bytes']==0 and '\nOK\n' in control['stderr']['text']

new_files=['derive_plan_v3.py','plan-parent-materialization-v2.json','frozen_hia_native_build.py',
           'frozen_hia_native_service_pipeline.py','frozen_hia_native_directory_service_build.py',
           'frozen_hia_native_workdir_service_build.py']
unchanged=['prepare.py','frozen_compare.py','frozen_qualifier.py','frozen_pipeline.py','dispatcher.py',
           'frozen_rust_pipeline.py','reader_profile.py','observe_ab.py','test_reader_profile.py','all_tests.py',
           'plan-original-v1.json','derive_plan_v2.py','frozen_batch_recipe.py','phase_probe.py','restore_probe.py']
unchanged_pins={}
for name in unchanged:
    raw=(ROOT/name).read_bytes();assert raw==(OLD/name).read_bytes();unchanged_pins[name]=pin(raw)

handoff={'schema':'runtime.r8-reader-service-parent-boundary-v4.review.v1',
         'status':'SOURCE_CONTROLS_PASS_FIXED_CORPUS_AB_NOT_RUN',
         'repository_full_name':'TrillionniumFoundation/hepta-runtime',
         'candidate_parent':'39effd0fd8b58ecf5f84ab4e13d95fd79d1ab266',
         'original_v3_run':47281199964,'original_v3_job':144866945938,
         'original_v3_data_head':'915e12fce5a0d6aec3330a8830db17eea2d87a89',
         'original_v3_custody_index':'b4c407ec94a72ef8e8081157a6b9496d505726e5',
         'original_v3_first_error':'6edae22381e7d23d6343c41fbc9ed40b8776ace0',
         'original900_qualified':False,'R9_owner_qualified':False,'parallel_performance_qualified':False,
         'changes':rows,'plan':{'before':pin(old_plan),'after':pin(new_plan),'original_v1':pin(old_original),
                               'full_two_layer_inverse_equal':True,'service_successor':service,
                               'all_144_statement_asts_unchanged':True,'all_51_dependencies_unchanged':True,
                               'only_new_parent_indices':[119,120,134]},
         'new_files':{n:pin((ROOT/n).read_bytes()) for n in new_files},
         'unchanged_files':unchanged_pins,
         'unchanged_worker_write_audit_complete_body':True,
         'unchanged_original_test_methods':49,
         'adapted_original_method':{'name':changed_methods[0],'before':a[changed_methods[0]],'after':b[changed_methods[0]],
                                   'scope':'two-layer whole-plan inverse and exact new group cardinalities; all original assertions retained'},
         'new_test_methods':sorted(set(b)-set(a)),
         'actual_source_controls':{'pin':pin(control_raw),'raw':control_raw.decode(),
                                  'tests':52,'input_count':22,'before_after_8_field_identity_and_bytes_equal':True},
         'actual_source_control_streams':{n:pin((evidence/n).read_bytes()) for n in ('stdout','stderr')},
         'source_author_report':pin((ROOT/'plan-v3-author/report.json').read_bytes()),
         'write_path_review':{'pin':pin((ROOT/'write-path-review.json').read_bytes()),
                              'raw':(ROOT/'write-path-review.json').read_text()},
         'static_audit':pin((OLD/'service-transitive-audit-v4.json').read_bytes()),
         'static_audit_author':pin((OLD/'audit_service_transitive_v4.py').read_bytes()),
         'budgets':{'fixed_corpus_serial':600,'fixed_corpus_parallel':600,'single_shared_cleanup':3,
                    'per_result_bytes':64*1024*1024,'all_result_bytes':128*1024*1024,
                    'original_collector_wholejob':900,'workflow_minutes':45},
         'limits':['all worker writes remain refused except the unchanged V3 observed anonymous-IPC descriptor boundary',
                   'statement total event ordering changes; no original dependency is removed',
                   'tiny original constructor controls stop explicitly before bootstrap and do not qualify native builders',
                   'static alias audit is not a complete dynamic Python proof or OS sandbox',
                   'no candidate AB or original900 rerun before root review']}
raw=(json.dumps(handoff,indent=2,sort_keys=True,ensure_ascii=True)+'\n').encode()
(ROOT/'handoff.json').write_bytes(raw)
inputs=[]
for name in [*changed,'plan.json',*new_files,'candidate.patch','write-path-review.json','handoff.json',
             'plan-v3-author/report.json','controls-v9-service-constructors/report.json',
             'controls-v9-service-constructors/stdout','controls-v9-service-constructors/stderr','make_review_handoff.py']:
    path=ROOT/name;inputs.append({'path':str(path),'name':name,'pin':pin(path.read_bytes())})
for name in ['audit_service_transitive_v4.py','service-transitive-audit-v4.json']:
    path=OLD/name;inputs.append({'path':str(path),'name':name,'pin':pin(path.read_bytes())})
(ROOT/'upload-inputs.json').write_text(json.dumps(inputs,sort_keys=True,indent=2)+'\n')
print(json.dumps({'handoff':pin(raw),'source_controls':pin(control_raw),'items':len(inputs),
                  'changed_methods':changed_methods,'new_methods':sorted(set(b)-set(a)),
                  'plan':pin(new_plan)}))
