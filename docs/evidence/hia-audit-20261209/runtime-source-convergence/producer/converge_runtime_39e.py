"""Compose the actual provider head with frozen input recovery and FD sources."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import subprocess
import types

ROOT = Path('<audit-workspace>/runtime-convergence-39e-rtp/hia')
EVIDENCE = Path('<audit-workspace>/audit-evidence/runtime/convergence-39e')
AUDIT = EVIDENCE.parent
PARENT = '39e1f996e666b732466a0f33ccd184ec3e6d5bf4'
BASE = 'a7b23862c0ba25b399dc89c9a03e70f127215eba'
RECOVERY = '9a042852ff48fb647700f5f722293edf68d71ef2'
FROZEN = '54c3250a13b4cf8a9ad796aa12c671faca174844'
HERE = 'authoring/main_runtime_composition/'
SELF = 'scripts/hia_native_public_source.py'
MAP = '.github/scripts/hia_runtime_public_source_relation.json'
BINDING = 'native/runtime_mcp_sources.json'
RELATION = 'authoring/source_capture_20261209/RELATION.json'
PROVIDER_RELATION = 'authoring/source_capture_20261209/PROVIDER_RELATION.json'
PROVIDER = 'authoring/ssh_master_async/current_compiler_provider.py'
TESTS = 'tests/test_hia_source_capture.py'
DOCS = 'docs/hia-source-capture-20261209.md'
CORE = (HERE+'read_relation.py', HERE+'compose.py', HERE+'rust_inputs.json', HERE+'ADMISSION_PROGRAMS.json',
        'authoring/public_observation_composition/author_configuration.py',
        'native/public_observation_config_validation_composition.json')
COMPOSITION = CORE[-1]
SELECTION = ('native/current_hia_compiler_7dffa867.json',
             'authoring/ssh_master_async/qualify_postfork_7dffa867.py',
             'authoring/ssh_master_async/read_postfork_7dffa867.py',
             'authoring/ssh_master_async/test_7dffa867_compiler_provider.py')


def git(*args, data=None):
    return subprocess.check_output(['git','-C',str(ROOT.parent),*args],input=data)


def original(name, ref=PARENT):
    return git('show',ref+':hia/'+name)


def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def pin(raw):
    return {**identity(raw),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}


def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def load(path,name):
    value=types.ModuleType(name);value.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),value.__dict__)
    return value


def exact_changes(before,after):
    left,right=before.decode().splitlines(keepends=True),after.decode().splitlines(keepends=True)
    for context in (2,4,8,16,max(len(left),len(right))):
        changes=[{'before':''.join(left[group[0][1]:group[-1][2]]),
                  'after':''.join(right[group[0][3]:group[-1][4]]),'count':1}
                 for group in difflib.SequenceMatcher(a=left,b=right,autojunk=False).get_grouped_opcodes(context)]
        text=before.decode()
        try:
            for row in changes:
                assert row['before'] and row['after'] and text.count(row['before'])==1
                text=text.replace(row['before'],row['after'],1)
            assert text.encode()==after
            for row in reversed(changes):
                assert text.count(row['after'])==1
                text=text.replace(row['after'],row['before'],1)
            assert text.encode()==before
            return changes
        except AssertionError:continue
    raise AssertionError('complete inverse could not be retained')


def methods(raw):
    text=raw.decode().splitlines(keepends=True)
    return {(group.name,node.name):''.join(text[node.lineno-1:node.end_lineno])
            for group in ast.parse(raw).body if isinstance(group,ast.ClassDef)
            for node in group.body if isinstance(node,ast.FunctionDef) and node.name.startswith('test_')}


def write(name,raw):
    path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o644)


assert git('rev-parse','HEAD').decode().strip()==PARENT
EVIDENCE.mkdir(exist_ok=True)
recovered=json.loads((AUDIT/'archive-controls-inputs/RESTORED_INPUTS.json').read_bytes())
tree={}
for row in git('ls-tree','-rz',RECOVERY).split(b'\0'):
    if row:
        prefix,name=row.split(b'\t',1);mode,kind,oid=prefix.decode().split();tree[name.decode()]=(mode,kind,oid)
restored=[]
for row in recovered['new_files']:
    name=row['path'];mode,kind,oid=tree[name];assert kind=='blob'
    raw=git('cat-file','blob',oid);assert pin(raw)['git_blob']==oid
    path=ROOT.parent/name
    if path.exists():assert path.read_bytes()==raw and (path.stat().st_mode&0o777)==(int(mode,8)&0o777)
    else:
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as output:output.write(raw)
        path.chmod(int(mode,8)&0o777)
    restored.append({'path':name,'mode':mode,**pin(raw),
                     'source_commit':RECOVERY,'original_donor_commit':row['donor_commit'],
                     'original_donor_path':row['donor_path'],'exact_donor_blob':oid==row['git_blob']})
assert len(restored)==239 and sum(row['exact_donor_blob'] for row in restored)==238
for name in CORE:
    assert original(name)==original(name,RECOVERY),name
    write(name,original(name,FROZEN))
write(SELF,original(SELF,FROZEN))
current_tests=original(TESTS)
frozen_tests=original(TESTS,FROZEN)
key=('SourceCaptureTests','test_source_regeneration_preserves_the_complete_prior_domain')
old_method=methods(frozen_tests)[key];new_method=methods(current_tests)[key]
assert frozen_tests.decode().count(old_method)==1
merged=frozen_tests.decode().replace(old_method,new_method,1)
anchor='\n\nif __name__ == "__main__":\n'
assert merged.count(anchor)==1
merged=merged.replace(anchor,(AUDIT/'converged_provider_capture_controls.txt').read_text()+anchor,1)
write(TESTS,merged.encode())
for key,value in methods(current_tests).items():assert methods(merged.encode())[key]==value,key
for key,value in methods(frozen_tests).items():
    if key!=('SourceCaptureTests','test_source_regeneration_preserves_the_complete_prior_domain'):
        assert methods(merged.encode())[key]==value,key
base_docs=original(DOCS,BASE)
parent_docs=original(DOCS)
frozen_docs=original(DOCS,FROZEN)
assert parent_docs.startswith(base_docs) and frozen_docs.startswith(base_docs)
docs=parent_docs+frozen_docs[len(base_docs):]+b'''

## Convergence with the separate compiler campaigns

The complete source based on `39e1f996e666b732466a0f33ccd184ec3e6d5bf4`
retains its two compiler selections, all four new 7d source records, original
qualification programs, image and report pins, 53 plus 9 cases, and original
300-second aggregate native limit. Its public source domain remains 2,617.
The 239 restored archive-control inputs are separate physical source inputs;
they do not replace either compiler campaign or acquire native qualification.

The main capture changes are composed before the provider's existing source
inverse. Every one of the six changed main-source members is physically read,
bound, reversed and replayed to its complete previous source. The derived
catalog composition identity must match the current actual composition before
it is restored to that same checked preimage. The exact original 2,609-member
and 2,594-member binding hashes remain the final gates; they are not replaced
with hashes from the new source. All 39e provider and campaign controls remain,
including its complete first source-domain control. The separate preflight and
main-capture controls are appended. No earlier assertion, deadline or native
result qualifies the combined source without its own original gates.
'''
write(DOCS,docs)
correction=json.loads(original(RELATION,FROZEN))
parent_correction=json.loads(original(RELATION))
correction['source_graph_preservation']=parent_correction['source_graph_preservation']
correction['parallel_source_convergence']={
    'parent_commit':PARENT,'common_ancestor':BASE,'frozen_recovery_commit':RECOVERY,
    'frozen_main_capture_source_tree':FROZEN,'source_domain':2617,
    'provider_original_2609_and_2594_binding_pins_unchanged':True,
    'both_compiler_campaigns_and_four_selection_sources_retained':True,
    'original_native_cases_and_300_second_limit_unchanged':True,
    'current_product_qualified':False,'historical_qualification_transferred':False}
write(RELATION,encoded(correction))
provider=original(PROVIDER).decode()
line=next(line for line in provider.splitlines(keepends=True) if line.startswith('CAPTURE_RELATION_PIN = '))
provider=provider.replace(line,'CAPTURE_RELATION_PIN = '+repr(identity(encoded(correction)))+'\n',1)
anchor="PROVIDER_REPLACEMENTS = (SELF, HERE + '/test_current_compiler_provider.py',\n"
assert provider.count(anchor)==1
provider=provider.replace(anchor,'MAIN_CAPTURE_MEMBERS = '+repr(CORE)+'\n'+anchor,1)
anchor='def capture_binding_predecessor(raw):\n'
added='''def main_source_predecessor(name, raw):
    correction = source_capture_relation()['main_source_capture']
    require(set(correction['files']) == set(MAIN_CAPTURE_MEMBERS)
            and correction['current_product_qualified'] is False
            and correction['historical_qualification_transferred'] is False,
            'complete main capture source domain or qualification differs')
    require(name in MAIN_CAPTURE_MEMBERS, 'unknown main capture predecessor')
    row = correction['files'][name]
    def complete(body):
        return {**pin(body), 'git_blob': sha1(
            b'blob ' + str(len(body)).encode() + b'\\0' + body).hexdigest()}
    require(complete(raw) == row['current'], 'complete current main capture source differs')
    selected = {**row, 'prior': {key: row['prior'][key] for key in ('bytes', 'sha256')},
                'current': {key: row['current'][key] for key in ('bytes', 'sha256')}}
    previous = exact_inverse(raw, selected)
    require(complete(previous) == row['prior'], 'complete prior main capture Git source differs')
    return previous


'''
assert provider.count(anchor)==1;provider=provider.replace(anchor,added+anchor,1)
before="    names.update((CAPTURE_MAP, CAPTURE_OWNER, CAPTURE_HELPER))\n"
assert provider.count(before)==1;provider=provider.replace(before,before+'    names.update(MAIN_CAPTURE_MEMBERS)\n',1)
before="    helper = json.loads(physical_sources[CAPTURE_HELPER], object_pairs_hook=unique)\n"
assert provider.count(before)==1
provider=provider.replace(before,"    previous_sources.update({name: main_source_predecessor(name, physical_sources[name])\n                             for name in MAIN_CAPTURE_MEMBERS})\n"+before,1)
before="    for name in (*correction['files'], CAPTURE_HELPER):\n"
assert provider.count(before)==1
provider=provider.replace(before,"    for name in (*correction['files'], CAPTURE_HELPER, *MAIN_CAPTURE_MEMBERS):\n",1)
before="    previous = encode(value)\n    require(pin(previous) == CAPTURE_PRIOR_BINDING,\n"
assert provider.count(before)==1
after="""    composition = 'native/public_observation_config_validation_composition.json'
    require(value['current_catalog_validator']['composition'] == composition
            and value['current_catalog_validator']['composition_identity'] == pin(physical_sources[composition]),
            'actual current main catalog composition identity differs')
    value['current_catalog_validator']['composition_identity'] = pin(previous_sources[composition])
"""+before
provider=provider.replace(before,after,1)
ast.parse(provider);write(PROVIDER,provider.encode())
provider_relation=json.loads(original(PROVIDER_RELATION))
provider_row=provider_relation['files'][PROVIDER]
assert provider_row['current']==identity(original(PROVIDER))
provider_changes=exact_changes(original(PROVIDER),provider.encode())
provider_row['changes'].extend(provider_changes)
provider_row['current']=identity(provider.encode())
provider_relation['parallel_capture_convergence']={
    'parent_commit':PARENT,'main_members':list(CORE),
    'derived_composition_identity_reversed_from_complete_actual_source':True,
    'original_source_domains_and_native_campaigns_preserved':True,
    'native_qualified':False,'original_300_second_limit_changed':False}
write(PROVIDER_RELATION,encoded(provider_relation))
compose=load(ROOT/HERE/'compose.py','converged_original_main_composer')
configuration_proof=compose.configuration(ROOT)
assert (ROOT/compose.CONFIG).read_bytes()==original(compose.CONFIG,FROZEN)
assert (ROOT/COMPOSITION).read_bytes()==original(COMPOSITION,FROZEN)
programs=compose.verify_programs(ROOT)
mapping=json.loads(original(MAP))
changed_bound=(*CORE,RELATION,PROVIDER_RELATION,PROVIDER,TESTS,DOCS)
for name in changed_bound:
    assert mapping['additions'][name]=={**pin(original(name)),'mode':0o644},name
    mapping['additions'][name]={**pin((ROOT/name).read_bytes()),'mode':0o644}
assert set(mapping['additions'])==set(json.loads(original(MAP))['additions'])
map_raw=encoded(mapping);write(MAP,map_raw)
helper=original(SELF,FROZEN).decode()
old_line=next(line for line in helper.splitlines(keepends=True) if line.startswith('MAP_PIN = '))
helper=helper.replace(old_line,'MAP_PIN = '+repr(identity(map_raw))+'\n',1)
write(SELF,helper.encode())
owner=load(ROOT/SELF,'converged_public_source_owner')
bound=owner.bind_sources(ROOT);binding=json.loads(bound)
assert set(binding['sources'])==set(json.loads(original(BINDING))['sources']) and len(binding['sources'])==2617
write(BINDING,bound)
verified=owner.verify_current(ROOT)
author_path=ROOT/'authoring/current_compiler_master/author_admission.py'
assert author_path.read_bytes()==original('authoring/current_compiler_master/author_admission.py')
author=load(author_path,'original_convergence_metadata_author')
baseline_raw=(ROOT/author.HERE/'BASELINE.json').read_bytes()
assert author.identity(baseline_raw)==author.BASELINE_PIN
baseline=json.loads(baseline_raw);retained={}
for name,expected in baseline['files'].items():
    raw=(ROOT/author.HERE/'retained'/name).read_bytes();assert identity(raw)==expected,name;retained[name]=raw
producer=author_path.read_text();start=producer.index('    prior_migration = json.loads(retained["native/migration.json"])\n')
end=producer.index('    assert owner.verify_current(root)',start)
fragment='\n'.join(line[4:] for line in producer[start:end].splitlines())+'\n'
registry=load(ROOT/'scripts/hia_native_route_registry.py','unchanged_converged_registry')
namespace={**author.__dict__,'root':ROOT,'retained':retained,'registry':registry,
           'registration':binding['source_registration'],'manifest':binding,'bound':bound,
           'helper':helper,'map_raw':map_raw,'main_composition':compose}
exec(compile(fragment,str(author_path)+':original-metadata-stage','exec',dont_inherit=True),namespace)
assert owner.verify_current(ROOT)==verified
assert registry.verify_registry_documents(ROOT)==binding['source_registration']
prepare_changes=[{'before':namespace['anchor'],'after':namespace['anchor']+namespace['inserted'],'count':1}]
prepare_changes += [{'before':before,'after':after,'count':1} for before,after in namespace['prepare_pairs']]
prepare_changes += namespace['main_prepare_relation']['changes']
prepare_raw=(ROOT/author.PREPARE).read_bytes();inverse=prepare_raw.decode()
for row in reversed(prepare_changes):
    assert inverse.count(row['after'])==1;inverse=inverse.replace(row['after'],row['before'],1)
assert inverse.encode()==retained[author.PREPARE]
api=load(ROOT/PROVIDER,'converged_current_provider')
capture_before=api.capture_binding_predecessor(bound)
provider_before=api.binding_predecessor(bound)
assert identity(capture_before)==api.CAPTURE_PRIOR_BINDING
assert identity(provider_before)==api.PRIOR_BINDING
assert len(json.loads(capture_before)['sources'])==2609 and len(json.loads(provider_before)['sources'])==2594
for name in (*SELECTION,'native/current_hia_compiler_fc5e8e05.json',
             'authoring/ssh_master_async/test_current_compiler_provider.py',
             'authoring/ssh_master_async/qualify_postfork_fc5e.py',
             'authoring/ssh_master_async/read_postfork_fc5e.py','scripts/hia_native_route_registry.py',
             'native/public_observation_config_validation.hepta','native/migration.json','native/README.md'):
    assert (ROOT/name).read_bytes()==original(name),name
for name in api.ORIGINALS:
    assert (ROOT/'authoring/ssh_master_async'/name).read_bytes()==original('authoring/ssh_master_async/'+name)
for name,expected in correction['source_graph_preservation']['previously_unregistered_inputs'].items():
    raw=(ROOT/name).read_bytes()
    prior=api.provider_predecessor(name,raw) if name in api.PROVIDER_REPLACEMENTS else raw
    assert identity(prior)==expected,name
generated=(*changed_bound,SELF,MAP,BINDING,author.PREPARE)
report={'schema':'hepta.runtime.parallel-source-convergence-regeneration.v1',
        'parent_commit':PARENT,'parent_tree':git('rev-parse',PARENT+'^{tree}').decode().strip(),
        'recovery_source_commit':RECOVERY,'frozen_main_capture_source_tree':FROZEN,
        'restored_inputs':restored,'complete_source_domain':2617,'parent_source_names_exact':True,
        'original_main_configuration_producer':pin((ROOT/HERE/'compose.py').read_bytes()),
        'configuration_proof':configuration_proof,'complete_admission_programs_verified':programs,
        'source_capture_relation':pin(encoded(correction)),'provider_changes':provider_changes,
        'provider_relation':pin(encoded(provider_relation)),
        'source_capture_predecessor':pin(capture_before),'provider_predecessor':pin(provider_before),
        'original_2609_and_2594_hard_pins_unchanged':True,
        'all_four_7d_selection_sources_unchanged':{name:pin((ROOT/name).read_bytes()) for name in SELECTION},
        'fc5e_and_original_native_programs_unchanged':True,'source_control_methods':len(methods(merged.encode())),
        'every_parent_source_capture_method_unchanged':True,
        'old_preflight_and_main_capture_added_methods_unchanged':True,
        'original_metadata_author':pin(author_path.read_bytes()),'original_metadata_fragment':pin(fragment.encode()),
        'baseline':pin(baseline_raw),'profile':namespace['profile'],
        'owner_verify_current':verified,'registry_documents_match':True,
        'complete_prepare_inverse_exact':True,'prepare_changes':prepare_changes,
        'generated':{name:pin((ROOT/name).read_bytes()) for name in generated},
        'whole_author_admission_reexecuted':False,'source_only':True,
        'current_product_qualified':False,'historical_qualification_transferred':False,
        'native_campaigns_qualified':False,'original_inherited_whole_300_second_job_qualified':False,
        'r19_included':False}
(EVIDENCE/'REGENERATION.json').write_bytes(encoded(report))
print(json.dumps({'source_count':2617,'restored_files':len(restored),'generated':len(set(generated)),
                  'source_controls':report['source_control_methods'],'predecessors':[2609,2594],
                  'owner_verify_current':verified},sort_keys=True),flush=True)
