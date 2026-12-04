"""Independent data-only review. Never executes project code, an author, or tests."""
from pathlib import Path
import ast, base64, gzip, hashlib, json, os, re, stat, time, zipfile

ROOT = Path('/tmp/runtime-r9-final-current-195-v2')
FILES = ROOT / 'scoped-readback/files'
BUNDLE = ROOT / 'bundle'
OUT = Path('/tmp/runtime-r9-final-derived-independent-v1')
START = time.monotonic_ns()
TRACK = {}
FIELDS = ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
RPATH = '.github/scripts/hia_native_prepare.py'
TPATH = '.github/scripts/test_hia_native_prepare.py'
TRANSPORT = '.github/scripts/test_hia_native_prepare_transport.py'
MAP = '.github/scripts/hia_runtime_fusion_source_relation.json'
FINAL = '1159faf8602e7b34fe887af7f87222d88a332eb8'
FTREE = 'cfbedde932ca10bb736a9bdedb19a477e733c8fb'

def need(ok, why):
    if not ok:
        raise ValueError(why)

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def stamp(s):
    return {k:str(getattr(s,k)) for k in FIELDS}

def read(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode), 'nonregular review input')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            raw = stream.read()
        need(stamp(before)==stamp(os.fstat(fd))==stamp(path.stat(follow_symlinks=False)), 'input changed during read: '+str(path))
    finally:
        os.close(fd)
    value = {'pin':pin(raw),'stamp':stamp(before)}
    if str(path) in TRACK:
        need(TRACK[str(path)]==value, 'repeated review input changed: '+str(path))
    TRACK[str(path)] = value
    return raw

def pairs(values):
    d={}
    for k,v in values:
        need(k not in d, 'duplicate JSON key')
        d[k]=v
    return d

def jb(raw):
    return json.loads(raw,object_pairs_hook=pairs)

def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()

def assignment(text,name):
    matches=[n for n in ast.parse(text).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    need(len(matches)==1, 'ambiguous assignment '+name)
    return matches[0]

def val(text,name):
    return ast.literal_eval(assignment(text,name).value)

def setval(text,name,value):
    node=assignment(text,name);lines=text.splitlines(keepends=True)
    lines[node.lineno-1:node.end_lineno]=[name+' = '+repr(value)+'\n']
    return ''.join(lines)

def substitute(text,changes,reverse=False):
    for row in (reversed(changes) if reverse else changes):
        old,new=(row['before'],row['after']) if isinstance(row,dict) else row
        if reverse:old,new=new,old
        count=row.get('occurrences',1) if isinstance(row,dict) else 1
        need(text.count(old)==count, 'exact replacement count differs: '+old[:80])
        text=text.replace(old,new)
    return text

def replay(raw,edits,reverse=False):
    lines=raw.decode().splitlines(keepends=True)
    offset=0
    for edit in edits:
        src='current' if reverse else 'native'
        dst='native' if reverse else 'current'
        lo,hi=edit[src+'_lines']
        lo+=offset;hi+=offset
        need(''.join(lines[lo:hi])==edit[src+'_text'], 'edit preimage whole lines differ')
        replacement=edit[dst+'_text'].splitlines(keepends=True)
        lines[lo:hi]=replacement
        offset+=len(replacement)-(hi-lo)
    return ''.join(lines).encode()

def definitions(text):
    return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}

def main():
    scoped=ROOT/'scoped-readback/original-scoped.zip'
    scoped_raw=read(scoped)
    declared=jb(read(ROOT/'scoped-readback/root-readback.json'))
    full=[]
    with zipfile.ZipFile(scoped) as archive:
        members=archive.infolist()
        need(len(members)==32 and len({m.filename for m in members})==32, 'scoped ZIP member domain')
        for m in members:
            need(not m.is_dir() and not m.filename.startswith('/') and '..' not in Path(m.filename).parts,'unsafe/nonfile member')
            raw=archive.read(m)
            need(len(raw)==m.file_size and raw==read(FILES/m.filename), 'whole scoped ZIP member differs: '+m.filename)
            full.append({'path':m.filename,**pin(raw),'crc32':m.CRC})
    need(sum(r['bytes'] for r in full)==4082437,'scoped complete bytes')
    transport=jb(read(FILES/'TRANSPORT.json'))
    need(transport['original_archive']['bytes']==8795767 and transport['original_archive']['sha256']=='bd940184c8153fa7d73fc3a4d781ba988200aff84a0e9b764ffd73a64d45bf2e','full original locator')
    need(len(transport['original_all_member_inventory'])==41,'original inventory count')
    for name,p in transport['selected_original_members'].items():
        need(pin(read(FILES/name))==p,'selected original complete pin '+name)
        need(p=={k:transport['original_all_member_inventory'][name.removeprefix('original/')][k] for k in p},'original inventory/member binding')
    author=jb(read(FILES/'original/author/report.json'))
    actual=jb(read(FILES/'original/actual/report.json'))
    need(actual['author_result']==author,'controller embedded complete author differs')
    inp=jb(read(BUNDLE/'complete-author-input.json'))
    need(author['input']==inp and author['status']=='PASS' and actual['exit_code']==0 and not actual['timed_out'],'actual source author result')
    need(author['tests_passed']==195 and actual['all_195_passed'] and actual['original_author_process_group_absent'],'195/PG result')
    need(author['observer_outer_seconds']==actual['author_seconds']==300 and author['observer_module_seconds']==actual['original_module_seconds']==60,'unchanged budgets')
    need(actual['controller_terminal_wait_seconds']==303 and actual['original_module_timeout_cleanup_seconds']==3,'terminal/cleanup budget')
    need(author['seconds']<=300 and int(actual['author_and_terminal_elapsed_ns'])<=300000000000,'actual whole author deadline')
    need(actual['elapsed_ns']=='46674242068' and actual['native_or_rust_executed'] is False and actual['installed_qualification'] is False,'actual scope')
    labels=['full-reader','full-transport','sparse-reader','sparse-transport','paged-integration','current-ci','workflow-inverse','single-working','regular-materializer']
    counts=[42,16,42,16,12,21,12,26,8]
    need([g['label'] for g in author['groups']]==labels,'original nine group order')
    groups=[]
    for group,count in zip(author['groups'],counts):
        label=group['label'];stdout=read(FILES/('original/author/'+label+'.stdout'));stderr=read(FILES/('original/author/'+label+'.stderr'))
        need(pin(stdout)==group['stdout'] and pin(stderr)==group['stderr'],'complete original streams '+label)
        text=stderr.decode()
        passed=re.findall(r'^(test\S+ \([^\n]+\)) \.\.\. ok$',text,re.M)
        need(passed==group['cases'] and len(passed)==len(set(passed))==count,'original complete case IDs '+label)
        need(re.search(r'\nRan '+str(count)+r' tests in [0-9.]+s\n\nOK\n\Z',text) is not None,'original terminal '+label)
        need(stdout==b'' and group['exit_code']==0 and not group['timed_out'] and group['pass'] and group['expected_tests']==group['actual_unique_ok']==count and group['seconds']<=60,'original group success/budget '+label)
        need(group['argv'][:3]==['/usr/bin/python3','-I','-B'],'original interpreter flags')
        if label=='single-working':need('--original-prepare' in group['argv'],'no AST control skip')
        groups.append({'label':label,'count':count,'seconds':group['seconds'],'argv':group['argv'],'stdout':pin(stdout),'stderr':pin(stderr),'cases':passed})
    for prefix,expected in [('full',160),('sparse',152)]:
        need(author[prefix+'_source_before']==author[prefix+'_source_after'] and len(author[prefix+'_source_before'])==expected,'complete author source before/after')
    sources=jb(read(FILES/'original/actual/sources-before.json'))
    need(read(FILES/'original/actual/sources-before.json')==read(FILES/'original/actual/sources-after.json'),'raw physical 311 snapshots')
    need(read(FILES/'original/actual/controls-before.json')==read(FILES/'original/actual/controls-after.json'),'raw control snapshots')
    need(len(sources['base'])==150 and len(sources['product'])==161,'actual 311 input count')
    for domain in sources.values():
        for row in domain.values():need(set(row['stamp'])==set(FIELDS) and all(isinstance(v,str) and v.isdecimal() for v in row['stamp'].values()),'lossless nine fields')
    base_transport=jb(read(BUNDLE/'base-source-transport.json'));extra=jb(read(BUNDLE/'extra-source-transport.json'))
    blobs=dict(base_transport['blobs'])
    for sha,text in extra['blobs'].items():
        need(sha not in blobs or blobs[sha]==text,'contradictory source blob')
        blobs[sha]=text
    for sha,text in blobs.items():need(pin(text.encode())['git_blob']==sha,'whole captured Git blob')
    base_names={r['path']:r for r in base_transport['selected_paths']+extra['base_extra']}
    product_names={r['path']:r for r in extra['product_selected']}
    def base(name):return blobs[base_names[name]['sha']].encode()
    def product(name):return blobs[product_names[name]['sha']].encode()
    for d,names in [('base',base_names),('product',product_names)]:
        need(set(names)==set(sources[d]),'actual source namespace')
        for name,row in names.items():need(sources[d][name]['pin']==pin(blobs[row['sha']].encode()),'actual input physical bytes')
    control_stamps=jb(read(FILES/'original/actual/controls-before.json'))
    for name,row in control_stamps.items():
        actual_path = FILES/'original/controls'/name if name=='sparse-materialization-report.json' else BUNDLE/name
        need(pin(read(actual_path))==row['pin'],'exact control source pin '+name)
    derived={name:read(FILES/'derived'/name) for name in author['derived_pins']}
    need(len(derived)==6 and transport['derived']==author['derived_pins'],'six exact derived domain')
    for name,raw in derived.items():need(dict(pin(raw),mode=420)==author['derived_pins'][name],'derived complete pin '+name)
    need(derived[TRANSPORT]==base(TRANSPORT)==product(TRANSPORT),'transport test unchanged')
    def relation(index_raw,get):
        idx=jb(index_raw);rows={};last=None
        need(idx['schema']=='hepta.runtime.fusion-historical-input-pages.v2' and len(index_raw)<=1<<20 and len(idx['pages'])==2,'exact paged relation')
        for number,pp in enumerate(idx['pages']):
            raw=get(pp['path']);page=jb(raw);names=sorted(page['files'])
            need(len(raw)<=1<<20 and pin(raw)['bytes']==pp['bytes'] and pin(raw)['sha256']==pp['sha256'] and pp['mode']==420,'page complete pins/limit')
            need(page['index']==pp['index']==number and page['schema']=='hepta.runtime.fusion-historical-input-page.v2','page sequence')
            need(len(names)==pp['files'] and names[0]==pp['first'] and names[-1]==pp['last'] and (last is None or last<names[0]),'page ordered exactsets')
            need(not set(rows)&set(names),'duplicate logical path');rows.update(page['files']);last=names[-1]
        whole=dict(idx['header'],files=rows);raw=canonical(whole)
        need({'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'files':len(rows)}==idx['logical_relation'],'whole logical canonical hash')
        return idx,whole
    old_index,old=relation(base(MAP),base)
    idx,mapping=relation(derived[MAP],lambda name:derived[name])
    need(pin(base(MAP))==inp['old_map_index_pin'] and old_index['logical_relation']==inp['old_logical_pin'],'frozen old 126 map')
    need(idx['logical_relation']==author['logical_relation'],'actual logical reported pin')
    need(mapping==dict(old,current_product_source_commit=inp['product_commit'],current_product_source_tree=inp['product_tree'],files=mapping['files']),'only declared map header changed')
    comparisons={r['path']:r for r in inp['native_comparison']};overlays={r['path'] for r in inp['overlay']}
    need(set(mapping['files'])==set(comparisons) and len(comparisons)==141 and len(overlays)==32,'complete current comparison path domain')
    unchanged=[];selected=[];deleted=[];row_pins=[]
    original_reader=base(RPATH).decode();root_names=set(val(original_reader,'ROOT_FILES'));directories=set(val(original_reader,'DIRECTORIES'))
    for name,row in mapping['files'].items():
        current=product(name);need(dict(pin(current),mode=420)==row['current'],'current full row '+name)
        comparison=comparisons[name]
        need(comparison['git_blob']==pin(current)['git_blob'] and comparison['bytes']==len(current) and comparison['mode']=='100644','complete fresh product/native comparison')
        native=replay(current,row['native_to_current_edits'],True)
        need(replay(native,row['native_to_current_edits'])==current,'whole native/current forward '+name)
        if row['native'] is None:
            need(native==b'' and comparison['native'] is None,'native absence pin '+name)
        else:
            need(dict(pin(native),mode=420)==row['native'],'whole native inverse pin '+name)
            need(comparison['native']=={'bytes':len(native),'git_blob':pin(native)['git_blob'],'mode':'100644'},'frozen original native Git authority '+name)
        prior=old['files'].get(name)
        if prior is not None:
            old_native=replay(base(name),prior['native_to_current_edits'],True)
            need(dict(pin(base(name)),mode=420)==prior['current'] and replay(old_native,prior['native_to_current_edits'])==base(name),'old complete source replay')
            need(old_native==native and prior['native']==row['native'],'old native immutable authority '+name)
            if row==prior:unchanged.append(name)
        elif name in inp['new_native_preimages']:
            need(native==base(name) and dict(pin(native),mode=420)==inp['new_native_preimages'][name],'four new native preimages '+name)
        else:need(comparison['status']=='added' and native==b'' and name not in base_names,'new native absence')
        selected_flag=name in root_names or name.split('/',1)[0] in directories
        need(row['selected_by_original_historical_domain']==selected_flag,'original domain selector '+name)
        if selected_flag:
            selected.append(name)
            if row['native'] is None:deleted.append(name)
        row_pins.append({'path':name,'current':row['current'],'native':row['native'],'exact_forward_and_inverse':True,'unchanged_old_row':name in unchanged})
    need(len(selected)==133 and len(deleted)==63 and len(unchanged)==109 and set(mapping['files'])-set(unchanged)==overlays,'complete 141/133/63/109/32')
    need(sorted(unchanged)==author['unchanged_old_rows'] and sorted(deleted)==author['private_projection_deleted_paths'],'actual row classification')
    need(sorted(set(mapping['files'])-set(selected))==sorted(val(original_reader,'FUSION_DOCS'))==author['excluded_documentation'],'all eight docs')
    current=jb(product('.github/hia-current-native-source-tuple.json'));common=jb(product('.github/hia-common-source-tuple.json'))
    need(current==inp['current_tuple'] and pin(product('.github/hia-current-native-source-tuple.json'))==author['current_tuple_complete_physical_pin'],'actual full current tuple')
    need(current['hepta_source']=='ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9' and current['hepta_source_tree']=='2333c1f60b154adc8512c117bd6ca19e76b72ccf','F29 exact tuple')
    need(current['hepta_distribution']=='e8a5be5ee8da35f89abd7205ca7da2af1e03c105' and current['hepta_distribution_tree']=='b013f5220880fd9b579a657f894378d23d454f06','D29 exact tuple')
    need(common['current']['hepta_source']['commit']==current['hepta_source'] and common['current']['hepta_source']['tree']==current['hepta_source_tree'],'common F tuple')
    need(common['current']['bootstrap_distribution']=={'commit':current['hepta_distribution'],'tree':current['hepta_distribution_tree'],'parent':current['hepta_source']},'common D tuple')
    need(len(current['delivery'])==13 and len({x['path'] for x in current['delivery']})==13,'full thirteen delivery entries')
    functional=substitute(original_reader,inp['functional_consumer_successor']['exact_edits'])
    need(pin(functional.encode())==inp['functional_consumer_successor']['after'],'functional full reader')
    new_reader=derived[RPATH].decode();normalized=substitute(new_reader,author['reader_substitutions'],True)
    for name in ('FUSION_PRODUCT_MAP_PIN','FUSION_RELATION_LOGICAL_PIN','FUSION_RELATION_PAGE_PATHS'):
        normalized=setval(normalized,name,val(functional,name))
    need(normalized==functional,'whole final identity inverse')
    need(substitute(normalized,inp['functional_consumer_successor']['exact_edits'],True)==original_reader,'whole functional inverse to old original')
    r8=functional
    for name,value in inp['previous_r8_final_consumer']['assignments'].items():
        if name=='FUSION_RELATION_PAGE_PATHS':value=tuple(value)
        elif isinstance(value,dict):value={key:value[key] for key in val(r8,name)}
        r8=setval(r8,name,value)
    r8=substitute(r8,inp['previous_r8_final_consumer']['reader_changes'])
    need(pin(r8.encode())==inp['previous_r8_final_consumer']['reader_pin'],'unchanged expected exact R8 full reader')
    need(r8.encode()==product(RPATH),'actual staged reader exact inherited R8')
    final_defs,r8_defs,old_defs=definitions(new_reader),definitions(r8),definitions(original_reader)
    need(final_defs['Owner']==r8_defs['Owner']==old_defs['Owner'] and final_defs['proc_table']==r8_defs['proc_table']==old_defs['proc_table'],'whole original Owner/proc_table')
    owner_node=next(n for n in ast.parse(new_reader).body if isinstance(n,ast.ClassDef) and n.name=='Owner')
    owner_methods=[n.name for n in owner_node.body if isinstance(n,ast.FunctionDef)]
    need(len(owner_methods)==8,'all eight Owner methods')
    original_test=base(TPATH).decode();functional_test=substitute(original_test,inp['test_fixture_successor']['exact_edits'])
    need(pin(functional_test.encode())==inp['test_fixture_successor']['after'],'reviewed test functional successor')
    r8_test=substitute(functional_test,[{'before':a,'after':b,'occurrences':functional_test.count(a)} for a,b in inp['previous_r8_final_consumer']['test_changes']])
    need(pin(r8_test.encode())==inp['previous_r8_final_consumer']['test_pin'],'unchanged complete R8 test pin')
    new_test=derived[TPATH].decode();fixture=inp['ledger_fixture_successor']
    need(new_test.count(fixture['current_encoded'])==1,'only complete ledger fixture')
    normalized_test=new_test.replace(fixture['current_encoded'],fixture['previous_encoded'])
    normalized_test=substitute(normalized_test,author['test_substitutions'],True)
    need(normalized_test==functional_test and substitute(normalized_test,inp['test_fixture_successor']['exact_edits'],True)==original_test,'whole final test inverse layers')
    old_docs=val(original_test,'FUSION_DOC_FIXTURES');new_docs=val(new_test,'FUSION_DOC_FIXTURES')
    need(set(old_docs)==set(new_docs) and len(new_docs)==8 and [k for k in old_docs if old_docs[k]!=new_docs[k]]==[fixture['key']],'exact one ledger update')
    for name,encoded in new_docs.items():need(gzip.decompress(base64.b64decode(encoded,validate=True))==product(name),'complete decoded documentation fixture '+name)
    metadata=jb(read(BUNDLE/'git-metadata.json'));trees=dict(metadata['trees']);new_trees=jb(read(ROOT/'final-new-tree-objects.json'))
    for sha,rows in new_trees.items():
        need(sha not in trees or trees[sha]==rows,'contradictory Git tree');trees[sha]=rows
    for sha,rows in trees.items():
        ordered=sorted(rows,key=lambda r:(r['path']+('/' if r['type']=='tree' else '')).encode())
        need(len({r['path'] for r in rows})==len(rows),'duplicate tree entry')
        raw=b''.join((r['mode'].lstrip('0')+' '+r['path']).encode()+b'\0'+bytes.fromhex(r['sha']) for r in ordered)
        need(hashlib.sha1(b'tree '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==sha,'complete canonical Git tree')
    def flatten(sha,prefix=''):
        leaves={}
        for row in trees[sha]:
            name=prefix+row['path']
            if row['type']=='tree':leaves.update(flatten(row['sha'],name+'/'))
            else:
                need(row['type']=='blob','unexpected submodule');leaves[name]={k:row[k] for k in ('sha','mode','size')}
        return leaves
    before_tree=flatten(inp['product_tree']);final_tree=flatten(FTREE)
    need(set(before_tree)==set(final_tree) and len(final_tree)==29907,'complete final tree namespace')
    changed=sorted(name for name in final_tree if final_tree[name]!=before_tree[name])
    need(changed==sorted(set(derived)-{TRANSPORT}),'exact final five paths')
    for name,raw in derived.items():need(final_tree[name]=={'mode':'100644','sha':pin(raw)['git_blob'],'size':len(raw)},'final actual six blobs')
    need(sum(r['size'] for r in final_tree.values())==1186409647,'full tree byte sum')
    fresh=jb(read(OUT/'fresh-final-commit.json'))
    need(fresh['sha']==FINAL and fresh['tree']['sha']==FTREE and [p['sha'] for p in fresh['parents']]==[inp['product_commit']],'independent fresh final parent')
    fresh_blobs=jb(read(OUT/'fresh-six-blobs.json'))
    need(set(fresh_blobs)==set(derived) and all(fresh_blobs[n]==pin(raw) for n,raw in derived.items()),'independent all six full fresh Git blobs')
    frozen=dict(TRACK)
    for path,expected in frozen.items():need({'pin':pin(read(path)),'stamp':stamp(Path(path).stat())}==expected,'whole review inputs after')
    report={'schema':'hepta.runtime.r9.final-derived-actual195-independent.v1','status':'SOURCE_GO_FINAL_CHILD_NOT_NATIVE_OR_INSTALLED',
      'final_commit':FINAL,'final_tree':FTREE,'sole_parent':inp['product_commit'],'parent_tree':inp['product_tree'],
      'scoped_zip':pin(scoped_raw),'scoped_members':full,'scoped_decoded_bytes':sum(x['bytes']for x in full),
      'original_full_zip':transport['original_archive'],'original_full_inventory_count':41,'whole_original_zip_claimed_by_this_reader':False,
      'actual_author_report':pin(read(FILES/'original/author/report.json')),'actual_controller_report':pin(read(FILES/'original/actual/report.json')),
      'actual_author_seconds':author['seconds'],'author_and_terminal_ns':actual['author_and_terminal_elapsed_ns'],'controller_total_ns':actual['elapsed_ns'],
      'original_groups':groups,'tests_passed':195,'original_budgets':{'author':300,'module':60,'module_cleanup':3,'terminal_wait':303},
      'actual_311_nine_field_snapshots_raw_equal':True,'actual_control_snapshots_raw_equal':True,'full_fixture_count':160,'sparse_fixture_count':152,
      'derived_pins':author['derived_pins'],'logical_relation':idx['logical_relation'],'page_pins':idx['pages'],
      'full_relation_paths':141,'original_domain_paths':133,'absent_native_paths':63,'unchanged_old_rows':unchanged,'overlay_paths':sorted(overlays),'row_inverse_results':row_pins,
      'actual_current_tuple':current,'complete_common_tuple':common,'whole_native_preimages_and_full_bidirectional_replay':True,
      'reader_identity_substitutions':author['reader_substitutions'],'reader_three_whole_assignments_inverse':True,'inherited_functional_successor_whole_inverse':True,
      'expected_R8_reader_pin_unchanged_and_reconstructed':pin(r8.encode()),'original_Owner_methods_whole_unchanged':owner_methods,'original_proc_table_whole_unchanged':True,
      'test_substitutions':author['test_substitutions'],'fixture_and_ledger_complete_inverse':True,'other_seven_documentation_fixtures_unchanged':True,'transport_test_whole_unchanged':True,
      'whole_final_tree_leaves':29907,'whole_final_tree_bytes':1186409647,'exact_five_changed_paths':changed,'other_29902_leaf_sha_mode_size_unchanged':True,
      'all_tree_objects_recomputed':len(trees),'all_six_fresh_Git_full_bytes_bound':True,'source_test_native_or_author_execution_by_this_reader':False,
      'old_author_v1_precheck_failure_retained':True,'new_runtime_native_installed_or_overall_P0_qualification':False,'review_input_before_after_equal':True,
      'review_inputs':frozen,'elapsed_ns':str(time.monotonic_ns()-START)}
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();(OUT/'review.json').write_bytes(raw)
    print(json.dumps({'status':report['status'],'report':pin(raw),'elapsed_ns':report['elapsed_ns'],'tests':195,'final':FINAL}),flush=True)

if __name__=='__main__':
    main()
