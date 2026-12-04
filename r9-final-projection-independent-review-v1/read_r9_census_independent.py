"""Independent data/source review. Never imports or executes the candidate author or tests."""
from pathlib import Path
import ast, hashlib, json, re, stat, time
START=time.monotonic_ns()
ROOT=Path('/workspace/scratch/a0c846c577cc/runtime-r9-final-projection-v1')
OUT=Path('/tmp/runtime-r9-census-independent-review-v1')
SEEN={}
def pin(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def stamp(p):
    s=p.stat();return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(p):
    p=Path(p);a=stamp(p);b=p.read_bytes();assert a==stamp(p)
    SEEN.setdefault(str(p),dict(pin=pin(b),stamp=a));assert SEEN[str(p)]==dict(pin=pin(b),stamp=a)
    return b
def parse(p):return json.loads(read(p))
def assignment(b,n):
    nodes=[x for x in ast.parse(b).body if isinstance(x,ast.Assign) and any(isinstance(y,ast.Name) and y.id==n for y in x.targets)]
    assert len(nodes)==1,n
    return ast.literal_eval(nodes[0].value)
def segment(b,n):
    nodes=[x for x in ast.walk(ast.parse(b)) if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and x.name==n]
    assert len(nodes)==1,n
    return ast.get_source_segment(b.decode() if isinstance(b,bytes) else b,nodes[0])
meta_raw=read(ROOT/'git-metadata.json');meta=json.loads(meta_raw);trees=meta['trees']
for ident,rows in trees.items():
    assert len(rows)==len({r['path'] for r in rows})
    assert all(r['path'] not in ('','.','..') and '/' not in r['path'] and '\0' not in r['path'] for r in rows)
    ordered=sorted(rows,key=lambda r:(r['path']+('/' if r['type']=='tree' else '')).encode())
    raw=b''.join(('40000' if r['type']=='tree' else r['mode']).encode()+b' '+r['path'].encode()+b'\0'+bytes.fromhex(r['sha']) for r in ordered)
    assert hashlib.sha1(b'tree '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==ident
for ident,body in meta['raw_commits'].items():
    raw=body.encode();assert hashlib.sha1(b'commit '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==ident
commits={'base':('564ed860ddb3cd8561ce3255b3bc26050bbf7a12','0990e794f31d498b961ec57f283923fbbed9caf1'),'native':('491884d89956953e6d1cc279d14c2794f6056669','8b90da0e6331d50e43175bccceff96da5ce7f915'),'staged':('3b623b54cc5326736f6e23a5ca826f0de7c68326','93ed1f575557276622a57ac23b04490f61d4e611')}
def flatten(ident,prefix=''):
    out={}
    for r in trees[ident]:
        n=prefix+r['path']
        if r['type']=='tree':out.update(flatten(r['sha'],n+'/'))
        else:
            assert r['type']=='blob' and r['mode'] in ('100644','100755')
            assert n not in out
            out[n]=dict(git_blob=r['sha'],mode=r['mode'],bytes=r['size'])
    return out
domain={}
for k,(commit,tree) in commits.items():
    assert meta['raw_commits'][commit].splitlines()[0]=='tree '+tree
    domain[k]=flatten(tree)
base,native,staged=(domain[k] for k in ('base','native','staged'))
BASE=ROOT/'sparse-git-inputs-v1/base';STAGED=ROOT/'sparse-git-inputs-v1/staged'
census=parse(ROOT/'final-product-census-v1/census.json');assert census['metadata']==pin(meta_raw)
assert len(trees)==census['full_canonical_tree_objects_verified']==2543
assert len(meta['raw_commits'])==census['raw_git_commits_verified']==3
assert [len(x) for x in (base,native,staged)]==[29896,29837,29904]
after_root=ROOT/'final-product-census-v1/after'
physical={p.relative_to(after_root).as_posix():read(p) for p in sorted(after_root.rglob('*')) if p.is_file()}
assert len(physical)==11 and set(physical)=={r['path'] for r in census['changes']}
proposed=dict(staged)
for r in census['changes']:
    n=r['path'];b=physical[n];assert pin(b)==r['proposed'];assert r['staged']==staged.get(n) and r['native']==native.get(n)
    assert r['proposed']['git_blob']!=staged.get(n,{}).get('git_blob')
    proposed[n]=dict(git_blob=pin(b)['git_blob'],mode='100644',bytes=len(b))
assert len(proposed)==29907
old_reader=read(BASE/'.github/scripts/hia_native_prepare.py')
roots=assignment(old_reader,'ROOT_FILES');directories=assignment(old_reader,'DIRECTORIES');docs=assignment(old_reader,'FUSION_DOCS')
idx=parse(BASE/'.github/scripts/hia_runtime_fusion_source_relation.json');old={}
for page in idx['pages']:
    raw=read(BASE/page['path']);p=pin(raw);assert p['bytes']==page['bytes'] and p['sha256']==page['sha256'] and len(raw)<=1<<20
    rows=json.loads(raw)['files'];assert len(rows)==page['files'] and not old.keys()&rows.keys();old.update(rows)
assert len(old)==126
logical=(json.dumps(dict(idx['header'],files=old),ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
assert len(logical)==idx['logical_relation']['bytes'] and hashlib.sha256(logical).hexdigest()==idx['logical_relation']['sha256']
derived={'.github/scripts/hia_native_prepare.py','.github/scripts/test_hia_native_prepare.py','.github/scripts/test_hia_native_prepare_transport.py','.github/scripts/hia_runtime_fusion_source_relation.json',*assignment(old_reader,'FUSION_RELATION_PAGE_PATHS')}
assert sorted(derived)==census['derived'] and len(derived)==6
names=sorted(n for n in set(native)|set(proposed) if native.get(n)!=proposed.get(n) and n not in derived)
assert all(n in proposed for n in names)
comparison=[dict(path=n,status='modified' if n in native else 'added',**proposed[n],native=native.get(n)) for n in names]
assert comparison==census['native_comparison']
selected=sorted(n for n in names if n in roots or n.split('/',1)[0] in directories)
excluded=sorted(set(names)-set(selected));deleted=sorted(n for n in selected if n not in native)
unchanged=sorted(n for n in names if n in old and proposed[n]['git_blob']==old[n]['current']['git_blob'] and int(proposed[n]['mode'],8)&0o777==old[n]['current']['mode'])
overlay=sorted(set(names)-set(unchanged))
template=parse(ROOT/'reference/r9-pending-input-template.json')
base_names=sorted(set(template['base_names'])|{'tests/hia_native/test_batch_diff_original_evidence.py','tests/hia_native/test_batch_edit_params_original_evidence.py'})
full=sorted(set(base_names)|set(overlay)|derived)
counts=dict(paths=len(names),selected=len(selected),deleted=len(deleted),excluded=len(excluded),unchanged=len(unchanged),overlay=len(overlay),base_names=len(base_names),full_controls=len(full),sparse_controls=len(set(full)-set(excluded)))
assert counts==census['counts']==dict(paths=141,selected=133,deleted=63,excluded=8,unchanged=109,overlay=32,base_names=149,full_controls=160,sparse_controls=152)
for key,value in [('selected',selected),('excluded',excluded),('deleted',deleted),('unchanged',unchanged),('base_names',base_names),('full_control_names',full)]:
    assert value==census[key],key
assert excluded==sorted(docs)
assert census['overlay']==[{'path':n,'git_blob':proposed[n]['git_blob']} for n in overlay]
for n in base_names:
    raw=read(BASE/n);assert pin(raw)['git_blob']==base[n]['git_blob']
    assert len(raw)==base[n]['bytes'] and stat.S_IMODE((BASE/n).stat().st_mode)==0o644
for n in overlay:
    raw=physical[n] if n in physical else read(STAGED/n)
    assert pin(raw)['git_blob']==proposed[n]['git_blob'] and len(raw)==proposed[n]['bytes']
for n,r in old.items():
    raw=read(BASE/n);assert dict(pin(raw),mode=0o644)==r['current']
    lines=raw.decode().splitlines(keepends=True)
    for e in reversed(r['native_to_current_edits']):
        a,b=e['current_lines'];assert ''.join(lines[a:b])==e['current_text']
        lines[a:b]=e['native_text'].splitlines(keepends=True)
    recovered=''.join(lines).encode()
    if r['native'] is None:assert recovered==b'' and n not in native
    else:
        assert dict(pin(recovered),mode=0o644)==r['native']
        assert native[n]['git_blob']==pin(recovered)['git_blob'] and native[n]['mode']=='100644'
preimages={}
for n in sorted(set(names)-set(old)):
    if n in native:
        assert n in base_names and base[n]==native[n]
        preimages[n]=dict(pin(read(BASE/n)),mode=0o644)
assert preimages==census['new_native_preimages'] and len(preimages)==4
old_author=read(ROOT/'reference/generate_r9_final_source_relation_v1.py.template')
new_author=read(ROOT/'reference/generate_r9_final_source_relation_v2.py.template')
delta=parse(ROOT/'reference/final-author-successor-v2.json')
assert pin(old_author)==delta['before'] and pin(new_author)==delta['after']
forward=old_author.decode()
for e in delta['exact_edits']:
    assert forward.count(e['before'])==e['count'];forward=forward.replace(e['before'],e['after'])
anchor=delta['new_tuple_check']['anchor'];body=delta['new_tuple_check']['body']
assert forward.count(anchor)==1;forward=forward.replace(anchor,anchor+body)
assert forward.encode()==new_author
reverse=new_author.decode();assert reverse.count(body)==1;reverse=reverse.replace(body,'')
for e in reversed(delta['exact_edits']):
    assert reverse.count(e['after'])==e['count'];reverse=reverse.replace(e['after'],e['before'])
assert reverse.encode()==old_author
top_before={x.name:ast.get_source_segment(old_author.decode(),x) for x in ast.parse(old_author).body if isinstance(x,(ast.FunctionDef,ast.ClassDef))}
top_after={x.name:ast.get_source_segment(new_author.decode(),x) for x in ast.parse(new_author).body if isinstance(x,(ast.FunctionDef,ast.ClassDef))}
assert top_before.keys()==top_after.keys()
unchanged_top=[k for k in top_before if k!='main'];assert all(top_before[k]==top_after[k] for k in unchanged_top)
for name in ['remaining','save','run_module']:assert segment(old_author,name)==segment(new_author,name)
def run_calls(raw):
    result=[]
    for x in ast.walk(ast.parse(raw)):
        if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=='run_module':
            result.append(ast.dump(x,include_attributes=False))
    return result
assert run_calls(old_author)==run_calls(new_author)
assert assignment(new_author,'INPUT') is None and delta['current_tuple'] is None and template['current_tuple'] is None
successor=template['functional_consumer_successor'];assert pin(old_reader)==successor['before']
functional=old_reader.decode()
for before,after in successor['exact_edits']:
    assert functional.count(before)==1;functional=functional.replace(before,after)
assert pin(functional.encode())==successor['after']
assert segment(old_reader,'Owner')==segment(functional,'Owner') and segment(old_reader,'proc_table')==segment(functional,'proc_table')
owner=next(x for x in ast.parse(old_reader).body if isinstance(x,ast.ClassDef) and x.name=='Owner')
owner_methods=[x.name for x in owner.body if isinstance(x,ast.FunctionDef)];assert len(owner_methods)==8
current=parse(STAGED/'.github/hia-current-native-source-tuple.json')
common=parse(STAGED/'.github/hia-common-source-tuple.json')
assert current['hepta_source']=='f407afdc6c19bc08ad8d87441ebac761e1fffa55'
assert current['hepta_distribution']=='fc526f913dc38bbeca037711df48863363449f92'
assert common['current']['hepta_source']['commit']==current['hepta_source']
assert common['current']['bootstrap_distribution']['commit']==current['hepta_distribution']
assert census['current_F29_D29_tuple_and_final_product_commit'] is None
assert not census['product_commit_created'] and not census['qualification_claimed'] and not census['original_195_controls_executed']
for p,record in SEEN.items():assert stamp(Path(p))==record['stamp'] and pin(Path(p).read_bytes())==record['pin']
report=dict(schema='hepta.runtime.r9.census-and-final-author-independent-source-review.v1',status='SOURCE_GO_PENDING_ACTUAL_DELIVERY_FINAL_RELATION_AND_ORIGINAL_195',elapsed_ns=time.monotonic_ns()-START,metadata=pin(meta_raw),trees=2543,commits=commits,whole_tree_counts=dict(base=len(base),native=len(native),staged=len(staged),proposed=len(proposed)),counts=counts,exact_eleven_products=[dict(path=n,**pin(b)) for n,b in sorted(physical.items())],four_native_preimages=preimages,all_four_native_preimages_equal_old_base_and_native=True,old_126_rows_full_current_and_native_inverse_verified=True,original_old_page_logical_pin=idx['logical_relation'],template_delta=pin(read(ROOT/'reference/final-author-successor-v2.json')),whole_template_forward_and_inverse=True,unchanged_top_level_functions=unchanged_top,unchanged_nested_functions=['remaining','save','run_module'],original_group_test_counts=[42,16,42,16,12,21,12,26,8],tests_total=195,source_tests_executed=False,native_executed=False,old_8_owner_methods=owner_methods,old_owner_and_proc_table_whole_source_equal=True,source_budget=dict(outer_seconds=300,module_seconds=60,cleanup_seconds=3,page_bytes=1048576),current_product_still_old_F407_Dfc526=True,actual_F29_D29_not_filled=True,actual_final_product_not_created=True,old_R8_pass_not_transferred=True,all_review_inputs_full_bytes_and_nine_fields_unchanged=True,input_pins={p:r['pin'] for p,r in sorted(SEEN.items())})
OUT.mkdir(exist_ok=False)
(OUT/'review.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({'status':report['status'],'counts':counts,'inputs':len(SEEN),'review':pin((OUT/'review.json').read_bytes()),'elapsed_ns':report['elapsed_ns']},sort_keys=True))

