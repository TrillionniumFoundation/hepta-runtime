"""Data-only independent review; never imports or executes the project author."""
from pathlib import Path
import ast,gzip,hashlib,json,stat,tarfile,time
R=Path('/tmp/runtime-r9-final-current-195-v1')
O=Path('/tmp/runtime-r9-current-input-independent-v1')
T=Path('/workspace/scratch/a0c846c577cc/runtime-r9-final-projection-v1')
START=time.monotonic_ns()
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def oid(kind,b):return hashlib.sha1(kind.encode()+b' '+str(len(b)).encode()+b'\0'+b).hexdigest()
def read(p):return p.read_bytes()
def unique(pairs):
 d={}
 for k,v in pairs:
  assert k not in d
  d[k]=v
 return d
def jsonb(b):return json.loads(b,object_pairs_hook=unique)
def st(p):
 s=p.stat()
 return {k:str(getattr(s,k)) for k in FIELDS}
def nodebytes(text,node):
 lines=text.splitlines(keepends=True)
 return ''.join(lines[node.lineno-1:node.end_lineno]).encode()
def assignment(tree,name):
 return next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
def main():
 inputs=[R/'assembly-report.json',R/'source-bundle.tar.gz',O/'template-source.json',O/'fresh-commits.json',T/'materialize_source_snapshots.py']+sorted((R/'bundle').iterdir())
 assert all(x.is_file() for x in inputs)
 before={str(p):{'pin':pin(read(p)),'stamp':st(p)} for p in inputs}
 assembly=jsonb(read(R/'assembly-report.json'));manifest=jsonb(read(R/'bundle/bundle-manifest.json'))
 assert assembly['archive']==pin(read(R/'source-bundle.tar.gz'))
 assert set(assembly['files'])==set(manifest)|{'bundle-manifest.json'}
 local={}
 for name,expected in assembly['files'].items():
  b=read(R/'bundle'/name);assert pin(b)==expected,name
  local[name]=b
  if name in manifest:assert manifest[name]==dict(expected,mode=420)
 with tarfile.open(R/'source-bundle.tar.gz','r:gz') as archive:
  members=archive.getmembers()
  assert len(members)==9 and all(m.isfile() and m.mode==0o644 for m in members)
  assert {m.name for m in members}==set(local)
  for m in members:assert archive.extractfile(m).read()==local[m.name]
 template=json.loads(read(O/'template-source.json'))
 assert pin(template.encode())['git_blob']=='533ded2c0253aeea31915fbd13543b56c6198656'
 author=local['generate_r9_final_source_relation.py'].decode()
 tb=ast.parse(template);ab=ast.parse(author)
 ta=assignment(tb,'INPUT');aa=assignment(ab,'INPUT')
 actual=jsonb(local['complete-author-input.json'])
 assert ast.literal_eval(aa.value)==actual and ast.literal_eval(ta.value) is None
 alines=author.splitlines(keepends=True);tlines=template.splitlines(keepends=True)
 inverse=''.join(alines[:aa.lineno-1]+tlines[ta.lineno-1:ta.end_lineno]+alines[aa.end_lineno:])
 assert inverse==template
 ab.body[ab.body.index(aa)]=ta
 assert ast.dump(ab,include_attributes=False)==ast.dump(tb,include_attributes=False)
 all_functions=[]
 for n in tb.body:
  if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
   other=next(q for q in ast.parse(author).body if type(q)==type(n) and q.name==n.name)
   assert nodebytes(template,n)==nodebytes(author,other)
   all_functions.append(n.name)
 oldmaterial=read(T/'materialize_source_snapshots.py').decode()
 newmaterial=local['materialize_source_snapshots.py'].decode()
 replay=oldmaterial
 for old,new in assembly['original_materializer_complete_inverse_replacements']:
  assert replay.count(old)==1;replay=replay.replace(old,new)
 assert replay==newmaterial
 for old,new in reversed(assembly['original_materializer_complete_inverse_replacements']):
  assert replay.count(new)==1;replay=replay.replace(new,old)
 assert replay==oldmaterial
 metadata=jsonb(local['git-metadata.json']);base=jsonb(local['base-source-transport.json']);extra=jsonb(local['extra-source-transport.json'])
 trees=metadata['trees']
 assert len(trees)==2580 and len(metadata['raw_commits'])==4
 for sha,rows in trees.items():
  names=[r['path'] for r in rows];assert len(names)==len(set(names))
  assert all('/' not in n and n not in ('','.','..') for n in names)
  ordered=sorted(rows,key=lambda r:(r['path']+('/' if r['type']=='tree' else '')).encode())
  raw=b''.join((r['mode'].lstrip('0')+' '+r['path']).encode()+b'\0'+bytes.fromhex(r['sha']) for r in ordered)
  assert oid('tree',raw)==sha
 for sha,raw in metadata['raw_commits'].items():assert oid('commit',raw.encode())==sha
 def flat(sha,prefix=''):
  result={}
  for row in trees[sha]:
   path=prefix+row['path']
   if row['type']=='tree':
    sub=flat(row['sha'],path+'/');assert not(set(result)&set(sub));result.update(sub)
   else:
    assert row['type']=='blob' and path not in result;result[path]={k:row[k] for k in ('sha','mode','size')}
  return result
 product=flat(actual['product_tree']);oldbase=flat(actual['base_tree'])
 blobs=dict(base['blobs'])
 for sha,raw in extra['blobs'].items():
  assert sha not in blobs or blobs[sha]==raw
  blobs[sha]=raw
 for sha,raw in blobs.items():assert pin(raw.encode())['git_blob']==sha
 domains={'base':base['selected_paths']+extra['base_extra'],'product':extra['product_selected']}
 assert len(domains['base'])==150 and len(domains['product'])==161
 selected={}
 for name,rows in domains.items():
  inventory=product if name=='product' else oldbase
  assert len({r['path'] for r in rows})==len(rows)
  for row in rows:
   assert row['mode']=='100644' and inventory[row['path']]=={k:row[k] for k in ('sha','mode','size')}
   assert row['sha'] in blobs and len(blobs[row['sha']].encode())==row['size']
  selected[name]={r['path']:row for r,row in zip(rows,rows)}
 assert set(selected['base'])==set(actual['base_names'])|{'AGENTS.md'}
 assert len(actual['base_names'])==149
 expected={'deleted':63,'derived':6,'excluded':8,'old_paths':126,'paths':141,'selected':133,'source_files':160,'unchanged':109}
 assert actual['expected']==expected and len(actual['native_comparison'])==141 and len(actual['overlay'])==32
 assert len({r['path'] for r in actual['overlay']})==32
 for row in actual['overlay']:assert product[row['path']]['sha']==row['git_blob']
 for row in actual['native_comparison']:
  assert product[row['path']]=={'sha':row['git_blob'],'size':row['bytes'],'mode':row['mode']}
 assert len(actual['new_native_preimages'])==4
 pre=[]
 for path,p in actual['new_native_preimages'].items():
  assert oldbase[path]=={'sha':p['git_blob'],'mode':'100644','size':p['bytes']}
  assert pin(blobs[p['git_blob']].encode())=={k:p[k] for k in ('bytes','sha256','git_blob')}
  pre.append({'path':path,**p})
 def selected_bytes(path):return blobs[selected['product'][path]['sha']].encode()
 current=jsonb(selected_bytes('.github/hia-current-native-source-tuple.json'))
 common=jsonb(selected_bytes('.github/hia-common-source-tuple.json'))
 assert current==actual['current_tuple']
 assert common['current']['hepta_source']=={'commit':current['hepta_source'],'tree':current['hepta_source_tree'],'catalog_sha256':current['hepta_catalog']['sha256']}
 assert common['current']['bootstrap_distribution']=={'commit':current['hepta_distribution'],'tree':current['hepta_distribution_tree'],'parent':current['hepta_source']}
 assert current['hepta_source']=='ab64d469e4ea90e8196cc8e2c95c499dd3e90dd9' and current['hepta_source_tree']=='2333c1f60b154adc8512c117bd6ca19e76b72ccf'
 assert current['hepta_distribution']=='e8a5be5ee8da35f89abd7205ca7da2af1e03c105' and current['hepta_distribution_tree']=='b013f5220880fd9b579a657f894378d23d454f06'
 assert len(current['delivery'])==13 and len({v['path'] for v in current['delivery']})==13
 apis={k:json.loads(v) for k,v in jsonb(read(O/'fresh-commits.json')).items()}
 assert apis['D']['sha']==current['hepta_distribution'] and apis['D']['tree']['sha']==current['hepta_distribution_tree']
 assert [v['sha'] for v in apis['D']['parents']]==[current['hepta_source']]
 assert apis['P']['sha']==actual['product_commit'] and apis['P']['tree']['sha']==actual['product_tree']
 assert [v['sha'] for v in apis['P']['parents']]==[actual['product_parent']]
 assert actual['product_commit']=='b36db869ba25e1d33887e3f91f4cc6d0dad4d660'
 assert len(product)==29907
 runner=local['run_original_195_v2.py'].decode();ast.parse(runner)
 assert "report['author_and_terminal_elapsed_ns'])<=300000000000" in runner
 assert "actual['seconds']<=300" in runner and "g['seconds']<=60" in runner
 assert "child.wait(timeout=303)" in runner and "native_cold_owner_or_subreaper_receipt_claimed':False" in runner
 expected_controls={'full_reader':42,'full_transport':16,'sparse_reader':42,'sparse_transport':16,'paged_integration':12,'current_ci':21,'workflow_inverse':12,'single_working':26,'regular_materializer':8}
 assert assembly['source_control_counts']==expected_controls and sum(expected_controls.values())==195
 after={str(p):{'pin':pin(read(p)),'stamp':st(p)} for p in inputs}
 assert before==after
 report={'schema':'hepta.runtime.r9.actual-input-independent-source-review.v1','status':'SOURCE_INPUT_GO_NOT_195_OR_NATIVE_QUALIFICATION',
 'source_or_native_executed':False,'elapsed_ns':str(time.monotonic_ns()-START),'input':pin(local['complete-author-input.json']),
 'actual_author':pin(local['generate_r9_final_source_relation.py']),'reviewed_template':pin(template.encode()),
 'single_INPUT_assignment_complete_inverse_and_all_AST_equal':True,'unchanged_top_functions_and_classes':all_functions,
 'materializer_complete_two_edit_forward_inverse':assembly['original_materializer_complete_inverse_replacements'],
 'all_2580_tree_and_4_commit_objects_recomputed':True,'complete_product_count':len(product),'complete_product_bytes':sum(r['size'] for r in product.values()),
 'declared_sparse_inputs':{'base':150,'product':161,'full_controls':160,'sparse_controls':152,'complete_worktrees':False},
 'actual_counts':expected,'overlays':actual['overlay'],'all_four_native_preimages_full_bytes_equal_old_base':pre,
 'current_tuple':current,'common_tuple_pin':pin(selected_bytes('.github/hia-common-source-tuple.json')),
 'fresh_D_sole_F_and_product_sole_staged_commit_verified':True,'original_control_counts':expected_controls,
 'original_author_seconds':300,'original_module_seconds':60,'original_module_cleanup_seconds':3,'controller_terminal_wait_seconds':303,
 'controller_PASS_requires_actual_author_and_terminal_elapsed_at_most_300':True,
 'controller_native_cold_owner_or_subreaper_receipt_claimed':False,
 'all_nine_bundle_files_full_tar_matches':True,'source_bundle':assembly['archive'],'before':before,'after':after,
 'scope':'Approve only exact data/source preparation and original 195 invocation; no results inherited from R8, staged Rust, Formal, or delivery source.'}
 raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
 with (O/'review.json').open('xb') as f:f.write(raw)
 print(json.dumps({'status':report['status'],'report':pin(raw),'elapsed_ns':report['elapsed_ns']}),flush=True)
if __name__=='__main__':main()

