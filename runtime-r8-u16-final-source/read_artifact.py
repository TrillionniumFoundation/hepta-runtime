from pathlib import Path, PurePosixPath
import ast,hashlib,json,re,stat,sys,time,urllib.request,zipfile,zlib
P=Path(__file__).resolve().parent
OLD=Path('/tmp/hia-r6-sparse-fix-a0c846c577cc-v1')
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def encode(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
def payload(root):
    index=json.loads((root/'.github/scripts/hia_runtime_fusion_source_relation.json').read_bytes())
    rows={}
    for n,item in enumerate(index['pages']):
        assert item['index']==n and item['path']==f'.github/scripts/hia_runtime_fusion_source_relation.pages/{n:04d}.json'
        raw=(root/item['path']).read_bytes();assert len(raw)<=1048576 and len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256']
        page=json.loads(raw);assert page['index']==n and len(page['files'])==item['files']
        assert not(set(rows)&set(page['files']))
        names=sorted(page['files']);assert names[0]==item['first'] and names[-1]==item['last'];rows.update(page['files'])
    logical=dict(index['header'],files=rows);raw=encode(logical)
    assert index['logical_relation']==dict(bytes=len(raw),files=len(rows),sha256=hashlib.sha256(raw).hexdigest())
    return logical,index
def replay(raw,edits,reverse):
    lines=raw.decode().splitlines(keepends=True)
    for e in reversed(edits):
        start,end=e['current_lines'if reverse else'native_lines'];want=e['current_text'if reverse else'native_text'];put=e['native_text'if reverse else'current_text']
        assert ''.join(lines[start:end])==want
        lines[start:end]=put.splitlines(keepends=True)
    return ''.join(lines).encode()

start=time.monotonic()
meta=json.loads((P/'r8v6-relation-artifact-meta.json').read_bytes())
assert meta['workflow_run']['id']==47235301301 and meta['workflow_run']['head_sha']=='ed5dff1fec198eca4659fd16ccedf28bd3d03ac2'
cap=json.loads((P/'r8v6-relation-download-private.json').read_bytes())
def get_cap(obj):
    if isinstance(obj,dict):
        if isinstance(obj.get('download_url'),str):return obj['download_url']
        for v in obj.values():
            value=get_cap(v)
            if value:return value
    elif isinstance(obj,list):
        for v in obj:
            value=get_cap(v)
            if value:return value
    return None
url=get_cap(cap);assert url
with urllib.request.urlopen(url,timeout=90)as response:
    raw=response.read(meta['size_in_bytes']+1)
assert len(raw)==meta['size_in_bytes'] and hashlib.sha256(raw).hexdigest()==meta['digest'].removeprefix('sha256:')
archive=P/'r8v6-relation-original.zip';assert not archive.exists();archive.write_bytes(raw)
members={};member_pins={}
with zipfile.ZipFile(archive)as z:
    for info in z.infolist():
        name=info.filename;path=PurePosixPath(name)
        assert not path.is_absolute() and '..'not in path.parts and name not in members and not info.is_dir()
        mode=info.external_attr>>16;assert not stat.S_ISLNK(mode)
        data=z.read(info);assert len(data)==info.file_size and zlib.crc32(data)&0xffffffff==info.CRC
        members[name]=data;member_pins[name]=dict(pin(data),crc32=info.CRC,zip_mode=mode)
assert 'complete-packet.json'in members and 'report.json'in members
packet=json.loads(members['complete-packet.json']);report=json.loads(members['report.json'])
assert report==packet['report'] and report['status']=='PASS' and report['tests_passed']==195
assert report['input']==json.loads((P/'r8v6-author-input.json').read_bytes())
expected_members={'complete-packet.json','report.json','derived-consumer.patch'}|{g['label']+suffix for g in report['groups'] for suffix in ['.stdout','.stderr']}
assert set(members)==expected_members
assert report['product_commit']=='4274432adce2458e2f232a825019ecd1071f1f9f' and report['product_tree']=='7b13a080175187741f78ea22b2b10dc23be5fc0d'
assert report['observer_outer_seconds']==300 and report['observer_module_seconds']==60 and report['seconds']<300
assert report['full_source_before']==report['full_source_after'] and report['sparse_source_before']==report['sparse_source_after']
assert len(report['full_source_before'])==152 and len(report['sparse_source_before'])==144
assert [x['expected_tests']for x in report['groups']]==[42,16,42,16,12,21,12,26,8]
for name,row in packet['files'].items():
    data=row['text'].encode();assert pin(data)=={k:row[k]for k in pin(data)} and data==members[name]
for group in report['groups']:
    out=members[group['label']+'.stdout'];err=members[group['label']+'.stderr']
    assert pin(out)==group['stdout'] and pin(err)==group['stderr'] and group['exit_code']==0 and not group['timed_out'] and group['seconds']<60 and group['pass']
    text=err.decode();cases=re.findall(r'^(test_[A-Za-z0-9_]+ \([^\r\n]+\)) \.\.\. ok$',text,re.M)
    assert cases==group['cases'] and len(cases)==len(set(cases))==group['expected_tests']
    assert re.findall(r'^Ran (\d+) tests? in [0-9.]+s$',text,re.M)==[str(group['expected_tests'])] and text.rstrip().endswith('OK')
derived=P/'r8v6-derived';assert not derived.exists();derived.mkdir()
for name,row in packet['derived'].items():
    data=row['text'].encode();assert pin(data)=={k:row[k]for k in pin(data)}
    target=derived/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data);target.chmod(row['mode'])
assert len(packet['derived'])==6
old,oldindex=payload(OLD/'r7-derived');new,newindex=payload(derived)
assert len(old['files'])==126 and len(new['files'])==133
unchanged=[n for n,row in old['files'].items()if new['files'].get(n)==row]
changed=[n for n,row in old['files'].items()if new['files'].get(n)!=row]
added=sorted(set(new['files'])-set(old['files']))
assert len(unchanged)==115 and len(changed)==11 and len(added)==7
assert set(changed+added)=={r['path']for r in report['input']['overlay']}
handoff=json.loads((P/'r8v6-complete-product-source-handoff.json').read_bytes())
handoff_files={r['path']:r for r in handoff['files']}
assert len(handoff_files)==18 and set(handoff_files)==set(changed+added)
for name,row in new['files'].items():
    if name in changed+added:
        current=handoff_files[name]['after']['text'].encode()
        assert dict(pin(current),mode=420)=={k:v for k,v in handoff_files[name]['after'].items()if k!='text'}
    else:
        base=P/'composed-reader-v1/base'/name
        current=base.read_bytes()
        assert dict(pin(current),mode=stat.S_IMODE(base.stat().st_mode))==report['original_inputs'][name]
    assert dict(pin(current),mode=420)==row['current']
    original=replay(current,row['native_to_current_edits'],True)
    assert (None if row['native']is None else dict(pin(original),mode=420))==row['native']
    if row['native']is None:assert original==b''
    assert replay(original,row['native_to_current_edits'],False)==current
for name,key in [('hia_native_prepare.py','reader_substitutions'),('test_hia_native_prepare.py','test_substitutions')]:
    path='.github/scripts/'+name;newraw=(derived/path).read_text();oldraw=(OLD/'r7-derived'/path).read_text();back=newraw
    for edit in reversed(report[key]):
        assert back.count(edit['after'])==edit['occurrences'];back=back.replace(edit['after'],edit['before'])
    if key=='reader_substitutions':
        for constant in ['FUSION_PRODUCT_MAP_PIN','FUSION_RELATION_LOGICAL_PIN','FUSION_RELATION_PAGE_PATHS']:
            def segment(s):
                n=next(x for x in ast.parse(s).body if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name)and t.id==constant for t in x.targets));return ast.get_source_segment(s,n)
            current=segment(back);previous=segment(oldraw);assert back.count(current)==1;back=back.replace(current,previous)
        functional=report['functional_consumer_successor']
        assert functional['after']==dict(bytes=73634,sha256='c3fdfd0bd4974f354776fa3af26142d9f203757d6d2676630b39923b5e81d147',git_blob='fe49aab5dc2a44b47b27887d9f3079d70e328c5e')
        assert pin(back.encode())==functional['after']
        for previous,current in reversed(functional['exact_edits']):
            assert back.count(current)==1;back=back.replace(current,previous)
        assert pin(back.encode())==functional['before']
        assert functional['metadata_only_change'] is False and functional['new_functional_consumer_change'] is True
        assert report['original_reader_whole_AST_preserved_after_explicit_successor_inverse'] is True
    if key=='test_substitutions':
        fixture=report['test_fixture_successor']
        assert pin(back.encode())==fixture['after']
        for previous,current in reversed(fixture['exact_edits']):
            assert back.count(current)==1;back=back.replace(current,previous)
        assert pin(back.encode())==fixture['before']
        assert report['original_tests_whole_AST_preserved'] is False and report['original_tests_whole_AST_preserved_after_explicit_fixture_inverse'] is True
    assert back==oldraw and ast.dump(ast.parse(back),include_attributes=False)==ast.dump(ast.parse(oldraw),include_attributes=False)
assert (derived/'.github/scripts/test_hia_native_prepare_transport.py').read_bytes()==(OLD/'r7-derived/.github/scripts/test_hia_native_prepare_transport.py').read_bytes()
for name,data in members.items():
    target=P/('r8v6-'+name);assert not target.exists();target.write_bytes(data)
receipt=dict(schema='hepta.runtime.r8-composed-workflow-relation-complete-independent-readback.v6',status='PASS',run=47235301301,job=144712708636,head='ed5dff1fec198eca4659fd16ccedf28bd3d03ac2',artifact=meta,archive=pin(raw),members=member_pins,decoded_bytes=sum(len(x)for x in members.values()),packet=pin(members['complete-packet.json']),report=pin(members['report.json']),groups=report['groups'],all_original_187_passed=True,new_regular_8_passed=True,source_before_after_equal=True,lossless_python_integer_comparison=True,full_source_members=152,sparse_source_members=144,logical_relation=newindex['logical_relation'],old_logical_relation=oldindex['logical_relation'],unchanged_old_rows=unchanged,updated_old_rows=changed,added_rows=added,complete_consumer_and_test_inverse_equal=True,original_transport_test_whole_bytes_equal=True,reader_seconds=time.monotonic()-start,native_or_installed_qualified=False)
(P/'r8v6-independent-artifact-readback.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status='PASS',controls=195,control_seconds=report['seconds'],readback=pin((P/'r8v6-independent-artifact-readback.json').read_bytes()),packet=receipt['packet'],report=receipt['report'],zip_members=len(members),decoded_bytes=receipt['decoded_bytes'],relation=newindex['logical_relation'],derived=report['derived_pins'])))
