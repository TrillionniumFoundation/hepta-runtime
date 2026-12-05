#!/usr/bin/env python3
"""Read only already completed original observations; execute no controls."""
from pathlib import Path
import hashlib
import json
import os
import stat

OLD = Path('/home/runtime-workflow-relation-20261205-b1359-v1')
NEW = Path('/home/runtime-workflow-relation-20261205-b1359-v2')

def whole(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def physical(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        first=os.fstat(fd)
        assert stat.S_ISREG(first.st_mode) and first.st_nlink==1
        chunks=[]
        while True:
            part=os.read(fd,1<<20)
            if not part:break
            chunks.append(part)
        raw=b''.join(chunks)
        assert len(raw)==first.st_size and physical(first)==physical(os.fstat(fd))==physical(path.lstat())
        return raw,physical(first)
    finally:os.close(fd)

rows=[]
def add(path,name,expected=None):
    raw,stamp=read(path)
    if expected is not None:
        assert whole(raw)==expected['pin'],name
        assert stamp==expected['physical'],name
    rows.append({'path':name,'raw':raw.decode('utf-8'),'pin':whole(raw)})

for base,version in ((OLD,'v1'),(NEW,'v2')):
    folder=base/'evidence'/('step12-'+version)
    result_raw,_=read(folder/'RESULT.json')
    result=json.loads(result_raw)
    for name,original in result['originals'].items():
        if original.get('missing'):
            assert not (folder/name).exists()
            continue
        add(folder/name,'controls-'+version+'/'+name,original)
    for name in ('RESULT.json','SOURCE-BEFORE.json','SOURCE-AFTER.json'):
        add(folder/name,'controls-'+version+'/'+name)
    assert (folder/'SOURCE-BEFORE.json').read_bytes()==(folder/'SOURCE-AFTER.json').read_bytes()
    owner=json.loads((folder/'OWNER.json').read_bytes())
    req=(folder/'OWNER.json.request.json').read_bytes()
    assert owner['request_sha256']==hashlib.sha256(req).hexdigest()
    assert owner['cleanup']['observed_echild'] is True
    assert owner['cleanup']['leader_reaped'] is True
    assert owner['cleanup']['errors']==[] and owner['cleanup']['remaining_direct_children']==[]
    assert result['all_fixed_sources_unchanged'] is True
    if version=='v2':
        assert result['status']=='SOURCE_CONTROLS_PASS' and result['child']['result']['methods']==178
        assert [x['actual_counts'][0] for x in result['child']['result']['cases']]==[20,45,16,7,33,21,7,15,14]
    else:
        assert result['status']=='UNSETTLED' and result['owner']['returncode']==1
    for name in ('RUN.py','INTENT.json'):
        add(base/name,'controls-'+version+'/'+name)

record=json.loads((OLD/'ORIGINAL-ARTIFACT-READBACK.json').read_bytes())
for row in record['members']:
    p=OLD/'original-artifact'/row['path']
    raw,_=read(p)
    assert whole(raw)=={k:row[k] for k in ('bytes','sha256','blob')}
    add(p,'original-ci/artifact/'+row['path'])
for path,name in (
    ('ORIGINAL-ARTIFACT-READBACK.json','original-ci/ARTIFACT-READBACK.json'),
    ('ORIGINAL-15911641063.zip.base64','original-ci/ORIGINAL-15911641063.zip.base64'),
    ('original-installed-job.log','original-ci/ORIGINAL-INSTALLED-JOB.log'),
    ('original-modern.yml','original-modern-workflow.yml'),
    ('original-release.yml','original-release-workflow.yml'),
    ('original-test.py','original-test.py'),
    ('AUTHOR.py','AUTHOR.py'),
    ('SOURCE-RELATION.json','SOURCE-RELATION.json'),
    ('ORIGINAL-OWNER.py','ORIGINAL-OWNER.py')):
    add(OLD/path,name)
add(Path(__file__),'COLLECT.py')
assert len({r['path'] for r in rows})==len(rows)
(NEW/'COLLECTED.json').write_text(json.dumps(rows,ensure_ascii=False)+'\n')
manifest=[{'path':r['path'],**r['pin']} for r in rows]
(NEW/'COLLECTED-MANIFEST.json').write_text(json.dumps({'schema':'hepta.runtime.workflow-step12-original-full-readback.v1','files':manifest,'all_original_receipt_physical_and_bytes_equal':True,'native_product_execution':False,'controls_reexecuted':False},sort_keys=True,indent=2)+'\n')
print(json.dumps({'files':len(rows),'bytes':sum(r['pin']['bytes'] for r in rows),'unique_blobs':len({r['pin']['blob'] for r in rows})}))
