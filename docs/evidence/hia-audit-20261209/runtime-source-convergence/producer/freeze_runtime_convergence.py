"""Bind the complete converged Git source tree before running original gates."""
from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess

ROOT = Path('<audit-workspace>/runtime-convergence-39e-rtp')
EVIDENCE = Path('<audit-workspace>/audit-evidence/runtime/convergence-39e')
PARENT = '39e1f996e666b732466a0f33ccd184ec3e6d5bf4'


def git(*args,data=None):
    return subprocess.check_output(['git','-C',str(ROOT),*args],input=data)


def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}


def captured(path):
    before=path.lstat()
    assert path.resolve(strict=True)==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1
    fields=('st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    stamp=lambda value:tuple(getattr(value,key) for key in fields)
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK|os.O_NOFOLLOW)
    try:
        assert stamp(os.fstat(fd))==stamp(before)
        chunks=[];size=0
        while size<=before.st_size:
            raw=os.read(fd,min(1<<20,before.st_size+1-size))
            if not raw:break
            size+=len(raw);chunks.append(raw)
        raw=b''.join(chunks)
        assert len(raw)==before.st_size and stamp(os.fstat(fd))==stamp(before)==stamp(path.lstat())
        return raw,format(stat.S_IFREG|stat.S_IMODE(before.st_mode),'06o')
    finally:os.close(fd)


assert git('rev-parse','HEAD').decode().strip()==PARENT
regeneration=json.loads((EVIDENCE/'REGENERATION.json').read_bytes())
parent={}
for row in git('ls-tree','-rz',PARENT).split(b'\0'):
    if row:
        prefix,name=row.split(b'\t',1);mode,kind,oid=prefix.decode().split();assert kind=='blob'
        parent[name.decode()]={'mode':mode,'git_blob':oid}
restored={row['path']:row for row in regeneration['restored_inputs']}
generated={'hia/'+name:row for name,row in regeneration['generated'].items()}
assert len(parent)==8221 and len(restored)==239 and len(generated)==15
assert set(restored).isdisjoint(parent) and set(generated)<=parent.keys()
assert set(git('diff','--name-only',PARENT).decode().splitlines())==set(generated)
rows=[];changes=[];unchanged_bytes=0
for name in sorted(set(parent)|set(restored)):
    raw,mode=captured(ROOT/name);row={'path':name,'mode':mode,**identity(raw)}
    if name in restored:
        expected=restored[name]
        assert all(row[k]==expected[k] for k in ('mode','bytes','sha256','git_blob'))
    elif name in generated:
        expected=generated[name]
        assert all(row[k]==expected[k] for k in ('bytes','sha256','git_blob')) and mode==parent[name]['mode']
    else:
        assert row['mode']==parent[name]['mode'] and row['git_blob']==parent[name]['git_blob']
        unchanged_bytes+=len(raw)
    if name in restored or name in generated:
        oid=git('hash-object','-w','--stdin',data=raw).decode().strip();assert oid==row['git_blob'];changes.append(row)
    rows.append(row)
index_rows=b''.join((row['mode']+' '+row['git_blob']+'\t'+row['path']).encode()+b'\0' for row in changes)
git('update-index','-z','--index-info',data=index_rows)
tree=git('write-tree').decode().strip()
assert len(rows)==8460 and len(changes)==254
manifest={'schema':'hepta.runtime.converged-complete-source-manifest.v1','parent_commit':PARENT,
          'source_tree':tree,'files':rows,'file_count':len(rows),'bytes':sum(r['bytes'] for r in rows),
          'canonical_regular_single_link_all':True,'source_only':True}
manifest_path=EVIDENCE/'SOURCE_MANIFEST.json'
manifest_path.write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
body='''Compose parallel compiler providers with complete source capture and controls

Retain the actual 39e provider head, both fixed fc5e and 7d compiler campaigns,
all original native programs, exact source domains, image pins and deadlines.
Restore the 239 archive-control inputs, retain necessary-metadata refusal and
the corrected invocation fixture, and compose the descriptor-bound main-source
loaders through their complete original source and metadata inverses.

The original source producer regenerates all 2617 bindings and preparation.
The provider still reconstructs the exact 2609 and 2594 predecessor hashes.
No historical assertion or native qualification is transferred to this tree.
'''
message=EVIDENCE/'candidate-commit-message.txt';message.write_text(body)
git('-c','user.name=HIA audit candidate','-c','user.email=hia-audit@example.invalid',
    'commit','--file',str(message))
commit=git('rev-parse','HEAD').decode().strip()
assert git('rev-parse','HEAD^{tree}').decode().strip()==tree
assert git('rev-parse','HEAD^').decode().strip()==PARENT
assert not git('status','--porcelain=v1','--untracked-files=all')
raw_commit=git('cat-file','commit',commit)
import base64
result={'schema':'hepta.runtime.converged-source-candidate.v1','commit':commit,'tree':tree,
        'parent_commit':PARENT,'parent_tree':git('rev-parse',PARENT+'^{tree}').decode().strip(),
        'source_only':True,'files':len(rows),'bytes':manifest['bytes'],'changed':changes,
        'added_paths':239,'modified_paths':15,'unchanged_parent_paths':len(parent)-len(generated),
        'unchanged_parent_bytes':unchanged_bytes,'source_manifest':identity(manifest_path.read_bytes()),
        'raw_commit_base64':base64.b64encode(raw_commit).decode(),
        'raw_commit_bytes':len(raw_commit),'raw_commit_sha256':hashlib.sha256(raw_commit).hexdigest(),
        'complete_source_domain':2617,'full_assertion_gates_executed':False,
        'current_product_qualified':False,'native_campaigns_qualified':False,
        'original_inherited_300_second_job_qualified':False,'published_to_remote':False,'r19_included':False}
(EVIDENCE/'SOURCE_CANDIDATE.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({key:result[key] for key in ('commit','tree','parent_commit','files','bytes',
                                            'added_paths','modified_paths','source_manifest')},sort_keys=True))
