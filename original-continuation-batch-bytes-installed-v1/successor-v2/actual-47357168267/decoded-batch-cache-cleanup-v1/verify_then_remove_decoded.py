"""Remove only the verified decoded copy; keep the local original ZIP and Git carrier."""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import time

ROOT=Path(__file__).absolute().parent
WORK=ROOT.parent
ARCHIVE=WORK/'runtime-v2-batch-original-complete-v1/reader-artifact.zip'
DECODED=ARCHIVE.parent/'all-members'
FIELDS=('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def stamp(s):return tuple(getattr(s,f)for f in FIELDS)

def main():
    start=time.monotonic_ns()
    carrier=json.loads((ROOT/'carrier-index.fresh.json').read_bytes())
    commit=json.loads((ROOT/'custody-commit.fresh.json').read_bytes())
    report=json.loads((ROOT/'independent-readback.fresh.json').read_bytes())
    original_report=WORK/'runtime-v2-batch-original-independent-v1/complete-independent-readback.json'
    assert json.loads(original_report.read_bytes())==report
    assert pin(original_report.read_bytes())['git_blob']=='aaad5a1e8eda2c8d6beb32fc0e410abed1f6d398'
    assert commit['sha']=='15875a8e296978fc12e553f0efd5ceb06748a31e'
    files={row['filename']:row['sha']for row in commit['files']}
    prefix='original-continuation-batch-bytes-installed-v1/successor-v2/actual-47357168267/batch-failure-complete-readback-v2/'
    assert files[prefix+'original-reader-artifact-carrier/index.json']=='851bbc0a9674ee1eef841ab3786948ba3fd7a7eb'
    raw=ARCHIVE.read_bytes()
    assert pin(raw)==report['archive']
    assert {k:pin(raw)[k]for k in ('bytes','sha256')}==carrier['original_archive']
    offset=0
    for part in carrier['parts']:
        assert part['offset']==offset
        data=raw[offset:offset+part['decoded_bytes']]
        assert len(data)==part['decoded_bytes'] and hashlib.sha256(data).hexdigest()==part['decoded_sha256']
        encoded=base64.b64encode(data)+b'\n'
        assert pin(encoded)=={k:part[k]for k in ('bytes','sha256','git_blob')}
        assert files[prefix+'original-reader-artifact-carrier/'+part['path']]==part['git_blob']
        offset+=len(data)
    assert offset==len(raw)
    expected={r['path']:r for r in report['all_exporter_members']}
    actual={str(p.relative_to(DECODED)):p for p in DECODED.rglob('*')if p.is_file() or p.is_symlink()}
    assert set(actual)==set(expected) and len(actual)==349
    observed={}
    for name,path in sorted(actual.items()):
        before=path.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
        data=path.read_bytes()
        assert stamp(before)==stamp(path.lstat())
        assert pin(data)=={k:expected[name][k]for k in ('bytes','sha256','git_blob')}
        observed[name]={'pin':pin(data),'stamp':list(map(str,stamp(before)))}
    manifest={'schema':'hepta.runtime.decoded-copy-cleanup.v1','status':'ALL_MATCHED_BEFORE_REMOVAL',
        'custody_commit':commit['sha'],'carrier_index_git':'851bbc0a9674ee1eef841ab3786948ba3fd7a7eb',
        'prior_full_git_carrier_readback_preserved':True,'current_git_commit_file_pins_and_local_chunks_equal':True,
        'carrier_parts':len(carrier['parts']),'original_zip_retained':str(ARCHIVE),
        'original_zip':report['archive'],'only_removed_root':str(DECODED),
        'decoded_members':len(observed),'decoded_bytes':sum(x['pin']['bytes']for x in observed.values()),
        'removed_members':observed,'other_files_removed':False}
    (ROOT/'before-removal.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    for name,path in sorted(actual.items()):
        assert list(map(str,stamp(path.lstat())))==observed[name]['stamp']
        path.unlink()
    for path in sorted((p for p in DECODED.rglob('*')if p.is_dir()),key=lambda p:len(p.parts),reverse=True):
        assert not path.is_symlink();path.rmdir()
    DECODED.rmdir()
    assert ARCHIVE.is_file() and pin(ARCHIVE.read_bytes())==report['archive']
    manifest['status']='REMOVED_ONLY_REBUILDABLE_DECODED_COPY'
    manifest['elapsed_ns']=time.monotonic_ns()-start
    (ROOT/'cleanup.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in manifest.items()if k!='removed_members'},sort_keys=True))

if __name__=='__main__':main()
