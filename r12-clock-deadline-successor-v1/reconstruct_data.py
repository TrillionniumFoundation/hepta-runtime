"""Verify both complete evidence archives. Never execute archived programs."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def verify(directory, index_name):
    index=json.loads((directory/index_name).read_bytes())
    chunks=[];offset=0
    for part in index['carriers']:
        raw=(directory/part['path']).read_bytes()
        assert pin(raw)==part['carrier'] and part['offset']==offset
        assert raw.endswith(b'\n') and b'\n' not in raw[:-1]
        decoded=base64.b64decode(raw[:-1],validate=True)
        assert pin(decoded)==part['decoded']
        chunks.append(decoded);offset+=len(decoded)
    archive=b''.join(chunks)
    assert pin(archive)==index['archive']
    rows=[]
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:
        for entry in tar:
            assert entry.isreg() and not entry.name.startswith('/') and '..' not in PurePosixPath(entry.name).parts
            raw=tar.extractfile(entry).read()
            assert len(raw)==entry.size
            rows.append({'path':entry.name,**pin(raw)})
    assert rows==[{k:row[k] for k in ('path','bytes','sha256','git_blob')} for row in index['members']]
    assert len({r['path'] for r in rows})==len(rows)
    return {'index':index_name,'archive':index['archive'],'members':len(rows),'decoded_bytes':sum(row['bytes'] for row in rows),'all_complete_bytes_equal':True}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('directory',type=Path);args=parser.parse_args()
    print(json.dumps({'status':'PASS_COMPLETE_DATA_RECONSTRUCTION','archives':[verify(args.directory,n) for n in ['INDEX.json','SUPPLEMENT_INDEX.json']],'archived_programs_executed':False},indent=2))
