"""Create-only local extraction of exactly four frozen WSP31 input members.
No network, cloud client, solver, model, NumPy import or NPZ deserialization.
"""
from pathlib import Path
import datetime
import hashlib
import io
import json
import os
import stat
import traceback
import zipfile

CONFIG = json.loads(r'''{"root":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1","archive":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/recovered_cloud_outputs_v1/wsp31_qvi_private_evidence.zip","archive_bytes":2533292,"archive_sha256":"041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe","files":[{"bytes":1181417,"name":"trained_raw__baseline.npz","sha256":"3fd868a5c6cb366759f2f0dc1e64279f508585ad0a5f59b26c36958fc4f11a7b","member":"private_run/trained_raw__baseline.npz"},{"bytes":111561,"name":"trained_raw__selection.json","sha256":"c9b3c7335740bd0ebb04225ceaa2a95ef25c342daf875c2aa5746f951bb7dbc9","member":"private_run/trained_raw__selection.json"},{"bytes":1177444,"name":"trained_anchored_folded__baseline.npz","sha256":"99242d1911394e0116d07b5f091c4787b6eaf382fe2ee17b057a67b66ca3ce4c","member":"private_run/trained_anchored_folded__baseline.npz"},{"bytes":134493,"name":"trained_anchored_folded__selection.json","sha256":"986a00a3e230e8786ee87ba7d6036a6b3e364468527d8e22960e6820a4bff59c","member":"private_run/trained_anchored_folded__selection.json"}],"manifest":{"schema":"hepta-private-input-manifest-v1","owning_task":"wsp31-label-repair-kaggle-20261214-5177-v1","is_private":true,"license_name":"copyright-authors","total_bytes":2604915,"files":[{"name":"trained_raw__baseline.npz","path":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1/private_inputs/trained_raw__baseline.npz","bytes":1181417,"sha256":"3fd868a5c6cb366759f2f0dc1e64279f508585ad0a5f59b26c36958fc4f11a7b"},{"name":"trained_raw__selection.json","path":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1/private_inputs/trained_raw__selection.json","bytes":111561,"sha256":"c9b3c7335740bd0ebb04225ceaa2a95ef25c342daf875c2aa5746f951bb7dbc9"},{"name":"trained_anchored_folded__baseline.npz","path":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1/private_inputs/trained_anchored_folded__baseline.npz","bytes":1177444,"sha256":"99242d1911394e0116d07b5f091c4787b6eaf382fe2ee17b057a67b66ca3ce4c"},{"name":"trained_anchored_folded__selection.json","path":"/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1/private_inputs/trained_anchored_folded__selection.json","bytes":134493,"sha256":"986a00a3e230e8786ee87ba7d6036a6b3e364468527d8e22960e6820a4bff59c"}]}}''')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def need(ok, message):
    if not ok:
        raise ValueError(message)

def save(path, value):
    body=(json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+'\n').encode()
    with path.open('xb') as stream:
        stream.write(body)
    os.chmod(path, 0o600)
    return {'bytes':len(body), 'sha256':sha(body)}

def identity(path):
    raw=path.read_bytes()
    info=path.stat()
    return {'bytes':len(raw), 'sha256':sha(raw),
            'mode':stat.S_IMODE(info.st_mode), 'uid':info.st_uid,
            'link_count':info.st_nlink}

def main():
    os.umask(0o077)
    root=Path(CONFIG['root'])
    need(root==Path(__file__).parent.resolve(strict=True), 'Task root differs')
    need(root.is_dir() and not root.is_symlink(), 'Task root must be a directory')
    need(root.stat().st_uid==os.getuid(), 'Task root owner differs')
    attempt=root/'EXTRACTION_ATTEMPT.json'
    save(attempt, {'schema':'wsp31-label-local-input-extraction-attempt-v1',
                  'request_id':CONFIG['manifest']['owning_task'],
                  'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'no_automatic_retry':True})
    result={'schema':'wsp31-label-local-input-extraction-v1',
            'request_id':CONFIG['manifest']['owning_task'],
            'network_requests':0,'cloud_uploads':0,'plans':0,'cloud_evaluations':0,
            'scientific_model_calls':0,'solver_calls':0,'array_deserializations':0,
            'old_test_members_read':0, 'full_zip_bytes_transmitted':0,
            'selected_member_count':4, 'selected_member_bytes':2604915,
            'license_metadata':'copyright-authors; preserves existing author rights, no additional license grant',
            'source_sha256':sha(Path(__file__).read_bytes()), 'status':'FAILED'}
    try:
        archive_path=Path(CONFIG['archive'])
        need(archive_path.is_absolute() and archive_path.resolve(strict=True)==archive_path,
             'Archive path must be canonical and symlink-free')
        fd=os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1, 'Archive is not a single regular file')
            need(before.st_size==CONFIG['archive_bytes'], 'Archive byte count differs')
            archive_raw=stream.read(CONFIG['archive_bytes']+1)
            after=os.fstat(stream.fileno())
            need(all(getattr(before,k)==getattr(after,k) for k in
                ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'Archive changed while reading')
        need(len(archive_raw)==CONFIG['archive_bytes'] and sha(archive_raw)==CONFIG['archive_sha256'],
             'Complete original private archive identity differs')
        result['original_archive']={'bytes':len(archive_raw),'sha256':sha(archive_raw)}
        verified=[]
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
            infos=archive.infolist()
            names=[info.filename for info in infos]
            need(len(names)==len(set(names)), 'Duplicate ZIP member')
            for row in CONFIG['files']:
                info=archive.getinfo(row['member'])
                need(not info.is_dir() and not (info.flag_bits & 1), 'Unexpected ZIP member kind')
                need(info.file_size==row['bytes'], 'Selected member length differs')
                body=archive.read(info)
                need(len(body)==row['bytes'] and sha(body)==row['sha256'], 'Selected member identity differs')
                verified.append((row,body))
        need(sum(len(body) for row,body in verified)==2604915, 'Total selected bytes differ')
        input_root=root/'private_inputs'
        input_root.mkdir(mode=0o700,exist_ok=False)
        result['files']=[]
        for row,body in verified:
            path=input_root/row['name']
            with path.open('xb') as stream:
                stream.write(body)
            os.chmod(path,0o600)
            ident=identity(path)
            need(ident['bytes']==row['bytes'] and ident['sha256']==row['sha256']
                 and ident['mode']==0o600 and ident['uid']==os.getuid() and ident['link_count']==1,
                 'Persisted selected member differs')
            result['files'].append({'member':row['member'],'name':row['name'],**ident})
        need(sorted(p.name for p in input_root.iterdir())==sorted(row['name'] for row in CONFIG['files']),
             'Additional private input exists')
        result['manifest']={'name':'PRIVATE_INPUT_MANIFEST.json',
                            **save(root/'PRIVATE_INPUT_MANIFEST.json',CONFIG['manifest'])}
        result['input_directory_mode']=stat.S_IMODE(input_root.stat().st_mode)
        result['status']='FOUR_MEMBERS_VERIFIED_AND_SAVED_LOCAL_ONLY'
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),
                         'traceback':traceback.format_exc()}
    result['completed_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
    result['receipt_identity']=None
    save(root/'EXTRACTION_RECEIPT.json',result)
    print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
    return 0 if result['status']=='FOUR_MEMBERS_VERIFIED_AND_SAVED_LOCAL_ONLY' else 1

if __name__=='__main__':
    raise SystemExit(main())
