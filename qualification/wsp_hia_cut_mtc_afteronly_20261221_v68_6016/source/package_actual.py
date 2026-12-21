"""After-only retention; no reference/target imports or numerical replay."""
from pathlib import Path
import hashlib
import json
import os
import time
import zipfile

B=Path(__file__).resolve().parent
A=Path('/tmp/wsp601614-saved-cut-mtc-afteronly-20261221-v1')
R=Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
D=Path('/tmp/wsp601614-mtc-actual-retention-20261221-v1')

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    c0,w0=time.process_time_ns(),time.monotonic_ns()
    D.mkdir(mode=0o700,exist_ok=True)
    payload={}
    for path in sorted(A.rglob('*')):
        if path.is_file(): payload['actual/'+str(path.relative_to(A))]=path.read_bytes()
    for path in sorted((B/'CLAIM_V1').iterdir()):
        if path.is_file(): payload['claim/'+path.name]=path.read_bytes()
    preparation=['PROTOCOL_FROZEN.json','REQUEST_FROZEN.json','READY_FOR_ROOT_REVIEW.json',
      'METHOD_FOR_REVIEW_ZH.md','freeze_preparation.py','Hepta_Cut_MTC_AfterOnly_Source_Preparation.private.zip',
      'PREPARATION_PACKAGE_BYTE_REVIEW.json','LIBRARY_CREATE_ORIGINAL.json','PREPARATION_LIBRARY_RETENTION.json']
    for name in preparation: payload['preparation/'+name]=(B/name).read_bytes()
    for path in sorted((B/'source').glob('*.py')): payload['preparation/source/'+path.name]=path.read_bytes()
    for name in ['V68_HIA_MTC_Root_Admission.json','V68_HIA_MTC_Root_Tool_Originals.json']:
        payload['root/'+name]=(R/name).read_bytes()
    for name in ['ACTUAL_COMPLETE_BYTE_REVIEW.json','Hepta_HIA_9093_MTC_Independent_AfterOnly_Actual_ZH.md']:
        payload['closeout/'+name]=(B/'actual_closeout'/name).read_bytes()
    payload['closeout/after_only.py']=(B/'after_only.py').read_bytes()
    payload['closeout/package_actual.py']=Path(__file__).read_bytes()
    manifest={'schema':'hepta.MTC9093.full-new-actual-originals.v1',
      'original_dependency_library_id':'libfile_fde3_f-c772f02c8b58819191d6d663093efbc1_8da960a3c0b48191a74898256d846263',
      'new_scientific_calls_by_retention':0,
      'files':[{'path':k,'bytes':len(v),'sha256':sha(v)} for k,v in sorted(payload.items())]}
    payload['PACKAGE_MANIFEST.json']=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
    out=D/'Hepta_HIA_9093_MTC_AfterOnly_Actual_Full_Originals.private.zip'
    with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
        for k,v in sorted(payload.items()): z.writestr(k,v)
    os.chmod(out,0o600)
    with zipfile.ZipFile(out) as z:
        assert len(z.infolist())==len(payload)
        for k,v in payload.items(): assert z.read(k)==v
    raw=out.read_bytes()
    review={'archive_path':str(out),'bytes':len(raw),'sha256':sha(raw),'members':len(payload),
      'uncompressed_payload_bytes':sum(map(len,payload.values())),'all_CRC_SHA_and_full_readback':True,
      'new_reference_or_native_calls':0,'retention_CPU_ns':time.process_time_ns()-c0,
      'retention_wall_ns':time.monotonic_ns()-w0}
    p=B/'actual_closeout/ACTUAL_ARCHIVE_BYTE_REVIEW.json'
    with open(p,'x') as f: json.dump(review,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(review,sort_keys=True))

if __name__=='__main__': main()
