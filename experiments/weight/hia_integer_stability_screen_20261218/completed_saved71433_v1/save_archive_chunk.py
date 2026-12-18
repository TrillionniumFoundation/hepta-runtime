"""Save one immutable transport chunk, with exact hash and readback."""
from pathlib import Path
import base64,hashlib,json,os,stat,sys
ROOT=Path(__file__).resolve().parent/'original_archive_download';ROOT.mkdir(exist_ok=True)
meta=json.loads(sys.argv[1]);raw=base64.b64decode(sys.argv[2],validate=True)
assert meta['path']=='/tmp/wsp601614-hia-gamma34-saved71433-archives-20261218-v1/GAMMA34_SAVED71433_full.zip'
assert meta['size']==2308232 and meta['version']=='2050:43845237:2308232:1797605131197444120:1797605131197444120'
assert len(raw)==meta['next_offset']-meta['offset']==min(65536,2308232-meta['offset'])
assert meta['offset']%65536==0 and hashlib.sha256(raw).hexdigest()==meta['chunk_sha256']
part=ROOT/'GAMMA34_SAVED71433_full.zip.partial';identity=ROOT/'LOCAL_PART_IDENTITY.json'
if not part.exists():
    assert meta['offset']==0 and not identity.exists()
    fd=os.open(part,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.ftruncate(fd,2308232)
    st=os.fstat(fd);bind={'dev':st.st_dev,'inode':st.st_ino,'size':2308232,'source_version':meta['version']}
    with identity.open('x') as f:json.dump(bind,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
else:
    bind=json.loads(identity.read_bytes());fd=os.open(part,os.O_RDWR|os.O_NOFOLLOW)
try:
    st=os.fstat(fd);assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and (st.st_dev,st.st_ino,st.st_size)==(bind['dev'],bind['inode'],bind['size'])
    record=ROOT/('chunk-'+str(meta['offset']).zfill(8)+'.json')
    if record.exists():
        assert json.loads(record.read_bytes())['source']==meta and os.pread(fd,len(raw),meta['offset'])==raw
        print(json.dumps({'offset':meta['offset'],'already_verified':True}));raise SystemExit(0)
    done=0
    while done<len(raw):
        n=os.pwrite(fd,raw[done:],meta['offset']+done);assert n>0;done+=n
    os.fsync(fd);readback=os.pread(fd,len(raw),meta['offset']);assert readback==raw
    receipt={'source':meta,'local_part':bind,'sha256_readback':hashlib.sha256(readback).hexdigest()}
    with record.open('x') as f:json.dump(receipt,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
    print(json.dumps({'offset':meta['offset'],'bytes':len(raw),'verified':True}))
finally:os.close(fd)
