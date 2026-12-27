"""Pinned public p50c data, bounded memory. No model executor is imported."""
from pathlib import Path
import ast,hashlib,io,json,os,struct,sys,time,urllib.request,zipfile

BASE='2fc06364715b967f1860aea9cf38778875588b17'
LOG='4d09ba6d6a7e891dd8063974dfe81b3d78e3494f'
MODEL='https://huggingface.co/Qwen/Qwen3.5-0.8B/resolve/'+BASE+'/model.safetensors-00001-of-00001.safetensors'
PUBLIC='https://raw.githubusercontent.com/RikiyaT/lm_understand-logs/'+LOG+'/exp8_math/runs/p50c/'
SIZE=1746942600
H,W=1024,3584
N=H*W*2
PATCH='edit/edit.npz'
DESC='edit/manifest.json'
MASK='work_notes/frozen_weights_manifest.json'
LAYERS=(15,19)
ROWS=(1024,1023)
COUNTS=(65260,64928)
BEFORE=('ef60d2c687bab19464dca9c8bfd7777e46ad226df0c9e25643b0bab04b5a1cca',
        '638eedeb701b94aa861f4438e615c07ec6c60ee703db1bfee2de577bb6498c3e')
AFTER=('82e2d733ea64feaeb4af93a1e065641d3df98b494a8b7576ef2f52e90fe2ee53',
       '8ef3c61bc36af113ad58e89dbb0a4a14dcba5a45cb750c15ab515c82ddd12eb2')
PINS={PATCH:'e92a92aafd1f1068b4fd94aa0fbe081ba3ddea2047ee7bcac7161d861be299e7',
      DESC:'83185c1db46e3dafb34af645f8c5ce033c09cc99d4512b9e1b8e3aba9d269225',
      MASK:'f0a76e3cbebce1dd373a2f5e351368f3fdb51be70c494109edf8adc5452f3564'}
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
HERE=Path(__file__).resolve().parent
sys.path.append(str(HERE.parent/'bridge'))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        while chunk:=f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def check(ok,why):
    if not ok:
        raise ValueError(why)


def response(url,offset=None,n=0):
    errors=[]
    for trial in range(3):
        headers={'Accept-Encoding':'identity'}
        if offset is not None:
            headers.update(Range=f'bytes={offset}-{offset+n-1}')
        try:
            stream=urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=75)
            wanted=f'bytes {offset}-{offset+n-1}/{SIZE}' if offset is not None else ''
            if offset is not None:
                check(stream.status==206 and stream.headers.get('Content-Range')==wanted,'range mismatch')
            else:
                check(stream.status==200,'invalid response')
            return stream
        except (TimeoutError,OSError) as exc:
            errors.append((type(exc).__name__,getattr(exc,'code',None)))
            time.sleep(trial+1)
    raise OSError('public input unavailable '+str(errors)) from None


def download(path,pin,url,offset=None):
    if path.exists():
        check(digest(path)==pin,'unexpected local asset')
        return
    path.parent.mkdir(exist_ok=True,parents=True,mode=0o700)
    partial=path.with_suffix('.partial')
    limit=1_000_000 if offset is None else N
    count=0
    with partial.open('xb') as out:
        try:
            with response(url,offset,N) as stream:
                while data:=stream.read(65536):
                    count+=len(data)
                    check(count<=limit,'length')
                    out.write(data)
            out.flush()
            if offset is not None:
                check(count==N,'short public span')
            check(digest(partial)==pin,'incorrect pinned input')
            os.link(partial,path)
        finally:
            partial.unlink(missing_ok=True)


def prepare(root):
    for path,pin in PINS.items():
        download(root/path,pin,PUBLIC+path)
    desc=json.loads((root/DESC).read_bytes())
    with response(MODEL,0,65536) as f:
        data=f.read(65537)
        check(len(data)==65536,'header size')
    length=int.from_bytes(data[:8],'little')
    check(length==59840,'revision')
    directory=json.loads(data[8:length+8])
    for j,k in enumerate(LAYERS):
        key=desc['tensors'][j]['name']
        info=directory[key]
        a,b=info['data_offsets']
        check(info['dtype']=='BF16' and info['shape']==[H,W] and b-a==N
              and 0<=a<b<=SIZE-length-8,'shape')
        download(root/f'span-{k}',BEFORE[j],MODEL,a+length+8)


def metadata(root):
    check(all(digest(root/k)==v for k,v in PINS.items()),'public inputs differ')
    m=json.loads((root/DESC).read_bytes())
    f=json.loads((root/MASK).read_bytes())
    check(len(m['tensors'])==m['changed_tensors']==2,'count')
    columns=[]
    for j,k in enumerate(LAYERS):
        stat=f[str(k)]
        ref=m['tensors'][j]
        sel=sorted(stat['selected_neurons'])
        check(len(set(sel))==len(sel)==64 and 0<=min(sel)<=max(sel)<W,'columns')
        check(ref['name']==stat['name']==f'model.language_model.layers.{k}.mlp.down_proj.weight'
              and ref['form']=='sparse' and ref['dtype']=='bfloat16'
              and ref['shape']==stat['shape']==[H,W]
              and ref['changed_columns']==64 and stat['changed_values']==65536
              and ref['changed_entries']==COUNTS[j] and ref['changed_rows']==ROWS[j]
              and ref['base_sha256']==BEFORE[j] and ref['edited_sha256']==AFTER[j],'metadata')
        file=root/f'span-{k}'
        check(file.stat().st_size==N and digest(file)==BEFORE[j],'source digest')
        columns.append(sel)
    return columns


def npy(f,kind,n):
    check(f.read(6)==b'\x93NUMPY','array')
    version=f.read(2)
    check(version in (b'\x01\0',b'\x02\0',b'\x03\0'),'format')
    size=int.from_bytes(f.read(2 if version[0]==1 else 4),'little')
    check(0<size<=1024,'header length')
    header=ast.literal_eval(f.read(size).decode('ascii'))
    check(header==dict(descr=kind,fortran_order=False,shape=(n,)),'invalid array header')


def pairs(file,j,n):
    with zipfile.ZipFile(file) as archive:
        expected=[f't{i}_{a}.npy' for i in range(2) for a in ('idx','val')]
        check(sorted(archive.namelist())==sorted(expected),'archive names')
        check(max(p.file_size for p in archive.infolist())<=350000,'member length')
        with archive.open(f't{j}_idx.npy') as a,archive.open(f't{j}_val.npy') as b:
            npy(a,'<i4',n)
            npy(b,'<u2',n)
            for start in range(0,n,256):
                k=min(256,n-start)
                x=struct.unpack('<%di'%k,a.read(4*k))
                y=struct.unpack('<%dH'%k,b.read(2*k))
                yield from zip(x,y,strict=True)
            check(a.read(1)==b.read(1)==b'','extra data')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    root=Path(sys.argv[1])
    prepare(root)
    sets=metadata(root)
    for i,n in enumerate(COUNTS):
        prev=-1
        count=0
        for index,v in pairs(root/PATCH,i,n):
            check(prev<index<H*W and index%W in sets[i] and v&0x7f80!=0x7f80,'record')
            count+=1
            prev=index
        check(count==n,'truncation')
    print(json.dumps(dict(counters=COUNTS,inputs=BEFORE,patch=PINS[PATCH])))
