"""Small immutable input codec; only stored words, no NumPy or model import."""
from pathlib import Path
import ast,hashlib,io,json,math,struct,zipfile

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)
def digest(value):return sha(canonical(value).encode())

def bound(path,spec):
    path=Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():raise ValueError('absolute regular input')
    raw=path.read_bytes()
    if len(raw)!=spec['bytes'] or sha(raw)!=spec['sha256']:raise ValueError('immutable file identity')
    return raw

def archive(path,spec):
    raw=bound(path,spec);z=zipfile.ZipFile(io.BytesIO(raw));names=z.namelist()
    if len(names)!=len(set(names)) or set(names)!=set(spec['members']):raise ValueError('exact archive member set')
    answer={}
    for name in names:
        if z.getinfo(name).is_dir() or z.getinfo(name).file_size>16000000:raise ValueError('archive member domain')
        data=z.read(name);wanted=spec['members'][name]
        if wanted is not None and dict(bytes=len(data),sha256=sha(data))!=wanted:raise ValueError('archive member identity')
        answer[name]=data
    return answer

def npy(raw,shape,dtype):
    if raw[:6]!=b'\x93NUMPY':raise ValueError('NPY magic')
    if raw[6:8]==b'\x01\x00':start=10;n=struct.unpack('<H',raw[8:10])[0]
    elif raw[6:8]==b'\x02\x00':start=12;n=struct.unpack('<I',raw[8:12])[0]
    else:raise ValueError('bounded NPY version')
    header=ast.literal_eval(raw[start:start+n].decode('latin1'));body=raw[start+n:]
    if header!={'descr':dtype,'fortran_order':False,'shape':shape}:raise ValueError('NPY shape/layout')
    if dtype not in ('<f8','<i8') or len(body)!=math.prod(shape)*8:raise ValueError('NPY extent')
    rows=list(struct.iter_unpack('<'+('d' if dtype=='<f8' else 'q')*shape[-1],body))
    if dtype=='<f8' and any(not math.isfinite(x) for r in rows for x in r):raise ValueError('finite cached words')
    return rows,body

def packed_rows(rows):return b''.join(struct.pack('<'+'d'*len(row),*row) for row in rows)
