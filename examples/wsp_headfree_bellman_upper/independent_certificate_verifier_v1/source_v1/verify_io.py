"""Independent bounded stdlib IO/format primitives; imports no producer code."""
from pathlib import Path,PurePosixPath
from fractions import Fraction
import gzip,hashlib,io,json,math,os,stat,struct,zipfile
MAX=16*1024*1024
BITS=16384
WORLDS=tuple("%s_%02d"%(s,i) for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
def require(ok,tag):
    if not ok:raise ValueError(tag)
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def identity(raw):return {"bytes":len(raw),"sha256":digest(raw)}
def structured_digest(x):return digest(canonical(x).encode("utf-8"))
def parse(raw):
    def pairs(items):
        d={}
        for k,v in items:
            require(k not in d,"DUPLICATE_KEY");d[k]=v
        return d
    def constant(_):raise ValueError("NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
def exact_string(x):
    require(type(x) is str and 0<len(x)<=8192,"RATIONAL_STRING")
    v=Fraction(x);require(str(v)==x,"CANONICAL_RATIONAL");return bounded(v)
def bounded(v):
    require(type(v) is Fraction and v.numerator.bit_length()<=BITS and
            v.denominator.bit_length()<=BITS,"RATIONAL_BIT_LIMIT")
    return v
def stored(x):
    require(type(x) in (int,float),"WORD_TYPE")
    v=float(x);require(math.isfinite(v),"FINITE_WORD")
    if type(x) is int:require(int(v)==x,"EXACT_INTEGER_WORD")
    numerator,denominator=v.as_integer_ratio()
    return Fraction(numerator,denominator)
def integer(x,low,high):
    require(type(x) is int and low<=x<=high,"INTEGER_RANGE");return x
def snapshot(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def rel(name):
    p=PurePosixPath(name)
    require(type(name) is str and not p.is_absolute() and ".." not in p.parts
            and str(p)==name and name not in ("","."),"RELATIVE_ROLE")
    return p
def regular(path,pin,cap=MAX):
    path=Path(path);require(path.is_absolute(),"ABSOLUTE_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size==pin["bytes"]
                and 0<=before.st_size<=cap,"REGULAR_SIZE")
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read(cap+1)
        require(snapshot(before)==snapshot(os.fstat(fd))==snapshot(path.lstat()),
                "INPUT_IDENTITY_CHANGED")
        require(identity(raw)==pin,"INPUT_HASH")
        return raw
    finally:os.close(fd)
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,value):
    raw=(canonical(value)+"\n").encode("utf-8")
    require(len(raw)<=MAX,"OUTPUT_FILE_LIMIT")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    syncdir(Path(path).parent);return identity(raw)
def action_hash(actions):
    return digest(b"".join(struct.pack("<q",integer(a,0,5)) for a in actions))
def vector_summary(values):
    require(len(values)>0,"NONEMPTY_VECTOR")
    return {"count":len(values),"minimum_exact":str(min(values)),
      "maximum_exact":str(max(values)),"root_exact":str(values[0]),
      "negative":sum(x<0 for x in values),"zero":sum(x==0 for x in values),
      "positive":sum(x>0 for x in values),
      "exact_vector_sha256":structured_digest([str(x) for x in values])}
class FramedHash:
    def __init__(self,tag):
        self.hash=hashlib.sha256();self.count=0;self.add({"tag":tag})
    def add(self,row):
        raw=canonical(row).encode("utf-8")
        self.hash.update(struct.pack("<Q",len(raw)));self.hash.update(raw);self.count+=1
    def result(self):
        return {"records":self.count,"sha256":self.hash.hexdigest(),
                "encoding":"u64le length then canonical UTF-8 JSON"}
def add(c,key,n=1):
    require(type(n) is int and n>=0,"COUNTER_INCREMENT")
    c[key]=c.get(key,0)+n

class Inputs:
    """One original whole ZIP hash; selected roles only; no full extraction."""
    def __init__(self,archive,public_root,manifest,selection,counts,deadline):
        self.path=Path(archive);self.public=Path(public_root)
        self.manifest=manifest;self.expected=selection["files"]
        self.c=counts;self.check=deadline;self.seen=set()
        self.fd=None;self.stream=None;self.z=None
        allfiles=manifest["files"]
        names=set(selection["pins"]["selected_globals"])
        for w in WORLDS:
            names.add("worlds/"+w+".json")
            names.update("private/"+w+"/"+n for n in
                         ("INPUTS.json","learned_VALUES.json","independent_VALUES.json"))
        require(set(self.expected)==names and len(names)==134 and
                sum(self.expected[n]["bytes"] for n in names)==32227834,
                "EXACT_134_INPUT_ROLES")
        require(all(allfiles[n]==p for n,p in self.expected.items()),"ORIGINAL_SUBSET")
        all_private={n for n in allfiles if n.startswith("private/")}
        require(len(allfiles)==232 and len(all_private)==192,"ORIGINAL_232_192")
        require(manifest["archives"]["PRIVATE_ORIGINALS.zip"]==selection["private_zip"],
                "ORIGINAL_ARCHIVE_OWNER")
        rootst=self.public.lstat();require(stat.S_ISDIR(rootst.st_mode),"PUBLIC_ROOT")
        self.root_id=(rootst.st_dev,rootst.st_ino,rootst.st_mode)
        try:
            self.fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW);st=os.fstat(self.fd)
            pin=selection["private_zip"]
            require(stat.S_ISREG(st.st_mode) and st.st_size==pin["bytes"],"ZIP_EXTENT")
            self.archive_id=snapshot(st);hh=hashlib.sha256()
            add(counts,"original_zip_hash_started")
            with os.fdopen(os.dup(self.fd),"rb") as stream:
                while True:
                    deadline();b=stream.read(1024*1024)
                    if not b:break
                    hh.update(b);add(counts,"original_zip_bytes_hashed",len(b))
            require(hh.hexdigest()==pin["sha256"],"ORIGINAL_ZIP_HASH")
            add(counts,"original_zip_hash_completed");self.stable()
            self.stream=os.fdopen(os.dup(self.fd),"rb");self.stream.seek(0)
            self.z=zipfile.ZipFile(self.stream);info=self.z.infolist()
            require(len(info)==192 and {x.filename for x in info}==all_private,
                    "ORIGINAL_ZIP_MEMBERS")
            self.members={}
            for z in info:
                rel(z.filename)
                require(z.filename not in self.members and not z.is_dir() and
                        not z.flag_bits&1 and z.compress_type in (0,8) and
                        stat.S_IFMT(z.external_attr>>16) in (0,stat.S_IFREG) and
                        z.file_size==allfiles[z.filename]["bytes"],"REGULAR_ZIP_MEMBER")
                self.members[z.filename]=z
            add(counts,"original_zip_central_entries",len(info))
        except BaseException:
            self.close();raise
    def stable(self):
        require(snapshot(os.fstat(self.fd))==self.archive_id==
                snapshot(self.path.lstat()),"ARCHIVE_CHANGED")
        st=self.public.lstat()
        require((st.st_dev,st.st_ino,st.st_mode)==self.root_id,"PUBLIC_ROOT_CHANGED")
    def read(self,name):
        self.check();rel(name)
        require(name in self.expected and name not in self.seen,"READ_ONCE_ROLE")
        pin=self.expected[name];require(pin["bytes"]<=MAX,"MEMBER_LIMIT")
        add(self.c,"original_payload_reads_started")
        if name.startswith("private/"):
            self.stable();add(self.c,"original_private_reads_started")
            with self.z.open(self.members[name]) as stream:raw=stream.read(pin["bytes"]+1)
            require(identity(raw)==pin,"PRIVATE_MEMBER_HASH")
            add(self.c,"original_private_CRC_and_hash_completed");self.stable()
        else:
            raw=regular(self.public/name,pin);add(self.c,"original_public_reads_completed")
        self.seen.add(name);add(self.c,"original_payload_reads_completed")
        add(self.c,"original_payload_bytes",len(raw));add(self.c,"original_JSON_decodes_started")
        value=parse(raw);add(self.c,"original_JSON_decodes_completed")
        self.check();return value
    def finish(self):
        require(self.seen==set(self.expected),"COMPLETE_ORIGINAL_SELECTION");self.stable()
    def close(self):
        if self.z is not None:self.z.close();self.z=None
        if self.stream is not None:self.stream.close();self.stream=None
        if self.fd is not None:os.close(self.fd);self.fd=None

def read_certificate(root,ordinal,pins,c,check):
    name="private/%02d_ORACLE.json.gz"%ordinal
    check();add(c,"certificate_reads_started")
    raw=regular(Path(root)/name,pins[name])
    add(c,"certificate_compressed_bytes",len(raw))
    with gzip.GzipFile(fileobj=io.BytesIO(raw),mode="rb") as stream:
        unpacked=stream.read(MAX+1)
    require(len(unpacked)<=MAX,"PROOF_DECOMPRESSION_CAP")
    add(c,"certificate_gzip_decodes_completed");add(c,"certificate_plain_bytes",len(unpacked))
    require(c["certificate_plain_bytes"]<=64*1024*1024,"TOTAL_PROOF_JSON_CAP")
    value=parse(unpacked);add(c,"certificate_reads_completed");check()
    return value
