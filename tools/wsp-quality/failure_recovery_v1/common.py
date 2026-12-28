"""Host custody/serialization only. This module contains no tensor arithmetic."""
import hashlib, json, os, stat, struct
from pathlib import Path


def need(ok, message):
    if not ok: raise RuntimeError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def loads(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, 'duplicate JSON key')
            out[key] = value
        return out
    def invalid(value): raise ValueError('nonfinite JSON')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)+'\n').encode()

def read_regular(path, limit=8*1024*1024):
    path = Path(path)
    need(path.resolve() == path, 'symlink path refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'independent regular file required')
        need(0 <= before.st_size <= limit, 'read byte limit')
        chunks=[]; count=0
        while True:
            raw=os.read(fd,min(65536,limit-count+1))
            if not raw: break
            count+=len(raw);need(count<=limit,'read growth limit');chunks.append(raw)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns), 'file changed during read')
        return b''.join(chunks)
    finally: os.close(fd)

def pin(raw): return {'bytes':len(raw),'sha256':sha(raw)}

def checked_file(path, identity):
    raw=read_regular(path,max(identity['bytes'],1))
    need(pin(raw)=={k:identity[k] for k in ('bytes','sha256')}, 'file identity mismatch: '+str(path))
    return raw

class Writer:
    """All Python output has a pre-write 4 MiB aggregate reservation."""
    def __init__(self, root):
        self.root=Path(root); self.total=0; self.sizes={}
    def path(self,name):
        p=Path(name);need(not p.is_absolute() and '..' not in p.parts and name!='', 'output path')
        return self.root/p
    def reserve(self,name,n):
        need(type(n) is int and n>=0,'output length')
        size=self.sizes.get(name,0)+n
        need(size<=2*1024*1024 and self.total+n<=4*1024*1024,'Python output reservation exceeded')
        self.sizes[name]=size;self.total+=n
    def put(self,name,raw):
        self.reserve(name,len(raw));p=self.path(name);p.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            view=memoryview(raw)
            while view:
                n=os.write(fd,view);need(n>0,'short write');view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)
        need(read_regular(p,2*1024*1024)==raw,'output full readback mismatch')
        return pin(raw)
    def obj(self,name,value):return self.put(name,encoded(value))
    def append(self,name,raw):
        self.reserve(name,len(raw));p=self.path(name)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            view=memoryview(raw)
            while view:
                n=os.write(fd,view);need(n>0,'short append');view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)
    def fsync_root(self):
        for directory in (self.root,self.root.parent):
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:os.fsync(fd)
            finally:os.close(fd)

