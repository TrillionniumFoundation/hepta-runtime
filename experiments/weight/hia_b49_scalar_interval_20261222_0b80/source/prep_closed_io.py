"""Create-only, pin-closed I/O for the separate saved-interval input event."""
import hashlib
import os
from pathlib import Path
import re
import resource
import stat
import sys
import time

MIB=1<<20


def need(ok,message):
    if not ok:raise ValueError(message)


def identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,
            s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class ClosedIO:
    def __init__(self,protocol,start,bootstrap,claim_bytes):
        self.p=protocol;self.start=start;self.root=Path(protocol['root'])
        self.out=self.root/'prepared_inputs'
        pins=list(protocol['sources'].values())+[protocol['driver'],protocol['generated_hia'],
            protocol['host_snapshot']]+protocol['case_reports']
        pins += [protocol['source_event'][k] for k in
                 ('h_terminal','protocol','result','terminal','manifest','aggregate')]
        self.allowed={}
        for pin in pins:
            need(set(pin)=={'path','bytes','sha256'} and type(pin['path']) is str and
                 Path(pin['path']).is_absolute() and str(Path(pin['path']))==pin['path'] and
                 type(pin['bytes']) is int and 0<=pin['bytes']<=MIB and
                 re.fullmatch('[0-9a-f]{64}',pin['sha256']) is not None,'finite full-pin read allowlist')
            need(pin['path'] not in self.allowed,'unique read allowlist pathname')
            self.allowed[pin['path']]=pin
        self.case_paths={r['path'] for r in protocol['case_reports']}
        self.source_paths={r['path'] for r in protocol['sources'].values()}|{protocol['driver']['path']}
        self.reads=list(bootstrap);self.files=[];self.output_paths={}
        self.read_bytes=sum(x['bytes'] for x in bootstrap)
        self.read_precharged_bytes=self.read_bytes
        self.metadata_bytes=sum(x['bytes'] for x in bootstrap if x['kind']=='metadata')
        self.source_bytes=sum(x['bytes'] for x in bootstrap if x['kind']=='source')
        self.saved_report_bytes=0;self.write_bytes=claim_bytes;self.claim_bytes=claim_bytes
        self.created=False;self.active_write=None;self.write_attempts=0;self.finished=False
        self.directories={str(self.root),str(self.root.parent),str(self.out)}
        sys.addaudithook(self.audit)
        self.out.mkdir(mode=0o700);self.created=True;self.sync()

    def tick(self):
        u=resource.getrusage(resource.RUSAGE_SELF)
        need(u.ru_utime+u.ru_stime<=13 and time.monotonic()-self.start<=25,
             'input preparation active CPU/wall, final evidence reserve separate')

    def audit(self,event,args):
        if event=='open':
            path,_,flags=args
            need(isinstance(path,(str,bytes,os.PathLike)),'no untracked fd open')
            path=os.fsdecode(path)
            writes=flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)
            if writes:
                need(path==self.active_write and flags&os.O_EXCL and flags&os.O_NOFOLLOW,
                     'only one create-only precharged output open')
            elif flags&os.O_DIRECTORY:
                need(path in self.directories and flags&os.O_NOFOLLOW,'only own-directory fsync opens')
            else:
                need(path in self.allowed or path in self.output_paths,'closed input/output read path')
        elif event=='os.mkdir':
            need(os.fsdecode(args[0])==str(self.out) and not self.created,'one owned output directory')
        elif event.startswith(('socket.','ctypes.','subprocess.')) or event in (
                'os.system','os.fork','os.forkpty','os.posix_spawn','os.spawn','os.exec',
                'os.remove','os.rename','os.rmdir','os.listdir','os.scandir'):
            raise PermissionError('no network, process, native loader, or inventory in input preparation')

    def read(self,pin,terminal=False):
        if not terminal:self.tick()
        path=pin['path'];expected=self.allowed.get(path,self.output_paths.get(path))
        need(expected==pin,'exact frozen or own-created read pin')
        n=pin['bytes']
        need(self.read_precharged_bytes+n+1<=16*MIB,'precharged input/readback total')
        kind=('saved_report' if path in self.case_paths else
              'source' if path in self.source_paths else
              'readback' if path in self.output_paths else 'metadata')
        if kind=='saved_report':need(self.saved_report_bytes+n<=8*MIB,'saved report total')
        if kind=='source':need(self.source_bytes+n<=256<<10,'preparation source read total')
        if kind=='metadata':need(self.metadata_bytes+n<=2*MIB,'metadata read total')
        self.read_precharged_bytes+=n+1
        if kind!='readback':setattr(self,kind+'_bytes',getattr(self,kind+'_bytes')+n)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==n,
                 'single-link exact-extent regular input')
            pieces=[];left=n+1
            while left:
                if not terminal:self.tick()
                part=os.read(fd,min(left,65536));self.read_bytes+=len(part)
                if not part:break
                pieces.append(part);left-=len(part)
            raw=b''.join(pieces)
            need(identity(before)==identity(os.fstat(fd))==identity(Path(path).lstat()),
                 'stable complete input fd and pathname')
            need(len(raw)==n and sha(raw)==pin['sha256'],'full bytes and SHA')
            self.reads.append(dict(pin,kind=kind,bytes_read=len(raw)))
            return raw
        finally:os.close(fd)

    def put(self,name,raw,terminal=False):
        if not terminal:self.tick()
        need(type(raw) is bytes and re.fullmatch('[A-Za-z0-9_.-]{1,96}',name) is not None and
             name not in ('.','..'),'flat bounded output name')
        keep=0 if terminal else 256<<10
        need(len(raw)<=MIB and self.write_bytes+len(raw)+keep+(64<<10)<=4*MIB,
             'prewrite full artifact/claim and log-reserved output cap')
        path=str(self.out/name);self.active_write=path
        self.write_bytes+=len(raw);self.write_attempts+=1
        try:
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        finally:self.active_write=None
        try:
            view=memoryview(raw)
            while view:
                wrote=os.write(fd,view);need(wrote>0,'output write progress');view=view[wrote:]
            os.fsync(fd)
        finally:os.close(fd)
        pin=dict(path=path,bytes=len(raw),sha256=sha(raw));self.output_paths[path]=pin
        need(self.read(pin,terminal=terminal)==raw,'entire owned output readback')
        short=dict(name=name,bytes=len(raw),sha256=pin['sha256']);self.files.append(short)
        return short

    def sync(self):
        for path in (self.out,self.root,self.root.parent):
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:os.fsync(fd)
            finally:os.close(fd)

    def snapshot(self):
        r=resource.getrusage(resource.RUSAGE_SELF)
        return dict(own_CPU_seconds=r.ru_utime+r.ru_stime,wall_seconds=time.monotonic()-self.start,
            own_peak_RSS_KiB=r.ru_maxrss,input_actual_bytes=self.read_bytes,
            input_precharged_bytes=self.read_precharged_bytes,metadata_precharged_bytes=self.metadata_bytes,
            source_precharged_bytes=self.source_bytes,saved_report_precharged_bytes=self.saved_report_bytes,
            artifacts_and_claim_precharged_bytes=self.write_bytes,claim_bytes=self.claim_bytes,
            write_attempts=self.write_attempts,completed_artifacts=len(self.files))
