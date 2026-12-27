"""Journaled rollback for isolated research files; Linux cooperating writers only.
No claim for hostile owners, arbitrary power loss or failed filesystem durability.
"""
import contextlib,fcntl,hashlib,json,os,re,stat,uuid
from pathlib import Path
LIMIT=16<<20
class RecoveryError(RuntimeError):pass
class LockBusy(RecoveryError):pass
class RecoveryConflict(RecoveryError):pass
class SnapshotInvalid(RecoveryError):pass
class PendingTransaction(RecoveryError):pass
def need(ok,msg,kind=RecoveryError):
    if not ok:raise kind(msg)
def identity(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def encoded(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def unique(pairs):
    x={}
    for k,v in pairs:
        need(k not in x,'duplicate journal key');x[k]=v
    return x
class RecoveryStore:
    def __init__(self,root):
        self.root=Path(root);self.dirfd=self.lockfd=None;self.locked=False;self.recoveries=[]
    def __enter__(self):
        need(self.root.is_absolute() and self.root.resolve(strict=True)==self.root,'absolute private root')
        s=self.root.stat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,'owned mode0700 root')
        self.dirfd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            self.lockfd=os.open('WRITER.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.dirfd)
            s=os.fstat(self.lockfd);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'regular lock')
            try:fcntl.flock(self.lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as e:raise LockBusy('cooperating writer already holds lock') from e
            self.locked=True;return self
        except BaseException:self.close();raise
    def close(self):
        if self.lockfd is not None:
            if self.locked:fcntl.flock(self.lockfd,fcntl.LOCK_UN)
            os.close(self.lockfd);self.lockfd=None
        if self.dirfd is not None:os.close(self.dirfd);self.dirfd=None
        self.locked=False
    def __exit__(self,*_):self.close()
    def read(self,name,limit=LIMIT,missing=False):
        need(self.locked and type(name) is str and re.fullmatch('[A-Za-z0-9_.-]+',name) is not None and name not in ('.','..'),'locked local read')
        try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.dirfd)
        except FileNotFoundError:
            if missing:return None
            raise
        try:
            a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=limit,'bounded regular file')
            chunks=[];n=0
            while True:
                b=os.read(fd,min(65536,limit-n+1))
                if not b:break
                n+=len(b);need(n<=limit,'file growth');chunks.append(b)
            z=os.fstat(fd)
            need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),'changed while read')
            return b''.join(chunks)
        finally:os.close(fd)
    def exists(self,name):
        need(self.locked and type(name) is str and re.fullmatch('[A-Za-z0-9_.-]+',name) is not None and name not in ('.','..'),'locked local target')
        try:s=os.stat(name,dir_fd=self.dirfd,follow_symlinks=False)
        except FileNotFoundError:return False
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'independent regular target');return True
    def create(self,name,data,mode=0o600):
        need(self.locked and type(name) is str and re.fullmatch('[A-Za-z0-9_.-]+',name) is not None and name not in ('.','..'),'locked local create')
        need(type(data) is bytes and len(data)<=LIMIT,'bounded locked bytes')
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=self.dirfd)
        try:
            view=memoryview(data)
            while view:
                n=os.write(fd,view);need(n>0,'short write');view=view[n:]
            os.fchmod(fd,mode);os.fsync(fd)
        finally:os.close(fd)
        os.fsync(self.dirfd);need(self.read(name)==data,'new bytes mismatch')
    def atomic(self,name,data):
        need(name in ('ACTIVE.safetensors','JOURNAL.json','EVENTS.jsonl'),'only mutable transaction files may be replaced')
        self.exists(name);tmp='.tmp-'+uuid.uuid4().hex
        try:
            self.create(tmp,data)
            os.replace(tmp,name,src_dir_fd=self.dirfd,dst_dir_fd=self.dirfd)
            os.fsync(self.dirfd);need(self.read(name)==data,'atomic readback')
        finally:
            try:os.unlink(tmp,dir_fd=self.dirfd)
            except FileNotFoundError:pass
    def event(self,event,**data):
        # Bounded atomic event history; never used to choose recovery bytes.
        raw=self.read('EVENTS.jsonl',1<<20,missing=True) or b''
        row=encoded({'event':event,**data});need(len(raw)+len(row)<=1<<20,'event bound')
        self.atomic('EVENTS.jsonl',raw+row)
    def active(self):return self.read('ACTIVE.safetensors')
    def initialize(self,parent):
        need(type(parent) is bytes and 0<len(parent)<=LIMIT,'nonempty parent bytes')
        need(self.read('JOURNAL.json',65536,missing=True) is None,'no reinitializing journaled store')
        if self.exists('ACTIVE.safetensors'):need(self.active()==parent,'initial active conflict',RecoveryConflict)
        else:self.create('ACTIVE.safetensors',parent)
    def snapshot(self,role,data):
        d=identity(data);name=role+'-'+d['sha256']+'.snapshot'
        if self.exists(name):need(self.read(name)==data,'existing snapshot differs',SnapshotInvalid)
        else:self.create(name,data,0o400)
        need(stat.S_IMODE(os.stat(name,dir_fd=self.dirfd,follow_symlinks=False).st_mode)==0o400,'snapshot readonly',SnapshotInvalid)
        return {'file':name,**d}
    def journal(self):
        b=self.read('JOURNAL.json',65536,missing=True)
        if b is None:return None
        j=json.loads(b,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(RecoveryError('journal constant')))
        need(set(j)=={'schema','transaction_id','phase','parent','candidate','last_recovery_backend'},'journal fields')
        need(j['schema']=='hepta.wsp.recovery-journal.v1' and j['phase'] in ('prepared','published','recovering','rolled_back'),'journal contract')
        need(type(j['transaction_id']) is str and re.fullmatch('[0-9a-f]{32}',j['transaction_id']) is not None,'transaction ID')
        for role in ('parent','candidate'):
            v=j[role];need(type(v) is dict and set(v)=={'file','bytes','sha256'},'snapshot fields')
            need(type(v['bytes']) is int and 0<v['bytes']<=LIMIT and type(v['sha256']) is str and re.fullmatch('[0-9a-f]{64}',v['sha256']) is not None,'snapshot values')
            need(v['file']==role+'-'+v['sha256']+'.snapshot','no arbitrary journal paths')
        need(j['last_recovery_backend'] in (None,'host_snapshot','provided_exact_parent','already_parent'),'backend')
        return j
    def verified(self,role,j):
        d=j[role]
        try:b=self.read(d['file'])
        except (RecoveryError,FileNotFoundError) as e:raise SnapshotInvalid('snapshot unavailable') from e
        need(identity(b)=={k:d[k] for k in ('bytes','sha256')},'snapshot hash',SnapshotInvalid)
        need(stat.S_IMODE(os.stat(d['file'],dir_fd=self.dirfd,follow_symlinks=False).st_mode)==0o400,'snapshot mode',SnapshotInvalid)
        return b

    def prepare(self,parent,candidate,transaction_id=None):
        need(type(parent) is bytes and type(candidate) is bytes and 0<len(parent)<=LIMIT and 0<len(candidate)<=LIMIT,'nonempty artifact bytes')
        j=self.journal()
        need(j is None or j['phase']=='rolled_back','recover pending transaction first',PendingTransaction)
        need(self.active()==parent,'expected parent conflict',RecoveryConflict)
        transaction_id=transaction_id or uuid.uuid4().hex
        need(type(transaction_id) is str and re.fullmatch('[0-9a-f]{32}',transaction_id) is not None,'new transaction ID')
        j={'schema':'hepta.wsp.recovery-journal.v1','transaction_id':transaction_id,'phase':'prepared',
           'parent':self.snapshot('parent',parent),'candidate':self.snapshot('candidate',candidate),'last_recovery_backend':None}
        self.atomic('JOURNAL.json',encoded(j))
        self.event('prepared',transaction_id=j['transaction_id'],parent=identity(parent),candidate=identity(candidate))
        return j
    def publish(self,after_active_replace=None):
        j=self.journal();need(j['phase']=='prepared','prepared transaction required')
        parent=self.verified('parent',j);candidate=self.verified('candidate',j)
        need(self.active()==parent,'publication parent conflict',RecoveryConflict)
        self.atomic('ACTIVE.safetensors',candidate)
        # At this crash window the durable prepared journal already binds both bytes.
        if after_active_replace is not None:after_active_replace()
        j['phase']='published';self.atomic('JOURNAL.json',encoded(j))
        self.event('published',transaction_id=j['transaction_id'],active=identity(candidate))
    def recover(self,provided_parent=None):
        j=self.journal()
        if j is None:return {'status':'no_journal','active':identity(self.active())}
        parent=self.verified('parent',j);candidate=self.verified('candidate',j);active=self.active()
        if provided_parent is not None:need(type(provided_parent) is bytes and provided_parent==parent,'provided restore bytes differ',SnapshotInvalid)
        if active!=parent and (j['phase']=='rolled_back' or active!=candidate):
            self.event('conflict',transaction_id=j['transaction_id'],phase=j['phase'],active=identity(active))
            raise RecoveryConflict('unknown or nonpending active bytes; refusing overwrite')
        oldphase=j['phase']
        if active==parent:backend='already_parent';changed=False
        else:
            backend='provided_exact_parent' if provided_parent is not None else 'host_snapshot'
            j['phase']='recovering';self.atomic('JOURNAL.json',encoded(j))
            self.atomic('ACTIVE.safetensors',provided_parent if provided_parent is not None else parent);changed=True
        need(self.active()==parent,'complete parent recovery readback')
        j['phase']='rolled_back';j['last_recovery_backend']=backend;self.atomic('JOURNAL.json',encoded(j))
        row={'status':'rolled_back','previous_phase':oldphase,'backend':backend,'active_changed':changed,
             'active':identity(parent),'complete_parent_bytes_equal':True}
        self.event('parent_restored',transaction_id=j['transaction_id'],**row);self.recoveries.append(row)
        return row
    @contextlib.contextmanager
    def candidate_trial(self,parent,candidate,after_active_replace=None):
        """Temporary trial: recover its own transaction on exit; no commit/adopt operation."""
        trial_id=uuid.uuid4().hex
        try:
            self.prepare(parent,candidate,transaction_id=trial_id);self.publish(after_active_replace)
            yield self
        finally:
            # Only this invocation owns this ID. A rejected new trial must not
            # clean up an older pending transaction. The durable journal also
            # identifies ownership if prepare raises after the journal write.
            j=self.journal()
            if j is not None and j['transaction_id']==trial_id:self.recover()
