"""A private test path. Transactions never operate on a supplied model path."""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import fcntl,os,secrets,stat
from edit import sha,require

LIVE='shadow.safetensors'
LOG='inverse.bin'


class Quarantine(RuntimeError):
    pass


class Busy(RuntimeError):
    pass


def insist(ok,reason):
    if not ok:
        raise Quarantine(reason)


@dataclass(frozen=True)
class Ticket:
    device:int
    inode:int
    size:int
    parent:str
    candidate:str
    inverse:str
    extent:int
    program:str


@contextmanager
def lease(path,seal):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        insist(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700,'private mode')
        insist((info.st_dev,info.st_ino)==(seal.device,seal.inode),'directory identity')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy('another writer') from exc
        yield fd
    finally:
        os.close(fd)


def _read(fd,name,length):
    try:
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    except OSError as e:
        raise Quarantine('missing or unreadable artifact') from e
    try:
        st=os.fstat(f)
        insist(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and
               stat.S_IMODE(st.st_mode)==0o600 and st.st_size==length,'unexpected artifact')
        with os.fdopen(f,'rb',closefd=False) as stream:
            raw=stream.read(length+1)
        insist(len(raw)==length,'changed extent')
        return raw
    finally:
        os.close(f)


def quiet(step):
    pass


def _install(fd,name,raw,phase,hook,previous=None):
    # Never reuse an interrupted temporary file. No cleanup of unrelated objects.
    tmp='partial-'+secrets.token_hex(16)
    f=os.open(tmp,os.O_WRONLY|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    try:
        os.fchmod(f,0o600)
        data=memoryview(raw)
        mid=len(raw)//2
        for lo,hi in ((0,mid),(mid,len(raw))):
            while lo<hi:
                n=os.write(f,data[lo:hi])
                insist(n>0,'short write')
                lo+=n
            if hi==mid:
                hook(phase+'-half')
        os.fsync(f)
        hook(phase+'-synced')
    finally:
        os.close(f)
    insist(_read(fd,tmp,len(raw))==raw,'staged bytes')
    hook(phase+'-verified')
    if previous is None:
        try:
            os.stat(name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Quarantine('unexpected destination')
    else:
        insist(sha(_read(fd,name,len(raw)))==previous,'predecessor drift')
    os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
    hook(phase+'-renamed')
    os.fsync(fd)
    hook(phase+'-directory')
    insist(_read(fd,name,len(raw))==raw,'readback')
    hook(phase+'-readback')


def prepare(folder,engine,parent,spans,*,expected,target,permit=None):
    # Parent, candidate digest and tensor selection come from the trusted controller.
    # Dry-run binds the exact native reverse log before any directory is published.
    dry=engine.stage(parent,spans,expected=expected,target=target,permit=permit)
    root=Path(folder)
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    info=root.stat(follow_symlinks=False)
    seal=Ticket(info.st_dev,info.st_ino,len(parent),expected,target,sha(dry.journal),
                len(dry.journal),engine.record['program'])
    with lease(root,seal) as fd:
        _install(fd,LIVE,parent,'initial',quiet)
    parent_dir=os.open(root.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        os.fsync(parent_dir)
    finally:
        os.close(parent_dir)
    return seal


def _restore(fd,engine,ticket,hook):
    insist(ticket.program==engine.record['program'],'kernel identity')
    current=_read(fd,LIVE,ticket.size)
    found=sha(current)
    if found==ticket.parent:
        os.fsync(fd)
        return 'parent'
    insist(found==ticket.candidate,'unrecognized generation')
    inverse=_read(fd,LOG,ticket.extent)
    insist(sha(inverse)==ticket.inverse,'wrong inverse')
    hook('restore-load')
    try:
        data=engine.undo(current,inverse,expected=ticket.candidate,target=ticket.parent,
                         log_sha256=ticket.inverse)
    except ValueError as e:
        raise Quarantine('inverse failed') from e
    insist(sha(data)==ticket.parent,'restore mismatch')
    hook('restore-native')
    _install(fd,LIVE,data,'restore',hook,previous=ticket.candidate)
    return 'restored'


def recover(folder,engine,ticket,*,_hook=quiet):
    with lease(folder,ticket) as fd:
        return _restore(fd,engine,ticket,_hook)


def trial(folder,engine,ticket,spans,*,review,permit=None,_hook=quiet):
    with lease(folder,ticket) as fd:
        insist(ticket.program==engine.record['program'],'kernel identity')
        parent=_read(fd,LIVE,ticket.size)
        insist(sha(parent)==ticket.parent,'recover first')
        _hook('parent')
        staged=engine.stage(parent,spans,expected=ticket.parent,target=ticket.candidate,permit=permit)
        insist(sha(staged.journal)==ticket.inverse and len(staged.journal)==ticket.extent,'plan drift')
        _hook('native')
        if ticket.parent==ticket.candidate:
            return 'no_change'
        _install(fd,LOG,staged.journal,'inverse',_hook)
        try:
            _install(fd,LIVE,staged.data,'candidate',_hook,previous=ticket.parent)
            # The controller receives only the isolated candidate's readback.
            actual=_read(fd,LIVE,ticket.size)
            insist(sha(actual)==ticket.candidate,'review mismatch')
            accepted=review(actual) is True
            _hook('decision')
        finally:
            _restore(fd,engine,ticket,_hook)
        insist(sha(_read(fd,LIVE,ticket.size))==ticket.parent,'final mismatch')
        _hook('complete')
        return 'approved_then_restored' if accepted else 'denied_then_restored'
