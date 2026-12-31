# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private test directories and the unchanged original Python comparison."""
import ctypes
import os
import stat
from types import SimpleNamespace
from native_observer import Q, require, traced_call, wire

class Fixture:
    def __init__(self,root,name='Job_1',kind='valid'):
        self.root=root
        root.mkdir(parents=True,exist_ok=False)
        self.leaf=root/name
        self.retained=root/'retained'
        self.leaf.mkdir(mode=0o700)
        self.witness=b'original job content must remain unchanged\n'
        (self.leaf/'witness').write_bytes(self.witness)
        self.parent_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.job_fd=os.open(self.leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.name=name
        self.initial_inode=os.fstat(self.job_fd).st_ino
        self.extra_fd=None
        self.request_parent=self.parent_fd
        self.request_job=self.job_fd
        self.mutations=[]
        if kind.startswith('mode-'):
            os.chmod(self.leaf,int(kind[5:],8))
        elif kind in ('replacement','symlink','dangling-symlink','regular','missing'):
            self.mutate(kind)
        elif kind=='invalid-parent':
            self.request_parent=2**31-1
        elif kind=='invalid-job':
            self.request_job=2**31-1
        elif kind=='opath-parent':
            self.extra_fd=os.open(root,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
            self.request_parent=self.extra_fd
    def mutate(self,kind):
        if kind.startswith('mode-'):
            os.chmod(self.leaf,int(kind[5:],8))
        else:
            self.leaf.rename(self.retained)
            if kind=='replacement':self.leaf.mkdir(mode=0o700)
            elif kind=='symlink':self.leaf.symlink_to(self.retained,target_is_directory=True)
            elif kind=='dangling-symlink':self.leaf.symlink_to(self.root/'absent',target_is_directory=True)
            elif kind=='regular':self.leaf.write_bytes(b'test replacement')
            elif kind!='missing':raise ValueError(kind)
        self.mutations.append(kind)
    def restore(self):
        if self.retained.exists():
            if self.leaf.is_symlink() or self.leaf.is_file():self.leaf.unlink()
            elif self.leaf.exists():self.leaf.rmdir()
            self.retained.rename(self.leaf)
        os.chmod(self.leaf,0o700)
        current=self.leaf.stat(follow_symlinks=False)
        require(current.st_ino==self.initial_inode and stat.S_IMODE(current.st_mode)==0o700,
                'fixture rollback did not restore original directory')
        require((self.leaf/'witness').read_bytes()==self.witness,'native owner changed job content')
        require(sorted(p.name for p in self.root.iterdir())==[self.name],'fixture namespace not restored')
        for descriptor in (self.parent_fd,self.job_fd,self.extra_fd):
            if descriptor is not None:os.close(descriptor)
        return {'original_directory_restored':True,'original_content_unchanged':True,
                'original_inode':self.initial_inode,'mutations':self.mutations}

def original_call(functions,fixture,mode,hook=None):
    events=[]
    def fstat(fd):
        events.append('fstat')
        return os.fstat(fd)
    def observe(name,*,dir_fd,follow_symlinks):
        require(follow_symlinks is False and name==fixture.name,'original stat contract differs')
        events.append('newfstatat')
        return os.stat(name,dir_fd=dir_fd,follow_symlinks=False)
    def geteuid():
        events.append('geteuid')
        return os.geteuid()
    def fsync(fd):
        events.append('fsync')
        os.fsync(fd)
        if hook is not None:hook()
    def fail(code):raise RuntimeError(code)
    namespace={'os':SimpleNamespace(fstat=fstat,stat=observe,geteuid=geteuid,fsync=fsync),
               'stat':stat,'_hepta_directory_pins':[fixture.request_parent,fixture.request_job],
               '_retirement_fail':fail}
    exec(compile(functions,'<pinned-original-job-entry>','exec'),namespace)
    name='_retirement_sync_job_entry' if mode else '_retirement_validate_job_entry'
    try:
        namespace[name](str(fixture.leaf))
        code,error=0,0
    except OSError as failure:code,error=3,failure.errno
    except RuntimeError as failure:
        require(str(failure)=='RETIREMENT_JOB_ENTRY_REPLACED','unknown original refusal')
        code,error=4,0
    return {'code':code,'errno':error,'events':events}

def traced_original(functions,fixture,*,inject=None,inject_role=None):
    """Trace unwrapped original os APIs, including libc's actual syscall choice."""
    def fail(code):raise RuntimeError(code)
    namespace={'os':os,'stat':stat,'_hepta_directory_pins':[fixture.request_parent,fixture.request_job],
               '_retirement_fail':fail}
    exec(compile(functions,'<pinned-original-job-entry>','exec'),namespace)
    operation=namespace['_retirement_sync_job_entry']
    raw=str(fixture.leaf)
    def target(source,source_length,output,output_length,workspace,workspace_length):
        try:operation(raw);code,error=0,0
        except OSError as failure:code,error=3,failure.errno
        except RuntimeError as failure:
            require(str(failure)=='RETIREMENT_JOB_ENTRY_REPLACED','unknown original refusal')
            code,error=4,0
        ctypes.memmove(output,Q(0,code,error,0,0,0,0,0),64)
        return code
    return traced_call(target,wire(fixture.request_parent,fixture.request_job,fixture.name),
                       inject=inject,inject_role=inject_role)
