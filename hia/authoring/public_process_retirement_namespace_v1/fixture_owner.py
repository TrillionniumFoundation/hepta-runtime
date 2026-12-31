# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Own all filesystem fixtures and compare the frozen original namespace rule."""
import ctypes
import json
import os
import stat
from native_observer import PIN, Q, require, traced_call, wire

class Fixture:
    def __init__(self, root, names=(), *, kind='directory', advance=False):
        self.root = root
        root.mkdir(parents=True,exist_ok=False)
        self.directory = root/'Job_1'
        self.directory.mkdir(mode=0o700)
        self.bytes_path = os.fsencode(self.directory)
        for name,entry_kind in names:
            require(isinstance(name,bytes) and name not in (b'.',b'..') and b'/' not in name,
                    'fixture name escaped owned directory')
            path = self.bytes_path+b'/'+name
            if entry_kind == 'file':
                fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
                try:require(os.write(fd,b'owned fixture content\n')==22,'fixture write short')
                finally:os.close(fd)
            elif entry_kind == 'directory':os.mkdir(path,0o700)
            elif entry_kind == 'symlink':os.symlink(b'../owned-target',path)
            else:raise ValueError(entry_kind)
        self.kind = kind
        self.caller_fd = os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.extra_fd = None
        self.request_fd = self.caller_fd
        if kind == 'invalid':self.request_fd = 2**31-1
        elif kind == 'regular':
            (root/'regular').write_bytes(b'owned regular descriptor\n')
            self.extra_fd = os.open(root/'regular',os.O_RDONLY|os.O_CLOEXEC)
            self.request_fd = self.extra_fd
        elif kind != 'directory':raise ValueError(kind)
        if advance:
            self.advance()
        self.original_stat = os.fstat(self.caller_fd)
        self.original_offset = os.lseek(self.caller_fd,0,os.SEEK_CUR)
        self.before = self.snapshot()
        self.closed = False

    def advance(self):
        libc = ctypes.CDLL(None,use_errno=True)
        libc.syscall.argtypes = [ctypes.c_long,ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t]
        libc.syscall.restype = ctypes.c_long
        buffer = ctypes.create_string_buffer(24)
        result = libc.syscall(217,self.caller_fd,buffer,24)
        require(result==24,'fixture could not advance exactly one directory record')
        require(os.lseek(self.caller_fd,0,os.SEEK_CUR)!=0,'fixture offset never advanced')

    def snapshot(self):
        rows = []
        for name in sorted(os.listdir(self.bytes_path)):
            path = self.bytes_path+b'/'+name
            info = os.stat(path,follow_symlinks=False)
            row = {'name_hex':name.hex(),'dev':info.st_dev,'ino':info.st_ino,
                   'mode':info.st_mode,'uid':info.st_uid,'gid':info.st_gid,'size':info.st_size}
            if stat.S_ISREG(info.st_mode):
                fd = os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
                try:row['content']=PIN(os.read(fd,4096))
                finally:os.close(fd)
            elif stat.S_ISLNK(info.st_mode):row['target_hex']=os.readlink(path).hex()
            rows.append(row)
        return rows

    def original_descriptor(self):
        if self.kind == 'invalid':return 2**31-1,False
        if self.kind == 'regular':return os.open(self.root/'regular',os.O_RDONLY|os.O_CLOEXEC),True
        return os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC),True

    def finish(self):
        require(not self.closed,'fixture finalization duplicated')
        require(self.snapshot()==self.before,'native owner modified owned fixture')
        final = os.fstat(self.caller_fd)
        require((final.st_dev,final.st_ino,final.st_mode)==
                (self.original_stat.st_dev,self.original_stat.st_ino,self.original_stat.st_mode),
                'caller descriptor identity changed')
        require(os.lseek(self.caller_fd,0,os.SEEK_CUR)==self.original_offset,
                'caller directory offset changed')
        os.close(self.caller_fd)
        if self.extra_fd is not None:os.close(self.extra_fd)
        self.closed=True
        return {'fixture_content_unchanged':True,'caller_descriptor_preserved':True,
                'caller_offset_before':self.original_offset,'caller_offset_after':self.original_offset,
                'namespace':PIN(json.dumps(self.before,sort_keys=True,separators=(',',':')).encode()),
                'entry_count':len(self.before)}

def traced_original(functions, fixture, *, inject=None):
    descriptor,owned=fixture.original_descriptor()
    def fail(code):raise RuntimeError(code)
    namespace={'os':os,'_hepta_directory_pins':[descriptor],'_retirement_fail':fail}
    exec(compile(functions,'<pinned-original-namespace>','exec'),namespace)
    operation=namespace['_retirement_require_only_fence_namespace']
    def target(source,source_length,output,output_length,workspace,workspace_length):
        try:operation();code,error=0,0
        except OSError as failure:code,error=3,failure.errno
        except RuntimeError as failure:
            require(str(failure)=='RETIREMENT_PRIOR_ARTIFACT_REFUSED','unknown original refusal')
            code,error=4,0
        ctypes.memmove(output,Q(0,code,error,0,0,0,0,0),64)
        return code
    try:
        return traced_call(target,wire(descriptor),inject=inject)
    finally:
        if owned:os.close(descriptor)
