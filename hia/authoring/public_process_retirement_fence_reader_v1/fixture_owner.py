# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Own all test files; compare the original OS prefix or complete Python reader."""
import ast
import copy
import ctypes
import json
import os
import stat
from native_observer import PIN, Q, U64, require, traced_call, wire

def original_namespace(functions, helper, descriptor):
    namespace={'os':os,'stat':stat,'_hepta_directory_pins':[descriptor]}
    tree=ast.parse(functions)
    private=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='private_open_job_file']
    require(len(private)==1,'original private function missing')
    exec(compile(ast.Module(body=private,type_ignores=[]),'<pinned-private-open>','exec'),namespace)
    exec(compile(helper,'<pinned-retirement-helper>','exec'),namespace)
    function=copy.deepcopy(next(n for n in tree.body if isinstance(n,ast.FunctionDef)
                                and n.name=='_retirement_read_fence'))
    block=next(n for n in function.body if isinstance(n,ast.Try))
    boundary=next(i for i,n in enumerate(block.body) if isinstance(n,ast.Assign)
                  and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name)
                  and n.value.func.id=='_retirement_json')
    require(boundary==6,'original OS/record boundary moved')
    block.body=block.body[:boundary]+[ast.parse('return raw, fd').body[0]]
    function.name='_retirement_read_fence_os_prefix'
    module=ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[]))
    exec(compile(module,'<explicit-original-OS-prefix>','exec'),namespace)
    return namespace

class Fixture:
    def __init__(self,root,functions,helper,*,kind='file',raw=None,mode=0o600):
        self.root=root
        root.mkdir(parents=True,exist_ok=False)
        self.directory=root/'Job_1'
        self.directory.mkdir(mode=0o700)
        self.path=self.directory/'launch.json'
        self.retained=root/'owned-retained'
        self.directory_fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        self.request_fd=self.directory_fd
        self.directory_stat=os.fstat(self.directory_fd)
        self.directory_offset=os.lseek(self.directory_fd,0,os.SEEK_CUR)
        self.lock=self.directory/'launch.lock'
        self.lock_fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
        self.lock_stat=os.fstat(self.lock_fd)
        self.witness=root/'unrelated-witness'
        self.witness.write_bytes(b'only launch.json may be opened by the reader\n')
        self.namespace=original_namespace(functions,helper,self.request_fd)
        n=self.namespace
        self.query={'job_id':'Job_1','job_dir':str(self.directory),'unit':'hepta-Job_1.service',
                    'request_digest':'a'*64,'host_alias':'fixture',**n['_RETIREMENT_CURRENT_QUALIFICATION']}
        fence={'schema':n['RETIREMENT_CURRENT_SCHEMA'],'backend':'retired_unobserved',
            **{k:self.query[k] for k in n['_RETIREMENT_BINDING_KEYS']},'host_alias':'fixture',
            'created_unix_ms':1,'original_launch_state':'launch_unknown',
            **n['_RETIREMENT_CURRENT_QUALIFICATION'],
            'directory_identity':n['_retirement_identity'](self.directory_stat),
            'launch_lock_identity':n['_retirement_identity'](self.lock_stat),
            'historical_execution_outcome':'unknown','original_request_must_not_be_replayed':True,
            'current_process_quiescence_verified':False,'business_effects_reverted':False}
        self.raw=n['_retirement_encode'](fence) if raw is None else raw
        self.kind=kind
        self.extra_fd=None
        if kind in ('file','hardlink','invalid-directory','regular-directory'):
            self.path.write_bytes(self.raw)
            self.path.chmod(mode)
            if kind=='hardlink':os.link(self.path,root/'owned-link')
            if kind=='invalid-directory':self.request_fd=2**31-1
            elif kind=='regular-directory':
                self.extra_fd=os.open(self.witness,os.O_RDONLY|os.O_CLOEXEC)
                self.request_fd=self.extra_fd
        elif kind=='directory':self.path.mkdir(mode=0o700)
        elif kind=='fifo':os.mkfifo(self.path,0o600)
        elif kind in ('symlink','dangling-symlink'):
            target=root/'owned-target'
            if kind=='symlink':target.write_bytes(b'never follow this fixture target\n')
            self.path.symlink_to(target)
        elif kind!='missing':raise ValueError(kind)
        self.namespace['_hepta_directory_pins']=[self.request_fd]
        self.original=self.path.stat(follow_symlinks=False) if self.path.exists() or self.path.is_symlink() else None
        self.mutations=[]
    def mutate(self,kind):
        require(not self.mutations,'one owned fixture mutation per case')
        self.mutations.append(kind)
        if kind in ('replace','missing','symlink'):
            self.path.rename(self.retained)
            if kind=='replace':
                self.path.write_bytes(self.raw)
                self.path.chmod(0o600)
            elif kind=='symlink':self.path.symlink_to(self.retained)
        elif kind=='overwrite':
            with self.path.open('r+b') as stream:stream.write(b'Z')
        elif kind=='grow':
            with self.path.open('ab') as stream:stream.write(b'X')
        elif kind=='truncate':os.truncate(self.path,0)
        elif kind=='mode':self.path.chmod(0o640)
        elif kind=='mtime':
            info=self.path.stat();os.utime(self.path,ns=(info.st_atime_ns,info.st_mtime_ns+1))
        else:raise ValueError(kind)
    def finish(self):
        if self.retained.exists():
            if self.path.exists() or self.path.is_symlink():self.path.unlink()
            self.retained.rename(self.path)
        if self.mutations:
            if any(k in ('overwrite','grow','truncate') for k in self.mutations):
                self.path.write_bytes(self.raw)
            self.path.chmod(stat.S_IMODE(self.original.st_mode))
        if self.original is not None:
            final=self.path.stat(follow_symlinks=False)
            require((final.st_dev,final.st_ino,final.st_mode,final.st_uid,final.st_nlink)==
                    (self.original.st_dev,self.original.st_ino,self.original.st_mode,
                     self.original.st_uid,self.original.st_nlink),'fixture inode/mode/links not restored')
            if stat.S_ISREG(final.st_mode):require(self.path.read_bytes()==self.raw,'fixture content changed')
        else:require(not self.path.exists() and not self.path.is_symlink(),'missing fixture created')
        require(self.witness.read_bytes()==b'only launch.json may be opened by the reader\n','witness changed')
        lock=os.fstat(self.lock_fd);directory=os.fstat(self.directory_fd)
        require((lock.st_dev,lock.st_ino,lock.st_mode,lock.st_size)==
                (self.lock_stat.st_dev,self.lock_stat.st_ino,self.lock_stat.st_mode,self.lock_stat.st_size),
                'borrowed lock changed')
        require((directory.st_dev,directory.st_ino,directory.st_mode)==
                (self.directory_stat.st_dev,self.directory_stat.st_ino,self.directory_stat.st_mode),
                'borrowed directory changed')
        require(os.lseek(self.directory_fd,0,os.SEEK_CUR)==self.directory_offset,'directory offset changed')
        for descriptor in (self.lock_fd,self.directory_fd,self.extra_fd):
            if descriptor is not None:os.close(descriptor)
        return {'owned_files_preserved_or_restored':True,'borrowed_descriptors_preserved':True,
                'caller_directory_offset_preserved':True,'mutations':self.mutations,
                'mutation_timestamps_restored':False if self.mutations else None,
                'raw':PIN(self.raw),'original_inode':self.original.st_ino if self.original else None}

def traced_original(fixture,*,complete=False,**options):
    operation=fixture.namespace['_retirement_read_fence' if complete else '_retirement_read_fence_os_prefix']
    def target(source,source_length,output,output_length,workspace,workspace_length):
        fd=U64
        raw=b''
        try:
            result=operation(fixture.query,fixture.lock_fd)
            if result is None:code,error=10,0
            else:
                raw,fd=(result[1],result[2]) if complete else result
                code,error=0,0
        except OSError as failure:code,error=3,failure.errno
        except SystemExit as failure:
            if isinstance(failure.__cause__,OSError):code,error=3,failure.__cause__.errno
            else:code,error=4,0
        except RuntimeError as failure:
            codes={'RETIREMENT_FENCE_MODE_OR_SIZE':6,'RETIREMENT_FENCE_CHANGED':7}
            require(str(failure) in codes,('original failure outside OS prefix',str(failure)))
            code,error=codes[str(failure)],0
        if raw:ctypes.memmove(ctypes.addressof(workspace)+832,raw,len(raw))
        ctypes.memmove(output,Q(0,code,error,0,fd,len(raw),0,31 if code==0 else 0),64)
        return code
    result=traced_call(target,wire(fixture.request_fd),**options)
    result['original_scope']='complete-reader' if complete else 'unchanged-OS-prefix-before-JSON'
    return result
