# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe only owned child syscalls, with explicit kernel fault injections."""
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import signal
import stat
import struct
import time

U64=2**64-1
WORKSPACE=2098176
PIN=lambda raw:{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
Q=lambda *v:struct.pack('<'+'Q'*len(v),*v)
REG_NAMES=('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx',
           'rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base',
           'gs_base','ds','es','fs','gs')
class Regs(ctypes.Structure):
    _fields_=[(n,ctypes.c_ulonglong) for n in REG_NAMES]

def require(value,message):
    if not value:raise AssertionError(message)

def wire(raw,role=1):
    return b'HWSEAL01'+Q(1,role,len(raw),0,0,0,0)+raw

def signed(value):
    return value-2**64 if value>=2**63 else value

def traced_call(owner,request,*,original=None,output_size=64,workspace_size=WORKSPACE,
                injections=(),short_writes=(),short_read=None,override=None,
                corrupt_read=False,corrupt_source=None):
    libc=ctypes.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    libc.mprotect.restype=ctypes.c_int
    libc.ptrace.argtypes=[ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p,ctypes.c_void_p]
    libc.ptrace.restype=ctypes.c_long
    mappings=[]
    def guarded(raw):
        page=mmap.PAGESIZE;total=((len(raw)+page-1)//page+2)*page
        area=mmap.mmap(-1,total,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                       prot=mmap.PROT_READ|mmap.PROT_WRITE)
        address=ctypes.addressof(ctypes.c_char.from_buffer(area));start=total-page-len(raw)
        require(libc.mprotect(address,page,0)==0 and libc.mprotect(address+total-page,page,0)==0,
                'guard page setup failed')
        padding=start-page;ctypes.memset(address+page,0xc3,padding)
        value=(ctypes.c_char*len(raw)).from_buffer(area,start)
        ctypes.memmove(value,raw,len(raw));mappings.append((area,address,page,padding,total))
        return value
    source=guarded(request);output=guarded(bytes([0xa5])*output_size)
    workspace=guarded(bytes([0x5a])*workspace_size)
    original_raw=request[64:]
    original_role=struct.unpack_from('<Q',request,16)[0] if len(request)>=64 else None
    def ptrace(op,pid,address=0,data=0):
        ctypes.set_errno(0);result=libc.ptrace(op,pid,address,data)
        if result==-1 and ctypes.get_errno():raise OSError(ctypes.get_errno(),'ptrace '+str(op))
        return result
    def memory(pid,address,count):
        require(0<=count<=1048641,'trace read exceeds explicit source/extent domain')
        whole=count//8*8
        raw=b''.join(Q(ptrace(2,pid,address+i,0)&U64) for i in range(0,whole,8))
        if count!=whole:
            base=address+count-8 if count>=8 else address//8*8
            tail=Q(ptrace(2,pid,base,0)&U64)
            raw+=tail[address+whole-base:address+count-base]
        return raw
    def cstring(pid,address):
        raw=bytearray()
        for i in range(64):
            value=memory(pid,address+i,1)
            if value==b'\0':return bytes(raw)
            raw.extend(value)
        raise AssertionError('unbounded memfd name')
    def flip(pid,address):
        base=address//8*8;value=ptrace(2,pid,base,0)&U64
        ptrace(5,pid,base,value^(1<<((address-base)*8)))
    reader,writer=os.pipe2(os.O_CLOEXEC);pid=os.fork()
    if pid==0:
        try:
            os.close(reader);my_pid=os.getpid()
            ptrace(0,0);os.kill(my_pid,signal.SIGSTOP)
            original_error=None;returned_fd=None
            if original is None:
                code=owner(source,len(request),output,output_size,workspace,workspace_size)
            else:
                try:
                    returned_fd=original(original_raw,
                        'hepta-selected-worker-entry' if original_role==1 else 'hepta-selected-worker-stdin',
                        0o500 if original_role==1 else 0o400)
                    code=0
                except OSError as error:
                    code=3;original_error={'type':type(error).__name__,'errno':error.errno,'message':str(error)}
                except ValueError as error:
                    message=str(error)
                    if 'write incomplete' in message:code=4
                    elif 'seal or full readback differs' in message:code=6
                    elif 'position differs' in message:code=7
                    else:raise
                    original_error={'type':type(error).__name__,'errno':0,'message':message}
            os.kill(my_pid,signal.SIGSTOP)
            if original is None and code==0:
                returned_fd=struct.unpack_from('<Q',bytes(output),32)[0]
            for area,address,page,padding,total in mappings:
                require(ctypes.string_at(address+page,padding)==bytes([0xc3])*padding,
                        'owner changed leading canary')
            refusals=[]
            if code==0:
                actions=[('pwrite',lambda:os.pwrite(returned_fd,b'X',0)),
                         ('grow',lambda:os.ftruncate(returned_fd,len(original_raw)+1)),
                         ('add-seal',lambda:fcntl.fcntl(returned_fd,1033,16))]
                if original_raw:actions.append(('shrink',lambda:os.ftruncate(returned_fd,len(original_raw)-1)))
                for name,action in actions:
                    try:action()
                    except OSError as error:refusals.append({'operation':name,'errno':error.errno})
                    else:raise AssertionError('returned immutable descriptor admitted '+name)
                require(os.pread(returned_fd,len(original_raw)+1,0)==original_raw,
                        'returned inode bytes changed after denied mutations')
                os.close(returned_fd)
            packet=json.dumps({'code':code,'output_hex':bytes(output).hex(),
                'source':PIN(bytes(source)),'workspace':PIN(bytes(workspace)),
                'original_error':original_error,'mutation_refusals':refusals},sort_keys=True).encode()
            require(len(packet)<4096,'child packet exceeds PIPE_BUF')
            require(os.write(writer,packet)==len(packet),'short child report')
            os._exit(0)
        except BaseException as error:
            try:os.write(writer,('observer child: '+repr(error)).encode()[:2048])
            except OSError:pass
            os._exit(91)
    os.close(writer)
    deadline=time.monotonic()+20
    ended=marked=shortened=overridden=read_corrupted=source_corrupted=False
    injected=[False]*len(injections);short_write_count=0
    events=[];caller_events=[];other_events=[];pending=None;acquired=None;observation=None
    def wait():
        while time.monotonic()<deadline:
            waited,status=os.waitpid(pid,os.WNOHANG)
            if waited:return status
            time.sleep(0.0005)
        raise TimeoutError('20-second owned native observation budget exceeded')
    def fd_info(fd,include_bytes=False):
        path='/proc/'+str(pid)+'/fd/'+str(fd)
        try:info=os.stat(path)
        except FileNotFoundError:return None
        with open('/proc/'+str(pid)+'/fdinfo/'+str(fd)) as stream:
            fields=dict(line.rstrip().split(':',1) for line in stream)
        result={'dev':info.st_dev,'ino':info.st_ino,'mode':info.st_mode,'uid':info.st_uid,
                'nlink':info.st_nlink,'size':info.st_size,'position':int(fields['pos']),
                'flags':int(fields['flags'],8),'link':os.readlink(path)}
        if include_bytes:
            owned=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
            try:
                result['seals']=fcntl.fcntl(owned,1034)
                raw=os.pread(owned,1048577,0);result['raw']=PIN(raw)
                if len(raw)<=4096:result['raw_hex']=raw.hex()
            finally:os.close(owned)
        return result
    def role(number,args):
        if number==319:return 'create'
        if acquired is not None and args[0]==acquired:
            if number==91:return 'mode'
            if number==1:return 'write'
            if number==72 and args[1]==1033:return 'add-seals'
            if number==72 and args[1]==1034:return 'get-seals'
            if number==17:return 'pread'
            if number==8:return 'seek'
            if number==3:return 'close'
            if marked and number==18:return 'caller-pwrite'
            if marked and number==77:return 'caller-truncate'
        return None
    try:
        status=wait()
        if os.WIFEXITED(status):
            ended=True;raise AssertionError(('child exited before trace',os.WEXITSTATUS(status),os.read(reader,4096)))
        require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,'child initial stop missing')
        ptrace(0x4200,pid,0,1|(1<<20))
        while True:
            ptrace(24,pid);status=wait()
            if os.WIFEXITED(status):
                ended=True
                if os.WEXITSTATUS(status)!=0:
                    raise AssertionError(('owned child exit',os.WEXITSTATUS(status),os.read(reader,4096)))
                break
            if os.WIFSIGNALED(status):
                ended=True;raise AssertionError(('owned child signal',os.WTERMSIG(status)))
            require(os.WIFSTOPPED(status),'child not stopped at kernel boundary')
            if os.WSTOPSIG(status)==signal.SIGSTOP:
                require(not marked and pending is None,'unexpected completion marker')
                marked=True
                out=memory(pid,ctypes.addressof(output),output_size)
                header=memory(pid,ctypes.addressof(workspace),min(256,workspace_size))
                src=memory(pid,ctypes.addressof(source),len(request))
                observation={'output':PIN(out),'words':list(struct.unpack('<8Q',out)) if output_size==64 else None,
                    'source':PIN(src),'workspace_header_hex':header.hex(),
                    'live_acquired_fd_at_return':fd_info(acquired,True) if acquired is not None else None,
                    'acquired_fd':acquired,'prefix_canaries_unchanged':True,'trailing_guard_pages':True}
                continue
            require(os.WSTOPSIG(status)==(signal.SIGTRAP|0x80),('unexpected trace signal',status))
            registers=Regs();ptrace(12,pid,0,ctypes.addressof(registers))
            info=ctypes.create_string_buffer(88)
            require(ptrace(0x420e,pid,88,ctypes.addressof(info))>=24,'syscall stop information missing')
            kind=info.raw[0];require(kind in (1,2),'invalid syscall stop')
            if kind==1:
                require(pending is None,'prior exit stop missing')
                args=[registers.rdi,registers.rsi,registers.rdx,registers.r10,registers.r8,registers.r9]
                operation=role(registers.orig_rax,args)
                pending={'number':registers.orig_rax,'args':args,'operation':operation}
                if operation=='create':pending['name_hex']=cstring(pid,args[0]).hex()
                if operation=='write':pending['requested_bytes']=PIN(memory(pid,args[1],args[2]))
                if not marked:
                    selected=next((i for i,pair in enumerate(injections)
                                   if not injected[i] and pair[0]==operation),None)
                    if selected is not None:
                        pending['injected_errno']=injections[selected][1];injected[selected]=True
                        if operation!='close':
                            registers.orig_rax=U64;ptrace(13,pid,0,ctypes.addressof(registers))
                            pending['kernel_call_skipped']=True
                    elif operation=='write' and short_write_count<len(short_writes):
                        amount=short_writes[short_write_count]
                        require(0<=amount<args[2],'short write must reduce kernel count')
                        registers.rdx=amount;ptrace(13,pid,0,ctypes.addressof(registers))
                        pending['injected_write_capacity']=amount;short_write_count+=1
                    elif operation=='pread' and short_read is not None and not shortened:
                        require(0<=short_read<args[2],'short read must reduce kernel count')
                        registers.rdx=short_read;ptrace(13,pid,0,ctypes.addressof(registers))
                        pending['injected_read_capacity']=short_read;shortened=True
            else:
                require(pending is not None,'exit stop lacks entry')
                actual=signed(registers.rax);operation=pending['operation']
                if 'injected_errno' in pending:
                    registers.rax=(-pending['injected_errno'])&U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                elif not marked and override is not None and operation==override[0] and not overridden:
                    require(operation!='create','created fd identity cannot be overridden')
                    registers.rax=override[1]&U64;ptrace(13,pid,0,ctypes.addressof(registers))
                    pending['injected_result']=override[1];overridden=True
                result=signed(registers.rax)
                pending.update(result=result,kernel_result=actual)
                if operation is not None:
                    if operation=='create' and actual>=0:
                        require(acquired is None and actual==result,'created fd custody differs')
                        acquired=actual
                    if operation=='pread' and actual>=0:
                        address=pending['args'][1];raw=memory(pid,address,actual)
                        pending['kernel_bytes']=PIN(raw)
                        if corrupt_read and not read_corrupted and not marked:
                            require(actual>0,'readback corruption needs actual bytes')
                            index=0 if corrupt_read is True else int(corrupt_read)
                            if index<0:index=actual+index
                            require(0<=index<actual,'readback mutation outside returned bytes')
                            flip(pid,address+index);read_corrupted=True
                            pending['test_readback_mutation']=True
                            pending['test_readback_mutation_offset']=index
                        pending['observed_bytes']=PIN(memory(pid,address,actual))
                    if operation=='close':pending['fd_absent_after_kernel_close']=fd_info(pending['args'][0]) is None
                    (caller_events if marked else events).append(pending)
                    if corrupt_source is not None and operation==corrupt_source[0] and not marked and not source_corrupted:
                        at=32 if corrupt_source[1]=='header' else 64+len(original_raw)//2
                        require(at<len(request),'source mutation outside frame')
                        flip(pid,ctypes.addressof(source)+at);source_corrupted=True
                        pending['test_request_mutation_after']=corrupt_source[1]
                elif not marked:
                    other_events.append(pending)
                pending=None
        require(marked and observation is not None,'component return marker absent')
        packet=json.loads(os.read(reader,4096))
        out=bytes.fromhex(packet['output_hex'])
        require(PIN(out)==observation['output'] and packet['source']==observation['source'],
                'buffers changed after component return')
        if not corrupt_source:require(packet['source']==PIN(request),'borrowed source changed')
        require(all(injected) and short_write_count==len(short_writes),'requested fault not reached')
        if short_read is not None:require(shortened,'short read not reached')
        if override is not None:require(overridden,'result override not reached')
        if corrupt_read:require(read_corrupted,'readback mutation not reached')
        if corrupt_source:require(source_corrupted,'source mutation not reached')
        return {**observation,'code':packet['code'],'workspace':packet['workspace'],
            'original_error':packet['original_error'],'mutation_refusals':packet['mutation_refusals'],
            'events':events,'caller_events':caller_events,'non_descriptor_events':other_events,
            'fault_injections':injections,'short_writes':short_writes,'short_read':short_read,
            'result_override':override,'readback_mutated_by_test':read_corrupted,
            'source_mutated_by_test':source_corrupted,'timeout_seconds':20,
            'original_python_reference':original is not None,'owned_child_exit_observed':True,
            'owned_child_pid':pid}
    finally:
        if not ended:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
        os.close(reader);del source,output,workspace
        for area,address,page,padding,total in mappings:
            require(libc.mprotect(address,total,mmap.PROT_READ|mmap.PROT_WRITE)==0,'guard cleanup failed')
            area.close()
