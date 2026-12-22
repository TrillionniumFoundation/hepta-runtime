# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Trace only owned children; preserve actual kernel results and explicit injections."""
import ctypes
import hashlib
import mmap
import os
import signal
import struct
import time

PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
Q = lambda *v: struct.pack('<' + 'Q' * len(v), *v)
U64 = 2**64 - 1
REG_NAMES = ('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx',
             'rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base',
             'gs_base','ds','es','fs','gs')
class Regs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in REG_NAMES]

def require(value, message):
    if not value:
        raise AssertionError(message)

def wire(fd):
    return b'HFREAD01' + Q(1, fd, 0, 0, 0, 0, 0)

def signed(value):
    return value - 2**64 if value >= 2**63 else value

def traced_call(owner, request, *, output_size=64, workspace_size=9216,
                inject=None, short_read=None, mutate=None, stat_patch=None,
                corrupt_source=None):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    mappings = []
    def guarded(raw):
        page = mmap.PAGESIZE
        total = ((len(raw)+page-1)//page+2)*page
        area = mmap.mmap(-1,total,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                         prot=mmap.PROT_READ|mmap.PROT_WRITE)
        address = ctypes.addressof(ctypes.c_char.from_buffer(area))
        start = total-page-len(raw)
        require(libc.mprotect(address,page,0)==0 and libc.mprotect(address+total-page,page,0)==0,
                'guard page setup failed')
        padding = start-page
        ctypes.memset(address+page,0xc3,padding)
        value = (ctypes.c_char*len(raw)).from_buffer(area,start)
        ctypes.memmove(value,raw,len(raw))
        mappings.append((area,address,page,padding,total))
        return value
    source = guarded(request)
    output = guarded(bytes([0xa5])*output_size)
    workspace = guarded(bytes([0x5a])*workspace_size)
    def ptrace(op,pid,address=0,data=0):
        ctypes.set_errno(0)
        result = libc.ptrace(op,pid,address,data)
        if result == -1 and ctypes.get_errno():
            raise OSError(ctypes.get_errno(),'ptrace '+str(op))
        return result
    def memory(pid,address,count):
        require(0<=count<=9217,'trace read exceeds largest explicit extent-refusal fixture')
        whole=count//8*8
        raw=b''.join(Q(ptrace(2,pid,address+i,0)&U64) for i in range(0,whole,8))
        if count!=whole:
            base=address+count-8 if count>=8 else address//8*8
            tail=Q(ptrace(2,pid,base,0)&U64)
            raw+=tail[address+whole-base:address+count-base]
        return raw
    def replace(pid,address,raw):
        require(len(raw)<=144,'test replacement exceeds stat/frame bound')
        for i in range(0,len(raw),8):
            part = raw[i:i+8]
            if len(part)<8:
                part += Q(ptrace(2,pid,address+i,0)&U64)[len(part):]
            ptrace(5,pid,address+i,struct.unpack('<Q',part)[0])
    reader,writer = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            ptrace(0,0)
            os.kill(os.getpid(),signal.SIGSTOP)
            code = owner(source,len(request),output,output_size,workspace,workspace_size)
            for area,address,page,padding,total in mappings:
                require(ctypes.string_at(address+page,padding)==bytes([0xc3])*padding,
                        'native changed leading canary')
            # This second owned stop marks the end of the component. The parent
            # observes live fd custody before the caller performs its close.
            os.kill(os.getpid(),signal.SIGSTOP)
            if code == 0:
                require(output_size==64,'successful malformed output')
                fd = struct.unpack_from('<Q',bytes(output),32)[0]
                os.close(fd)
            packet = Q(code)+bytes(output)+hashlib.sha256(bytes(workspace)).digest()+bytes(source)
            require(len(packet)<4096,'child report exceeds PIPE_BUF')
            require(os.write(writer,packet)==len(packet),'child report short write')
            os._exit(0)
        except BaseException as failure:
            try:os.write(writer,('observer child: '+repr(failure)).encode()[:2048])
            except OSError:pass
            os._exit(91)
    os.close(writer)
    deadline = time.monotonic()+20
    ended = marked = injected = shortened = changed = patched = corrupted = False
    events, caller_events = [], []
    pending = None
    acquired = None
    completed_stats = 0
    owner_observation = None
    def wait():
        while time.monotonic()<deadline:
            waited,status = os.waitpid(pid,os.WNOHANG)
            if waited:return status
            time.sleep(0.0005)
        raise TimeoutError('20-second native observation budget exceeded')
    def fd_info(fd):
        try:
            st = os.stat('/proc/'+str(pid)+'/fd/'+str(fd))
        except FileNotFoundError:
            return None
        with open('/proc/'+str(pid)+'/fdinfo/'+str(fd)) as stream:
            info = dict(line.rstrip().split(':',1) for line in stream)
        return {'dev':st.st_dev,'ino':st.st_ino,'mode':st.st_mode,'uid':st.st_uid,
                'nlink':st.st_nlink,'size':st.st_size,'position':int(info['pos']),
                'flags':int(info['flags'],8)}
    def role(number,args):
        if number==257 and memory(pid,args[1],16).split(b'\0',1)[0]==b'launch.json':
            return 'open'
        if acquired is not None:
            is_fdstat = number==5 and args[0]==acquired
            if number==262 and args[0]==acquired and args[3]&4096:
                is_fdstat = memory(pid,args[1],1)==b'\0'
            if is_fdstat:
                require(completed_stats<=2,'unexpected fourth file stat')
                return ('private-stat','before-stat','after-stat')[completed_stats]
            if number==107:return 'uid'
            if number==0 and args[0]==acquired:return 'read'
            if number==3 and args[0]==acquired:return 'close'
        if number==262 and memory(pid,args[1],16).split(b'\0',1)[0]==b'launch.json':
            return 'path-stat'
        return None
    try:
        status = wait()
        if os.WIFEXITED(status):
            ended=True
            raise AssertionError(('child exited before trace',os.WEXITSTATUS(status),
                                  os.read(reader,4096).decode(errors='replace')))
        require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,'child not stopped')
        ptrace(0x4200,pid,0,1|(1<<20))
        while True:
            ptrace(24,pid)
            status=wait()
            if os.WIFEXITED(status):
                ended=True
                if os.WEXITSTATUS(status)!=0:
                    raise AssertionError(('child exit',os.WEXITSTATUS(status),os.read(reader,4096)))
                break
            if os.WIFSIGNALED(status):
                ended=True
                raise AssertionError(('child signal',os.WTERMSIG(status)))
            require(os.WIFSTOPPED(status),'child not stopped at kernel boundary')
            if os.WSTOPSIG(status)==signal.SIGSTOP:
                require(not marked and pending is None,'unexpected second completion marker')
                marked=True
                out=memory(pid,ctypes.addressof(output),output_size)
                work=memory(pid,ctypes.addressof(workspace),workspace_size)
                src=memory(pid,ctypes.addressof(source),len(request))
                words=list(struct.unpack('<8Q',out)) if output_size==64 else None
                live=fd_info(acquired) if acquired is not None else None
                exact_extents=len(request)==64 and output_size==64 and workspace_size==9216
                raw_size=words[5] if exact_extents else 0
                require(raw_size<=8193,'component reported excessive raw extent')
                raw=work[832:832+raw_size]
                owner_observation={'words':words,'output':PIN(out),'workspace':PIN(work),
                    'source':PIN(src),'workspace_state_hex':work[:128].hex(),
                    'raw':PIN(raw),'raw_hex':raw.hex(),'live_acquired_fd_at_return':live,
                    'acquired_fd':acquired,'trailing_guard_pages':True,'prefix_canaries_unchanged':True}
                continue
            require(os.WSTOPSIG(status)==(signal.SIGTRAP|0x80),('unexpected signal stop',status))
            registers=Regs()
            ptrace(12,pid,0,ctypes.addressof(registers))
            info=ctypes.create_string_buffer(88)
            require(ptrace(0x420e,pid,88,ctypes.addressof(info))>=24,'kernel stop information missing')
            kind=info.raw[0]
            require(kind in (1,2),'unknown syscall stop kind')
            if kind==1:
                require(pending is None,'previous syscall exit missing')
                args=[registers.rdi,registers.rsi,registers.rdx,registers.r10,registers.r8,registers.r9]
                operation=role(registers.orig_rax,args)
                pending={'number':registers.orig_rax,'args':args,'operation':operation}
                if operation in ('open','path-stat'):
                    pending['path_hex']=memory(pid,args[1],16).split(b'\0',1)[0].hex()
                if not marked and inject is not None and not injected and operation==inject[0]:
                    pending['injected_errno']=inject[1]
                    if operation!='close':
                        registers.orig_rax=U64
                        ptrace(13,pid,0,ctypes.addressof(registers))
                        pending['kernel_call_skipped']=True
                    injected=True
                elif not marked and short_read is not None and operation=='read' and not shortened:
                    require(0<=short_read<args[2],'short read control is not shorter')
                    registers.rdx=short_read
                    ptrace(13,pid,0,ctypes.addressof(registers))
                    pending['injected_read_capacity']=short_read
                    shortened=True
            else:
                require(pending is not None,'syscall exit without entry')
                actual=signed(registers.rax)
                if 'injected_errno' in pending:
                    registers.rax=(-pending['injected_errno'])&U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                result=signed(registers.rax)
                operation=pending['operation']
                if operation is not None:
                    pending.update(result=result,kernel_result=actual)
                    if operation=='open' and result>=0:
                        require(acquired is None,'owner opened multiple files')
                        acquired=result
                    if operation.endswith('stat') and result==0:
                        address=pending['args'][1] if pending['number']==5 else pending['args'][2]
                        raw=memory(pid,address,144)
                        pending['kernel_stat_hex']=raw.hex()
                        if stat_patch is not None and not patched and operation==stat_patch[0] and not marked:
                            offset,width,value=stat_patch[1:]
                            require(width in (4,8) and 0<=offset<=144-width,'stat patch outside ABI')
                            replacement=bytearray(raw)
                            replacement[offset:offset+width]=int(value).to_bytes(width,'little')
                            replace(pid,address,bytes(replacement))
                            raw=bytes(replacement)
                            pending['injected_stat_field']=[offset,width,value]
                            patched=True
                        pending['observed_stat_hex']=raw.hex()
                        if operation!='path-stat':completed_stats+=1
                    if operation=='read' and result>=0:
                        require(result<=pending['args'][2]<=8193,'read extent escaped original bound')
                        raw=memory(pid,pending['args'][1],result)
                        pending['read_bytes']=PIN(raw)
                        pending['read_hex']=raw.hex()
                    if operation=='close':
                        pending['fd_absent_after_kernel_close']=fd_info(pending['args'][0]) is None
                    (caller_events if marked else events).append(pending)
                    if not marked and mutate is not None and not changed and operation==mutate[0]:
                        mutate[1]()
                        pending['owned_fixture_mutation_after']=True
                        changed=True
                    if not marked and corrupt_source==operation and not corrupted:
                        address=ctypes.addressof(source)+24
                        ptrace(5,pid,address,(ptrace(2,pid,address,0)&U64)^1)
                        pending['request_mutation_after']=True
                        corrupted=True
                pending=None
        require(marked and owner_observation is not None,'component return custody marker missing')
        packet=os.read(reader,4096)
        require(len(packet)==8+output_size+32+len(request),'child packet extent differs')
        code=struct.unpack_from('<Q',packet)[0]
        out=packet[8:8+output_size]
        digest=packet[8+output_size:40+output_size].hex()
        src=packet[40+output_size:]
        require(PIN(out)==owner_observation['output']
                and digest==owner_observation['workspace']['sha256']
                and PIN(src)==owner_observation['source'],'post-return buffers changed')
        if not corrupt_source:require(src==request,'borrowed source changed')
        if inject is not None:require(injected,'requested error boundary not reached')
        if short_read is not None:require(shortened,'short read control not reached')
        if mutate is not None:require(changed,'fixture mutation boundary not reached')
        if stat_patch is not None:require(patched,'stat patch boundary not reached')
        if corrupt_source:require(corrupted,'source mutation boundary not reached')
        return {**owner_observation,'code':code,'events':events,'caller_cleanup_events':caller_events,
                'fault_injection':inject,'short_read_capacity':short_read,
                'stat_patch':stat_patch,'owned_fixture_mutated':changed,
                'source_mutated_by_test':corrupted,'timeout_seconds':20,
                'owned_child_exit_observed':True}
    finally:
        if not ended:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
        os.close(reader)
        del source,output,workspace
        for area,address,page,padding,total in mappings:
            require(libc.mprotect(address,total,mmap.PROT_READ|mmap.PROT_WRITE)==0,'guard cleanup failed')
            area.close()
