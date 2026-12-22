# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe only this qualifier's own child; inject explicit syscall outcomes."""
import ctypes
import hashlib
import mmap
import os
import signal
import struct
import time

PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = 2**64 - 1
NAMES = {257: 'openat', 217: 'getdents64', 3: 'close', 72: 'fcntl', 8: 'lseek'}
REG_NAMES = ('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx',
             'rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base',
             'gs_base','ds','es','fs','gs')
class Regs(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in REG_NAMES]

def require(value, message):
    if not value:
        raise AssertionError(message)

def wire(descriptor):
    return b'HDIRNS01' + Q(1, descriptor, 0, 0, 0, 0, 0)

def signed(value):
    return value - 2**64 if value >= 2**63 else value

def traced_call(owner, request, *, output_size=64, workspace_size=4352,
                inject=None, batches=None, corrupt_source=None):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    mappings = []
    def guarded(raw):
        page = mmap.PAGESIZE
        size = len(raw)
        total = ((size+page-1)//page+2)*page
        area = mmap.mmap(-1,total,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                         prot=mmap.PROT_READ|mmap.PROT_WRITE)
        address = ctypes.addressof(ctypes.c_char.from_buffer(area))
        start = total-page-size
        require(libc.mprotect(address,page,0)==0 and
                libc.mprotect(address+total-page,page,0)==0,'guard page setup failed')
        padding = start-page
        ctypes.memset(address+page,0xc3,padding)
        result = (ctypes.c_char*size).from_buffer(area,start)
        ctypes.memmove(result,raw,size)
        mappings.append((area,address,page,padding,total))
        return result
    source = guarded(request)
    output = guarded(bytes([0xa5])*output_size)
    workspace = guarded(bytes([0x5a])*workspace_size)
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    def ptrace(operation, pid, address=0, data=0):
        ctypes.set_errno(0)
        result = libc.ptrace(operation, pid, address, data)
        error = ctypes.get_errno()
        if result == -1 and error:
            raise OSError(error, 'ptrace operation '+str(operation))
        return result
    def memory(pid, address, count):
        require(0 <= count <= 4096, 'trace read exceeds original buffer')
        raw = b''.join(Q(ptrace(2,pid,address+at,0)&U64) for at in range(0,count,8))
        return raw[:count]
    def replace(pid, address, raw):
        require(len(raw) <= 4096, 'test replacement exceeds original buffer')
        for at in range(0,len(raw),8):
            part = raw[at:at+8]
            if len(part) < 8:
                part += Q(ptrace(2,pid,address+at,0)&U64)[len(part):]
            ptrace(5,pid,address+at,struct.unpack('<Q',part)[0])
    reader, writer = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            ptrace(0,0)
            os.kill(os.getpid(),signal.SIGSTOP)
            code = owner(source,len(request),output,output_size,workspace,workspace_size)
            for area,address,page,padding,total in mappings:
                require(ctypes.string_at(address+page,padding)==bytes([0xc3])*padding,
                        'borrowed buffer prefix canary changed')
            # Keep the result packet smaller than PIPE_BUF. The parser's 4 KiB
            # workspace is retained by digest; observed kernel batches below
            # carry their actual bytes independently.
            packet = Q(code)+bytes(output)+hashlib.sha256(bytes(workspace)).digest()
            packet += bytes(workspace)[:256]+bytes(source)
            require(len(packet)<4096,'child result exceeds atomic pipe bound')
            require(os.write(writer,packet)==len(packet),'child report short write')
            os._exit(0)
        except BaseException as failure:
            try: os.write(writer,('observer child: '+repr(failure)).encode()[:2048])
            except OSError: pass
            os._exit(91)
    os.close(writer)
    events = []
    pending = None
    injected = corrupted = ended = False
    batch_index = 0
    deadline = time.monotonic()+20
    def wait():
        while time.monotonic()<deadline:
            waited,status = os.waitpid(pid,os.WNOHANG)
            if waited:
                return status
            time.sleep(0.0005)
        raise TimeoutError('20-second native observation budget exceeded')
    try:
        status = wait()
        if os.WIFEXITED(status):
            ended = True
            raise AssertionError(('child exited before trace',os.WEXITSTATUS(status),
                                  os.read(reader,4096).decode(errors='replace')))
        require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,'child not stopped')
        ptrace(0x4200,pid,0,1|(1<<20))
        while True:
            ptrace(24,pid)
            status = wait()
            if os.WIFEXITED(status):
                ended = True
                require(os.WEXITSTATUS(status)==0,('child exit',os.WEXITSTATUS(status)))
                break
            if os.WIFSIGNALED(status):
                ended = True
                raise AssertionError(('child signal',os.WTERMSIG(status)))
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==(signal.SIGTRAP|0x80),
                    ('unexpected trace stop',status))
            registers = Regs()
            ptrace(12,pid,0,ctypes.addressof(registers))
            info = ctypes.create_string_buffer(88)
            require(ptrace(0x420e,pid,88,ctypes.addressof(info))>=24,
                    'kernel syscall-stop information unavailable')
            kind = info.raw[0]
            require(kind in (1,2),'unexpected syscall-stop kind')
            if kind == 1:
                require(pending is None,'previous syscall exit unobserved')
                pending = {'number':registers.orig_rax,'args':[registers.rdi,registers.rsi,
                           registers.rdx,registers.r10,registers.r8,registers.r9]}
                if registers.orig_rax == 257:
                    pending['path_hex'] = memory(pid,registers.rsi,8).split(b'\0',1)[0].hex()
                if inject is not None and not injected and registers.orig_rax==inject[0]:
                    pending['injected_errno'] = inject[1]
                    # Close really runs, then only its reported outcome is
                    # replaced. Other injected calls are skipped before entry
                    # so a fake open failure cannot leak a newly allocated fd.
                    if registers.orig_rax != 3:
                        registers.orig_rax = U64
                        ptrace(13,pid,0,ctypes.addressof(registers))
                        pending['kernel_call_skipped'] = True
                    injected = True
                elif registers.orig_rax == 217 and batches is not None and batch_index<len(batches):
                    payload = batches[batch_index]
                    require(len(payload)<=4096,'synthetic batch exceeds ABI')
                    pending['injected_batch'] = PIN(payload)
                    pending['replacement_index'] = batch_index
                    batch_index += 1
                    registers.orig_rax = U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                    pending['kernel_call_skipped'] = True
            elif pending is not None:
                actual_result = signed(registers.rax)
                if 'injected_errno' in pending:
                    registers.rax = (-pending['injected_errno'])&U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                if 'replacement_index' in pending:
                    payload = batches[pending['replacement_index']]
                    replace(pid,pending['args'][1],payload)
                    registers.rax = len(payload)
                    ptrace(13,pid,0,ctypes.addressof(registers))
                result = signed(registers.rax)
                if pending['number'] in NAMES:
                    pending.update(name=NAMES[pending['number']],result=result,kernel_result=actual_result)
                    if pending['number']==217 and result>0:
                        require(result<=pending['args'][2],'kernel exceeded supplied batch extent')
                        # For original Python, libc may use a 32 KiB buffer.
                        # Preserve only the bounded first 4 KiB plus its extent;
                        # the HIA owner always requests precisely 4096 bytes.
                        raw=memory(pid,pending['args'][1],min(result,4096))
                        pending['batch_prefix_hex']=raw.hex()
                        pending['batch_prefix']=PIN(raw)
                    if pending['number']==3:
                        try:
                            os.stat('/proc/'+str(pid)+'/fd/'+str(pending['args'][0]))
                            pending['fd_absent_after_kernel_close']=False
                        except FileNotFoundError:
                            pending['fd_absent_after_kernel_close']=True
                    events.append(pending)
                    boundary = {'after-open':257,'after-read':217,'after-close':3}.get(corrupt_source)
                    if boundary==pending['number'] and not corrupted:
                        address=ctypes.addressof(source)+24
                        ptrace(5,pid,address,(ptrace(2,pid,address,0)&U64)^1)
                        corrupted=True
                pending=None
        packet=os.read(reader,4096)
        header=min(workspace_size,256)
        require(len(packet)==8+output_size+32+header+len(request),'native report extent differs')
        code=struct.unpack_from('<Q',packet)[0]
        out=packet[8:8+output_size]
        digest=packet[8+output_size:40+output_size].hex()
        state=packet[40+output_size:40+output_size+header]
        src=packet[40+output_size+header:]
        if not corrupt_source:require(src==request,'readonly source changed')
        if inject is not None:require(injected,'requested fault never reached kernel boundary')
        if batches is not None:require(batch_index==len(batches),'requested synthetic batch not consumed')
        if corrupt_source:require(corrupted,'requested source mutation not observed')
        return {'code':code,'words':list(struct.unpack('<8Q',out)) if output_size==64 else None,
                'output':PIN(out),'workspace':{'bytes':workspace_size,'sha256':digest},
                'workspace_state_hex':state.hex(),'source':PIN(src),'events':events,
                'fault_injection':list(inject) if inject is not None else None,
                'synthetic_batches':batch_index,'source_mutated_by_test':corrupted,
                'trailing_guard_pages':True,'prefix_canaries_unchanged':True,
                'timeout_seconds':20}
    finally:
        if not ended:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
        os.close(reader)
        del source,output,workspace
        for area,address,page,padding,total in mappings:
            require(libc.mprotect(address,total,mmap.PROT_READ|mmap.PROT_WRITE)==0,
                    'guard mapping cleanup failed')
            area.close()
