# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe only this qualifier's own native child at exact syscall boundaries."""
import ctypes, hashlib, os, signal, struct, time
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = 2**64 - 1
NAMES = {5: 'fstat', 262: 'newfstatat', 107: 'geteuid', 74: 'fsync'}
REG_NAMES = ('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx',
             'rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base',
             'gs_base','ds','es','fs','gs')
class Regs(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in REG_NAMES]
def require(value, message):
    if not value:
        raise AssertionError(message)
def wire(parent, job, leaf, mode=1):
    raw = leaf.encode('ascii')
    return b'HJESYN01' + Q(1, mode, parent, job, len(raw), 0, 0) + raw + bytes(160-len(raw))
def signed(value):
    return value-2**64 if value >= 2**63 else value

def traced_call(owner, request, *, output_size=64, workspace_size=768,
                after_sync=None, inject=None, inject_role=None, corrupt_source=False):
    source = ctypes.create_string_buffer(request, len(request))
    output = ctypes.create_string_buffer(bytes([0xa5])*output_size, output_size)
    workspace = ctypes.create_string_buffer(bytes([0x5a])*workspace_size, workspace_size)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    def ptrace(operation, pid, address=0, data=0):
        ctypes.set_errno(0)
        result = libc.ptrace(operation, pid, address, data)
        error = ctypes.get_errno()
        if result == -1 and error:
            raise OSError(error, 'ptrace operation '+str(operation))
        return result
    reader, writer = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            ptrace(0, 0)
            os.kill(os.getpid(), signal.SIGSTOP)
            code = owner(source,len(request),output,output_size,workspace,workspace_size)
            packet = Q(code)+bytes(output)+bytes(workspace)+bytes(source)
            require(os.write(writer,packet)==len(packet),'child report short write')
            os._exit(0)
        except BaseException as failure:
            try: os.write(writer,('observer child: '+repr(failure)).encode()[:4096])
            except OSError: pass
            os._exit(91)
    os.close(writer)
    events = []
    pending = None
    injected = hook_called = corrupted = ended = False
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
            ended=True
            raise AssertionError(('trace child failed before stop',os.WEXITSTATUS(status),
                                  os.read(reader,4096).decode(errors='replace')))
        require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,'trace child not stopped')
        ptrace(0x4200,pid,0,1|(1<<20))
        while True:
            ptrace(24,pid)
            status = wait()
            if os.WIFEXITED(status):
                ended=True
                require(os.WEXITSTATUS(status)==0,('native child exit',os.WEXITSTATUS(status)))
                break
            if os.WIFSIGNALED(status):
                ended=True
                raise AssertionError(('native child signal',os.WTERMSIG(status)))
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==(signal.SIGTRAP|0x80),
                    ('unexpected trace stop',status))
            registers=Regs()
            ptrace(12,pid,0,ctypes.addressof(registers))
            # Query the kernel stop kind. A first stop can be the exit of the
            # child's SIGSTOP-producing syscall; a toggled guess shifts every
            # later entry/exit and can misreport successful real effects.
            syscall_info=ctypes.create_string_buffer(88)
            require(ptrace(0x420e,pid,88,ctypes.addressof(syscall_info))>=24,
                    'kernel syscall-stop information unavailable')
            stop_kind=syscall_info.raw[0]
            require(stop_kind in (1,2),'unexpected syscall-stop kind')
            if stop_kind == 1:
                require(pending is None,'previous syscall exit was not observed')
                pending={'number':registers.orig_rax,'args':[registers.rdi,registers.rsi,
                         registers.rdx,registers.r10,registers.r8,registers.r9]}
                if registers.orig_rax == 262:
                    path=bytearray()
                    for offset in range(0,136,8):
                        part=Q(ptrace(2,pid,registers.rsi+offset,0)&U64)
                        path.extend(part.split(b'\0',1)[0])
                        if b'\0' in part:break
                    pending['path_hex']=bytes(path).hex()
                    pending['role']='fstat' if not path and registers.r10&4096 else 'newfstatat'
                elif registers.orig_rax in NAMES:
                    pending['role']=NAMES[registers.orig_rax]
                if (inject is not None and not injected and registers.orig_rax==inject[0]
                        and (inject_role is None or pending.get('role')==inject_role)):
                    registers.orig_rax=U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                    pending['injected_errno']=inject[1]
                    injected=True
            elif pending is not None:
                if 'injected_errno' in pending:
                    registers.rax=(-pending['injected_errno'])&U64
                    ptrace(13,pid,0,ctypes.addressof(registers))
                result=signed(registers.rax)
                if pending['number'] in NAMES:
                    pending['name']=NAMES[pending['number']]
                    pending['result']=result
                    events.append(pending)
                    if pending['number']==74 and result==0 and after_sync is not None:
                        require(not hook_called,'more than one parent sync')
                        after_sync()
                        hook_called=True
                    corruption_boundary=(pending['number']==74 and result==0
                                         if corrupt_source=='after-fsync' else pending['number']==5)
                    if corruption_boundary and corrupt_source and not corrupted:
                        address=ctypes.addressof(source)+64
                        old=ptrace(2,pid,address,0)&U64
                        ptrace(5,pid,address,old^1)
                        corrupted=True
                pending=None
        packet=os.read(reader,65536)
        require(len(packet)==8+output_size+workspace_size+len(request),'native report extent differs')
        code=struct.unpack_from('<Q',packet)[0]
        out=packet[8:8+output_size]
        work=packet[8+output_size:8+output_size+workspace_size]
        src=packet[8+output_size+workspace_size:]
        if not corrupt_source:
            require(src==request,'readonly source changed')
        if inject is not None:
            require(injected,'requested syscall failure was not observed')
        if after_sync is not None:
            require(hook_called,'requested post-fsync boundary was not observed')
        return {'code':code,'words':list(struct.unpack('<8Q',out)) if output_size==64 else None,
                'output':PIN(out),'workspace':PIN(work),'source':PIN(src),'events':events,
                'fault_injection':list(inject) if inject is not None else None,
                'fault_injection_role':inject_role,
                'after_successful_fsync_mutation':hook_called,'source_mutated_by_test':corrupted,
                'timeout_seconds':20}
    finally:
        if not ended:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
        os.close(reader)
