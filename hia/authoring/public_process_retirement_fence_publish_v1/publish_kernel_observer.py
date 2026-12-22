# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Trace only this qualifier's child within explicit owner interval markers."""
import ctypes, os, signal, struct, time
from qualify_publish_basic import PIN, Q, U64, require
NAMES={257:'openat',1:'write',74:'fsync',3:'close'}
MARKER=0x4849415055424c31
REG_NAMES=('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx','rdx','rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base','gs_base','ds','es','fs','gs')
class Regs(ctypes.Structure):
    _fields_=[(name,ctypes.c_ulonglong) for name in REG_NAMES]
def signed(value):return value-2**64 if value>=2**63 else value
def inventory(pid):
    result={}
    for name in os.listdir('/proc/'+str(pid)+'/fd'):
        try:
            path='/proc/'+str(pid)+'/fd/'+name
            target=os.readlink(path);info=os.stat(path)
            result[name]={'target':target,'dev':info.st_dev,'ino':info.st_ino,'mode':info.st_mode}
        except FileNotFoundError:continue
    return result

def traced_call(owner,request,*,inject=None,mutation=None,corrupt=None,
                output_size=128,workspace_size=9216,end_observer=None):
    source=ctypes.create_string_buffer(request,len(request))
    output=ctypes.create_string_buffer(bytes([0xa5])*output_size,output_size)
    workspace=ctypes.create_string_buffer(bytes([0x5a])*workspace_size,workspace_size)
    libc=ctypes.CDLL(None,use_errno=True)
    libc.ptrace.argtypes=[ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p,ctypes.c_void_p]
    libc.ptrace.restype=ctypes.c_long;libc.syscall.restype=ctypes.c_long
    def ptrace(operation,pid,address=0,data=0):
        ctypes.set_errno(0);result=libc.ptrace(operation,pid,address,data);error=ctypes.get_errno()
        if result==-1 and error:raise OSError(error,'ptrace operation '+str(operation))
        return result
    def remote_bytes(pid,address,size):
        result=bytearray()
        for offset in range(0,size,8):result.extend(Q(ptrace(2,pid,address+offset,0)&U64))
        return bytes(result[:size])
    def remote_path(pid,address):
        result=bytearray()
        for offset in range(0,256,8):
            part=remote_bytes(pid,address+offset,8);result.extend(part.split(b'\0',1)[0])
            if b'\0' in part:return bytes(result)
        raise AssertionError('owner syscall pathname exceeded private limit')
    reader,writer=os.pipe2(os.O_CLOEXEC)
    deadline=time.monotonic()+20
    pid=os.fork()
    if pid==0:
        try:
            os.close(reader);ptrace(0,0);os.kill(os.getpid(),signal.SIGSTOP)
            libc.syscall(ctypes.c_long(186),ctypes.c_ulonglong(MARKER),ctypes.c_ulonglong(1))
            code=owner(source,len(request),output,output_size,workspace,workspace_size)
            libc.syscall(ctypes.c_long(186),ctypes.c_ulonglong(MARKER),ctypes.c_ulonglong(2))
            packet=Q(code)
            require(os.write(writer,packet)==len(packet),'trace report short write')
            os._exit(0)
        except BaseException as failure:
            try:os.write(writer,('observer child: '+repr(failure)).encode()[:4096])
            except OSError:pass
            os._exit(91)
    os.close(writer)
    events=[];pending=None;counts={}
    active=begun=returned=ended=mutated=corrupted=False
    baseline=terminal=end_result=terminal_output=terminal_workspace=terminal_source=None
    injections=[] if inject is None else (inject if isinstance(inject,list) else [inject])
    injected=set()
    mode,job,retained,lock=struct.unpack_from('<4Q',request,16) if len(request)>=64 else (0,0,0,0)
    def wait():
        while time.monotonic()<deadline:
            waited,status=os.waitpid(pid,os.WNOHANG)
            if waited:return status
            time.sleep(0.0005)
        raise TimeoutError('single original 20-second observation deadline exceeded')
    def match(spec,event):
        return spec is not None and event.get('role')==spec['role'] and event.get('occurrence')==spec.get('occurrence',1)
    try:
        status=wait()
        if os.WIFEXITED(status):
            ended=True
            raise AssertionError(('trace child failed before stop',os.WEXITSTATUS(status),os.read(reader,4096).decode(errors='replace')))
        require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,'trace child not stopped')
        ptrace(0x4200,pid,0,1|(1<<20))
        while True:
            ptrace(24,pid);status=wait()
            if os.WIFEXITED(status):
                ended=True;require(os.WEXITSTATUS(status)==0,('trace child exited',os.WEXITSTATUS(status)));break
            if os.WIFSIGNALED(status):
                ended=True;raise AssertionError(('trace child signaled',os.WTERMSIG(status)))
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status)==(signal.SIGTRAP|0x80),'unexpected trace stop')
            registers=Regs();ptrace(12,pid,0,ctypes.addressof(registers))
            information=ctypes.create_string_buffer(88)
            require(ptrace(0x420e,pid,88,ctypes.addressof(information))>=24,'syscall stop information unavailable')
            stop_kind=information.raw[0];require(stop_kind in (1,2),'unrecognized syscall stop kind')
            if stop_kind==1:
                require(pending is None,'previous syscall exit missing')
                pending={'number':registers.orig_rax,'args':[registers.rdi,registers.rsi,registers.rdx,registers.r10,registers.r8,registers.r9],'inside_owner':active}
                if registers.orig_rax==186 and registers.rdi==MARKER:
                    if registers.rsi==1:
                        require(not begun,'duplicate owner entry');begun=active=True;baseline=inventory(pid)
                    elif registers.rsi==2:
                        require(begun and not returned,'invalid owner return');active=False;returned=True;terminal=inventory(pid)
                        terminal_output=remote_bytes(pid,ctypes.addressof(output),output_size)
                        terminal_workspace=remote_bytes(pid,ctypes.addressof(workspace),workspace_size)
                        terminal_source=remote_bytes(pid,ctypes.addressof(source),len(request))
                        if end_observer is not None:end_result=end_observer(pid,terminal_output)
                    else:raise AssertionError('invalid private marker')
                elif active and registers.orig_rax in NAMES:
                    role=NAMES[registers.orig_rax]
                    if registers.orig_rax==257:
                        pending['path_hex']=remote_path(pid,registers.rsi).hex()
                    if role=='fsync':
                        if registers.rdi==job:role='job-fsync'
                        elif mode==1 and registers.rdi==retained:role='retained-fsync'
                        elif mode==1 and registers.rdi==lock:role='lock-fsync'
                        else:role='file-fsync'
                    if role=='write':
                        pending['requested_write_bytes']=registers.rdx
                        require(registers.rdx<=8192,'write syscall exceeded original fence byte limit')
                        pending['requested_write_data']=PIN(remote_bytes(pid,registers.rsi,registers.rdx))
                    counts[role]=counts.get(role,0)+1;pending.update(role=role,occurrence=counts[role])
                    for index,spec in enumerate(injections):
                        if index not in injected and match(spec,pending):
                            require('injection_index' not in pending,'two injections address the same kernel boundary')
                            pending['injection_index']=index
                            if 'short_count' in spec:
                                require(role=='write' and 0<spec['short_count']<registers.rdx,'short-write control must execute an actual shorter write')
                                registers.rdx=spec['short_count'];ptrace(13,pid,0,ctypes.addressof(registers))
                                pending['effective_write_bytes']=registers.rdx
                                pending['real_syscall_executed']=True
                            else:
                                require(('errno' in spec)^('return_value' in spec),'one overridden syscall result required')
                                pending['overridden_result']=-spec['errno'] if 'errno' in spec else spec['return_value']
                                pending['real_syscall_executed']=bool(spec.get('after_real',False))
                                if not spec.get('after_real',False):registers.orig_rax=U64;ptrace(13,pid,0,ctypes.addressof(registers))
                            injected.add(index)
            elif pending is not None:
                raw_result=signed(registers.rax)
                if 'overridden_result' in pending:
                    pending['actual_kernel_result_before_override']=raw_result
                    registers.rax=pending['overridden_result']&U64;ptrace(13,pid,0,ctypes.addressof(registers))
                result=signed(registers.rax)
                if pending.get('role') is not None:
                    pending['result']=result;events.append(pending)
                    if match(mutation,pending) and not mutated and result>=0:mutation['callback']();mutated=True
                    if match(corrupt,pending) and not corrupted and result>=0:
                        address=ctypes.addressof(source)+corrupt.get('offset',0);word=ptrace(2,pid,address,0)&U64
                        ptrace(5,pid,address,word^1);corrupted=True
                pending=None
        require(begun and returned and baseline is not None and terminal is not None,'owner interval incomplete')
        packet=os.read(reader,65536)
        require(len(packet)==8,'native observation result extent differs')
        code=struct.unpack_from('<Q',packet)[0];out=terminal_output
        work=terminal_workspace;actual_source=terminal_source
        require(corrupted or actual_source==request,'readonly source changed without an injected mutation')
        require(len(injected)==len(injections),'requested kernel controls were not all injected')
        require(mutation is None or mutated,'requested filesystem boundary was not reached')
        require(corrupt is None or corrupted,'requested source boundary was not reached')
        return {'code':code,'words':list(struct.unpack('<16Q',out)) if output_size==128 else None,'events':events,
                'output':PIN(out),'workspace':PIN(work),'source':PIN(actual_source),'input_source':PIN(request),
                'descriptor_inventory_at_entry':baseline,'descriptor_inventory_at_return':terminal,'end_observation':end_result,
                'owner_entry_and_return_kernel_markers_observed':True,'report_pipe_and_process_exit_excluded_from_owner_trace':True,
                'fault_injection':inject,'filesystem_mutation_after_success':mutated,'source_mutated_by_test':corrupted,
                'native_observation_seconds':20,'deadline_reset_during_retry':False,'child_exit_zero_observed':True}
    finally:
        if not ended:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
        os.close(reader)
