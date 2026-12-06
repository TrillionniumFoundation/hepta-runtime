#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Trace only the explicit Popen child and its kernel-reported fork children."""
import ctypes,errno,os,select,signal,struct,subprocess,time
from pathlib import Path

MASK=(1<<64)-1
PTRACE_PEEKDATA=2;PTRACE_POKEDATA=5;PTRACE_GETREGS=12;PTRACE_SETREGS=13
PTRACE_SYSCALL=24;PTRACE_SETOPTIONS=0x4200;PTRACE_GETEVENTMSG=0x4201
PTRACE_GET_SYSCALL_INFO=0x420e
OPTIONS=1|2|4|8|16|64|0x100000
WALL=0x40000000
REG_NAMES=('r15','r14','r13','r12','rbp','rbx','r11','r10','r9','r8','rax','rcx','rdx',
    'rsi','rdi','orig_rax','rip','cs','eflags','rsp','ss','fs_base','gs_base','ds','es','fs','gs')

class Registers(ctypes.Structure):_fields_=[(name,ctypes.c_uint64) for name in REG_NAMES]

class Observer:
    def __init__(self,argv,body,rules,timeout=30):
        self.argv=list(map(str,argv));self.body=body;self.rules=[dict(x,matched=0) for x in rules]
        self.timeout=timeout;self.rows=[];self.states={};self.counts={};self.output=[bytearray(),bytearray()]
        self.libc=ctypes.CDLL(None,use_errno=True);self.libc.ptrace.restype=ctypes.c_long
        self.libc.ptrace.argtypes=[ctypes.c_uint,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p]
        self.proc=None;self.started=time.monotonic();self.streams={};self.error=None

    def ptrace(self,request,pid,address=0,data=0):
        ctypes.set_errno(0)
        a=ctypes.c_void_p(address) if type(address) is int else address
        d=ctypes.c_void_p(data) if type(data) is int else data
        value=self.libc.ptrace(request,pid,a,d);error=ctypes.get_errno()
        if value==-1 and error:raise OSError(error,os.strerror(error))
        return value

    def registers(self,pid):
        r=Registers();self.ptrace(PTRACE_GETREGS,pid,0,ctypes.byref(r));return r

    def read(self,pid,address,n):
        assert address>0 and 0<=n<=262144
        if not n:return b''
        first=address&~7;last=(address+n+7)&~7
        raw=b''.join(struct.pack('<Q',self.ptrace(PTRACE_PEEKDATA,pid,at,0)&MASK) for at in range(first,last,8))
        return raw[address-first:address-first+n]

    def write(self,pid,address,raw):
        assert address>0 and len(raw)<=262144
        if not raw:return
        first=address&~7;last=(address+len(raw)+7)&~7
        before=bytearray(self.read(pid,first,last-first));before[address-first:address-first+len(raw)]=raw
        for at in range(first,last,8):self.ptrace(PTRACE_POKEDATA,pid,at,int.from_bytes(before[at-first:at-first+8],'little'))

    def cstring(self,pid,address,maximum=4096):
        result=bytearray()
        while len(result)<maximum:
            n=min(8-(address+len(result))%8,maximum-len(result))
            raw=self.read(pid,address+len(result),n)
            if b'\0' in raw:return bytes(result)+raw.split(b'\0',1)[0]
            result.extend(raw)
        raise AssertionError(('unterminated observed string',pid,address,maximum))

    def strings(self,pid,address,maximum=256):
        rows=[]
        for index in range(maximum):
            pointer=int.from_bytes(self.read(pid,address+index*8,8),'little')
            if not pointer:return rows
            rows.append(self.cstring(pid,pointer).hex())
        raise AssertionError(('unterminated observed pointer list',pid,maximum))

    def owner(self,pid,expected_parent):
        text=Path('/proc/%d/status'%pid).read_text()
        fields={line.split(':',1)[0]:line.split(':',1)[1].strip() for line in text.splitlines() if ':' in line}
        assert int(fields['PPid'])==expected_parent,(pid,fields['PPid'],expected_parent)
        assert int(fields['Uid'].split()[0])==os.getuid()
        self.rows.append(dict(kind='owned-process',pid=pid,parent=expected_parent,uid=os.getuid(),status=text))

    def info(self,pid):
        raw=ctypes.create_string_buffer(128)
        size=self.ptrace(PTRACE_GET_SYSCALL_INFO,pid,128,raw)
        assert 24<=size<=128
        data=raw.raw[:size];op=data[0];arch=struct.unpack_from('<I',data,4)[0]
        assert arch==0xc000003e,hex(arch)
        if op==1:
            assert size>=80
            nr,*args=struct.unpack_from('<7Q',data,24)
            return dict(op=op,nr=nr,args=args,kernel_size=size,kernel_hex=data.hex())
        if op==2:
            assert size>=33
            return dict(op=op,rval=struct.unpack_from('<q',data,24)[0],is_error=data[32],kernel_size=size,kernel_hex=data.hex())
        raise AssertionError(('unexpected syscall info',op,data.hex()))

    def name(self,state,entry):
        nr=entry['nr'];a=entry['args']
        names={293:'pipe2',53:'socketpair',56:'fork',57:'fork',435:'fork',3:'close',33:'dup2',157:'prctl',
            110:'getppid',59:'execve',45:'recvfrom',61:'wait4',1:'write',231:'exit_group',60:'exit'}
        if nr==257 and self.cstring(state['pid'],a[1])==b'/dev/null':return 'null-open'
        if nr==13 and a[0]==13:return 'sigpipe'
        return names.get(nr)

    def drain(self):
        if not self.streams:return
        ready,_,_=select.select(list(self.streams),[],[],0)
        for fd in ready:
            try:raw=os.read(fd,65536)
            except BlockingIOError:continue
            if raw:self.output[self.streams[fd]].extend(raw)
            else:del self.streams[fd]

    def event(self,pid,status):
        state=self.states[pid]
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            state['terminal']=True;state['status']=status
            self.rows.append(dict(kind='terminal',pid=pid,role=state['role'],wait_status=status))
            if pid==self.proc.pid:self.proc.returncode=os.waitstatus_to_exitcode(status)
            return
        assert os.WIFSTOPPED(status),(pid,status)
        sig=os.WSTOPSIG(status);event=status>>16
        if state.pop('new_child',False):self.owner(pid,state['parent'])
        deliver=0
        if event in (1,2,3):
            child=ctypes.c_ulong();self.ptrace(PTRACE_GETEVENTMSG,pid,0,ctypes.byref(child))
            assert child.value not in self.states
            self.states[child.value]=dict(pid=child.value,role='child',parent=pid,terminal=False,new_child=True,execed=False,pending=None)
            self.rows.append(dict(kind='kernel-fork',pid=pid,child=child.value,event=event))
        elif event==4:
            state['execed']=True;self.rows.append(dict(kind='kernel-exec',pid=pid))
        elif event==6:
            msg=ctypes.c_ulong();self.ptrace(PTRACE_GETEVENTMSG,pid,0,ctypes.byref(msg))
            self.rows.append(dict(kind='kernel-exit-event',pid=pid,status=msg.value))
        elif sig==(signal.SIGTRAP|0x80):
            info=self.info(pid)
            if info['op']==1:
                assert state['pending'] is None
                r=self.registers(pid)
                assert r.orig_rax==info['nr'] and [r.rdi,r.rsi,r.rdx,r.r10,r.r8,r.r9]==info['args']
                key=self.name(state,info) if not state['execed'] else None
                selected=None;number=None
                if key:
                    count_key=(state['role'],key);number=self.counts.get(count_key,0)+1;self.counts[count_key]=number
                    row=dict(kind='entry',pid=pid,role=state['role'],name=key,occurrence=number,
                        registers={name:int(getattr(r,name)) for name in REG_NAMES},**info)
                    if key=='execve':
                        row.update(path=self.cstring(pid,r.rdi).hex(),argv=self.strings(pid,r.rsi),env=self.strings(pid,r.rdx))
                    if key=='sigpipe':row['action']=self.read(pid,r.rsi,32).hex()
                    if key=='write' and state['role']=='child' and r.rdx<=4096:
                        row['buffer_hex']=self.read(pid,r.rsi,r.rdx).hex()
                    self.rows.append(row)
                    for rule in self.rules:
                        if rule['role']==state['role'] and rule['name']==key and rule['hit']==number:
                            assert rule['matched']==0 and selected is None
                            rule['matched']=1;selected=rule
                    if selected and selected['operation'] in ('fail','return'):
                        r.orig_rax=MASK;self.ptrace(PTRACE_SETREGS,pid,0,ctypes.byref(r))
                        self.rows.append(dict(kind='suppress-original-syscall',pid=pid,name=key,rule=selected.copy()))
                    if selected and selected['operation']=='truncate':
                        assert key=='write' and state['role']=='child' and r.rdi==2 and 0<selected['count']<r.rdx
                        r.rdx=selected['count'];self.ptrace(PTRACE_SETREGS,pid,0,ctypes.byref(r))
                        after=self.registers(pid);assert after.rdx==selected['count'] and after.orig_rax==1
                        self.rows.append(dict(kind='limit-actual-write',pid=pid,name=key,rule=selected.copy(),
                            registers={name:int(getattr(after,name)) for name in REG_NAMES}))
                state['pending']=dict(entry=info,name=key,number=number,rule=selected)
            else:
                pending=state['pending'];state['pending']=None
                # A newly attached fork child can begin with the inherited fork exit.
                if pending is None:
                    assert state['role']=='child'
                    self.rows.append(dict(kind='initial-child-exit-stop',pid=pid,**info))
                else:
                    key=pending['name'];rule=pending['rule']
                    if key:
                        row=dict(kind='exit',pid=pid,role=state['role'],name=key,occurrence=pending['number'],**info)
                        if key in ('pipe2','socketpair') and info['rval']==0 and not rule:
                            at=pending['entry']['args'][0 if key=='pipe2' else 3]
                            row['fd_pair']=list(struct.unpack('<2i',self.read(pid,at,8)))
                        self.rows.append(row)
                    if rule:
                        r=self.registers(pid);assert (r.rax if r.rax<1<<63 else r.rax-(1<<64))==info['rval']
                        if rule['operation'] in ('fail','return'):assert info['rval']==-errno.ENOSYS
                        elif rule['operation']=='after':assert info['rval']==rule['actual']
                        elif rule['operation']=='truncate':assert info['rval']==rule['count']
                        else:raise AssertionError(rule)
                        if rule['operation']=='fail':value=-rule['errno']
                        elif rule['operation']=='truncate':value=info['rval']
                        else:value=self.proc.pid+1 if rule['value']=='wrong-parent' else rule['value']
                        if 'bytes_hex' in rule:
                            raw=bytes.fromhex(rule['bytes_hex']);assert key=='recvfrom' and len(raw)<=8
                            self.write(pid,pending['entry']['args'][1],raw)
                        r.rax=value&MASK;self.ptrace(PTRACE_SETREGS,pid,0,ctypes.byref(r))
                        after=self.registers(pid);assert after.rax==value&MASK
                        self.rows.append(dict(kind='presented-result',pid=pid,name=key,value=value,
                            registers={name:int(getattr(after,name)) for name in REG_NAMES},rule=rule.copy()))
        else:
            assert event==0,(pid,event,status)
            if sig not in (signal.SIGSTOP,signal.SIGTRAP):deliver=sig
            self.rows.append(dict(kind='signal',pid=pid,signal=sig,delivered=deliver))
        self.ptrace(PTRACE_SYSCALL,pid,0,deliver)

    def execute(self):
        try:
            self.proc=subprocess.Popen(self.argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            root=self.proc.pid;self.owner(root,os.getpid())
            self.proc.stdin.write(self.body);self.proc.stdin.close()
            for index,stream in enumerate((self.proc.stdout,self.proc.stderr)):
                os.set_blocking(stream.fileno(),False);self.streams[stream.fileno()]=index
            while True:
                pid,status=os.waitpid(root,os.WNOHANG)
                self.drain()
                if pid:break
                assert time.monotonic()-self.started<self.timeout,'initial trace stop timeout'
                time.sleep(0.001)
            assert os.WIFSTOPPED(status) and os.WSTOPSIG(status)==signal.SIGSTOP,(root,status,bytes(self.output[1]))
            self.states[root]=dict(pid=root,parent=os.getpid(),role='parent',terminal=False,execed=False,pending=None)
            self.ptrace(PTRACE_SETOPTIONS,root,0,OPTIONS);self.ptrace(PTRACE_SYSCALL,root,0,0)
            while any(not s['terminal'] for s in self.states.values()):
                progressed=False
                for pid,state in tuple(self.states.items()):
                    if state['terminal']:continue
                    got,status=os.waitpid(pid,os.WNOHANG|WALL)
                    if got:self.event(pid,status);progressed=True
                self.drain()
                assert time.monotonic()-self.started<self.timeout,'trace timeout'
                if not progressed:time.sleep(0.0005)
            while self.streams:self.drain()
            assert all(rule['matched']==1 for rule in self.rules),self.rules
            return dict(status='PASS',argv=self.argv,returncode=self.proc.returncode,
                stdout=bytes(self.output[0]),stderr=bytes(self.output[1]),rules=self.rules,rows=self.rows,
                processes=self.states,elapsed_seconds=time.monotonic()-self.started,
                kernel_syscall_entry_evidence=True,all_traced_processes_terminal=True)
        finally:
            if self.proc is not None:
                live=[pid for pid,state in self.states.items() if not state['terminal']]
                if not self.states and self.proc.returncode is None:live=[self.proc.pid]
                for pid in live:
                    try:os.kill(pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                end=time.monotonic()+5
                while live and time.monotonic()<end:
                    for pid in live[:]:
                        try:got,status=os.waitpid(pid,os.WNOHANG|WALL)
                        except ChildProcessError:live.remove(pid);continue
                        if got:
                            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                                live.remove(pid)
                                if pid==self.proc.pid:self.proc.returncode=os.waitstatus_to_exitcode(status)
                            elif os.WIFSTOPPED(status):
                                try:self.ptrace(PTRACE_SYSCALL,pid,0,signal.SIGKILL)
                                except ProcessLookupError:pass
                    self.drain()
                    if live:time.sleep(0.001)
                assert not live,('own trace cleanup incomplete',live)
                for stream in (self.proc.stdout,self.proc.stderr):stream.close()


class DropObserver(Observer):
    """Hold only the real exec-stopped child until the explicit post-Drop fixture wait."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.held_exec=None;self.held_count=0;self.released_count=0

    def event(self,pid,status):
        if os.WIFSTOPPED(status):
            sig=os.WSTOPSIG(status);event=status>>16;state=self.states[pid]
            if event==4 and state['role']=='child':
                assert self.held_exec is None and self.held_count==0
                self.held_exec=pid;self.held_count=1;state['execed']=True
                self.rows.append(dict(kind='held-actual-child-at-exec',pid=pid,status=status))
                return
            if sig==(signal.SIGTRAP|0x80) and state['role']=='parent':
                info=self.info(pid)
                if info['op']==1:
                    assert info['nr'] not in (62,200,234,424),('StdChild Drop must not signal child',info)
                    if info['nr']==61:
                        child=self.held_exec;assert child is not None and info['args'][0]==child and info['args'][2]==0
                        self.owner(child,pid)
                        fields=Path('/proc/%d/status'%child).read_text()
                        assert 'State:\tt (tracing stop)' in fields,fields
                        pipefds=[]
                        for row in self.rows:
                            if row.get('role')=='parent' and row.get('name')=='pipe2' and row.get('kind')=='exit':
                                pipefds.extend(row['fd_pair'])
                        live={int(x) for x in os.listdir('/proc/%d/fd'%pid)}
                        assert pipefds and not set(pipefds)&live,(pipefds,live)
                        regs=self.registers(pid)
                        assert regs.orig_rax==61 and [regs.rdi,regs.rsi,regs.rdx,regs.r10,regs.r8,regs.r9]==info['args']
                        self.rows.append(dict(kind='live-child-after-parent-drop-before-fixture-reap',pid=pid,child=child,
                            child_status=fields,closed_pipe_fds=pipefds,actual_parent_live_fds=sorted(live),
                            registers={name:int(getattr(regs,name)) for name in REG_NAMES},**info))
                        self.held_exec=None;self.released_count+=1
                        self.ptrace(PTRACE_SYSCALL,child,0,0)
        return super().event(pid,status)

    def execute(self):
        result=super().execute()
        assert self.held_count==self.released_count==1 and self.held_exec is None
        result.update(held_exec_child_live_until_fixture_wait=True,all_parent_pipe_ends_closed_before_fixture_wait=True)
        return result
