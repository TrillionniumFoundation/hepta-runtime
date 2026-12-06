#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private one-call register controls in the controller's own method workers.

Uses the complete fixed Root attach/stop/detach implementation. All ordinary
instruction/data memory remains unchanged. Only selected syscall returns are
controlled; a close error is presented after the real successful close.
"""
import ctypes
import errno
import os

U64=(1<<64)-1

def create(base,pid,kind):
    class OwnedChildFault(base.Fault):
        def __init__(self):
            super().__init__(pid,kind,'/')
            self.child_pid=None;self.signal_fd=None;self.external_fd_observed=None
            self.steps=0;self.signal_error=False;self.killed=False;self.external_closes=0
            self.thread.name='owned-child-private-syscall-observer'

        def entry(self,regs):
            nr=int(regs.orig_rax)
            args=[int(x) for x in (regs.rdi,regs.rsi,regs.rdx,regs.r10,regs.r8,regs.r9)]
            external=nr==434 and args[1]==0
            internal=kind=='zero-id' and nr==434 and args[1]==2048
            if internal:
                assert self.child_pid is None,'one actual Child reaper pidfd'
                with open('/proc/'+str(args[0])+'/status') as f:
                    status=dict(line.rstrip().split(':',1) for line in f if ':' in line)
                assert int(status['PPid'])==self.pid and int(status['Uid'].split()[0])==os.geteuid()
                self.child_pid=args[0]
            if external:
                assert self.child_pid is None,'exactly one independent signal pidfd construction'
                with open('/proc/'+str(args[0])+'/status') as f:
                    status=dict(line.rstrip().split(':',1) for line in f if ':' in line)
                assert int(status['PPid'])==self.pid and int(status['Uid'].split()[0])==os.geteuid()
                self.child_pid=args[0]
            signal=nr==424 and self.signal_fd is not None and args[0]==self.signal_fd
            wait=nr==61 and self.child_pid is not None and args[0]==self.child_pid
            kill=nr==62 and self.child_pid is not None and args[0]==self.child_pid
            close=nr==3 and self.signal_fd is not None and args[0]==self.signal_fd
            label='actual-Child-reaper-pidfd' if internal else 'external-pidfd-open' if external else 'pidfd-signal' if signal else 'try-wait' if wait else 'start-kill' if kill else 'external-pidfd-close' if close else None
            row=dict(number=nr,args=args,label=label,relevant=label is not None,
                presented_return=None,execute_original_syscall=True)
            selected=False;presented=None;after=False
            if self.steps==0:
                if kind.startswith('pidfd-open-'):
                    selected=external;presented=-{'eintr':errno.EINTR,'enosys':errno.ENOSYS,'eperm':errno.EPERM}[kind.removeprefix('pidfd-open-')]
                elif kind in ('signal-esrch','signal-eintr','signal-eacces','signal-eacces-recheck-eio'):
                    selected=signal;presented=-({'signal-esrch':errno.ESRCH,'signal-eintr':errno.EINTR}.get(kind,errno.EACCES))
                elif kind in ('try-wait-eintr','try-wait-eio'):
                    selected=wait;presented=-(errno.EINTR if kind.endswith('eintr') else errno.EIO)
                elif kind=='wait-after-readiness-eintr':
                    selected=wait and self.killed;presented=-errno.EINTR
                elif kind=='start-kill-eacces':selected=kill;presented=-errno.EACCES
                elif kind=='reap-timeout-approved':selected=signal and args[1]==9;presented=0
                elif kind=='reap-timeout-unapproved':selected=kill and args[1]==9;presented=0
                elif kind=='external-close-eintr':selected=close;presented=-errno.EINTR;after=True
                elif kind not in ('none','fd0','zero-id'):raise AssertionError(kind)
            elif self.steps==1 and kind=='signal-eacces-recheck-eio':
                selected=wait and self.signal_error;presented=-errno.EIO
            if selected:
                assert presented is not None
                self.steps+=1;self.injections+=1
                row['presented_return']=presented;row['execute_original_syscall']=after
                if not after:
                    regs.orig_rax=U64;base.ptrace(13,self.pid,0,ctypes.byref(regs))
            return row

        def exit(self,row,regs):
            actual=ctypes.c_longlong(regs.rax).value;row['kernel_return']=actual
            if row['presented_return'] is not None:
                if row['execute_original_syscall']:
                    assert row['label']=='external-pidfd-close' and actual==0
                else:assert actual==-errno.ENOSYS,'controlled call must be suppressed before any original effect'
                regs.rax=row['presented_return']&U64;regs.orig_rax=row['number']
                base.ptrace(13,self.pid,0,ctypes.byref(regs))
            result=ctypes.c_longlong(regs.rax).value;row['delivered_return']=result
            if row['label']=='external-pidfd-open' and result>=0:
                self.signal_fd=result;self.external_fd_observed=result
            if row['label']=='pidfd-signal':
                if result<0:self.signal_error=True
                if result==0 and row['args'][1]==9 and row['presented_return'] is None:self.killed=True
            if row['label']=='external-pidfd-close' and actual==0:
                self.external_closes+=1;self.signal_fd=None
            if row['relevant']:
                row.pop('relevant');self.rows.append(row)

        def finish(self):
            result=super().finish()
            result.update(actual_child_pid=self.child_pid,external_fd_observed=self.external_fd_observed,
                actual_external_closes=self.external_closes,external_fd_still_owned=self.signal_fd,
                complete_register_width=True,executable_and_ordinary_memory_unchanged=True)
            return result
    return OwnedChildFault()
