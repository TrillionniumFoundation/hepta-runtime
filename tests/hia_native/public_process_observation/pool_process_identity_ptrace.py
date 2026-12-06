#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private process_identity syscall controls in this controller's own children.

The pinned Root observer supplies its entire attach/stop/detach implementation.
This module changes only syscall selection and records original read requests.
Read-size controls ask the kernel for a smaller span; close faults follow a real
successful close. No executable or ordinary process memory byte is changed.
"""
import ctypes
import errno
import os

U64=(1<<64)-1

def create(base,pid,root,kind):
    class IdentityFault(base.Fault):
        def __init__(self):
            super().__init__(pid,kind,root)
            self.root=os.fsencode(root).rstrip(b'/')
            self.fd_paths={};self.read_counts={};self.stat_counts={}
            self.shorts=0
            self.thread.name='identity-own-child-observer'

        def entry(self,regs):
            nr=int(regs.orig_rax)
            args=[int(x) for x in (regs.rdi,regs.rsi,regs.rdx,regs.r10,regs.r8,regs.r9)]
            path=base.cstring(self.pid,args[1]) if nr in (257,262,332) else None
            label=None
            if path==self.root+b'/stat':label='stat'
            elif path==self.root+b'/cmdline':label='cmd'
            elif path==self.root+b'/exe':label='exe'
            elif path==self.root:label='root'
            fdlabel=self.fd_paths.get(args[0]) if nr in (0,3,5,262,332) else None
            is_metadata=nr==5 or nr in (262,332) and path==b''
            if is_metadata and fdlabel:label=fdlabel+'-hint'
            elif nr in (0,3) and fdlabel:label=fdlabel
            elif nr==332 and args[1]==0:label='availability-probe'
            operation=('open' if nr==257 else 'read' if nr==0 else 'close' if nr==3 else
                'metadata' if nr in (5,262,332) else 'other')
            relevant=label is not None and operation!='other'
            row=dict(number=nr,args=args,operation=operation,label=label,relevant=relevant,
                fault_errno=None,execute_original_syscall=True,short_limit=None)
            if path is not None:row['path_hex']=path.hex()
            if operation=='read' and label:
                self.read_counts[label]=self.read_counts.get(label,0)+1
                row['ordinal']=self.read_counts[label]
            if operation=='metadata' and label:
                self.stat_counts[label]=self.stat_counts.get(label,0)+1
                row['ordinal']=self.stat_counts[label]
            target=False;error=errno.EINTR;after=False
            if not self.injections:
                if kind in ('open-stat-eintr','open-cmd-eintr','open-stat-eacces','open-cmd-eacces'):
                    target=operation=='open' and label==kind.split('-')[1]
                    error=errno.EACCES if kind.endswith('eacces') else errno.EINTR
                elif kind in ('stat-hint-eio','cmd-hint-eio','stat-hint-short','cmd-hint-short'):
                    target=operation=='metadata' and label==kind.split('-')[0]+'-hint';error=errno.EIO
                elif kind in ('read-stat-eintr','read-cmd-eintr','read-stat-eio','read-cmd-eio'):
                    target=operation=='read' and label==kind.split('-')[1]
                    error=errno.EIO if kind.endswith('eio') else errno.EINTR
                elif kind in ('read-stat-short-eio','read-cmd-short-eio'):
                    target=operation=='read' and label==kind.split('-')[1] and row.get('ordinal')==2
                    error=errno.EIO
                elif kind in ('close-stat-eintr','close-cmd-eintr'):
                    target=operation=='close' and label==kind.split('-')[1];after=True
                elif kind in ('exe-eio','exe-eintr','root-eio','root-eintr'):
                    target=operation=='metadata' and label==kind.split('-')[0]
                    error=errno.EIO if kind.endswith('eio') else errno.EINTR
                elif kind in ('none','fd0','read-stat-short','read-cmd-short'):pass
                else:raise AssertionError(kind)
                if target:
                    self.injections+=1;row['fault_errno']=error;row['execute_original_syscall']=after
                    if not after:
                        regs.orig_rax=U64;base.ptrace(13,self.pid,0,ctypes.byref(regs))
            if operation=='read' and label in ('stat','cmd') and row['fault_errno'] is None:
                selected=(kind.startswith('read-'+label+'-short') or kind==label+'-hint-short')
                if selected:
                    ordinal=row['ordinal']
                    count=1 if kind.endswith('-eio') else 3
                    if ordinal<=count:
                        limit=min(args[2],(7,3,1)[ordinal-1])
                        regs.rdx=limit;base.ptrace(13,self.pid,0,ctypes.byref(regs))
                        row['short_limit']=limit;self.shorts+=1
            return row

        def exit(self,row,regs):
            actual=ctypes.c_longlong(regs.rax).value;row['kernel_return']=actual
            if row['fault_errno'] is not None:
                if row['execute_original_syscall']:
                    assert row['operation']=='close' and actual==0
                else:assert actual==-errno.ENOSYS
                regs.rax=(-row['fault_errno'])&U64;regs.orig_rax=row['number']
                base.ptrace(13,self.pid,0,ctypes.byref(regs))
            row['delivered_return']=ctypes.c_longlong(regs.rax).value
            if row['operation']=='open' and actual>=0 and row['fault_errno'] is None and row['label'] in ('stat','cmd'):
                self.fd_paths[actual]=row['label']
            if row['operation']=='close' and actual==0:self.fd_paths.pop(row['args'][0],None)
            if row['relevant']:
                row.pop('relevant');self.rows.append(row)

        def finish(self):
            result=super().finish()
            result.update(read_size_controls=self.shorts,owned_identity_files_still_open=dict(self.fd_paths),
                executable_and_ordinary_memory_unchanged=True)
            return result
    return IdentityFault()

def normalized(trace):
    rows=[]
    for row in trace['syscalls']:
        item=dict(operation=row['operation'],label=row['label'],returned=row['delivered_return'],
            fault_errno=row['fault_errno'],execute_original_syscall=row['execute_original_syscall'])
        if row['operation']=='open':
            item['flags']=row['args'][2]
            if item['returned']>=0:item['returned']='owned-fd'
        elif row['operation']=='read':
            item['requested']=row['args'][2];item['short_limit']=row['short_limit']
        rows.append(item)
    return rows
