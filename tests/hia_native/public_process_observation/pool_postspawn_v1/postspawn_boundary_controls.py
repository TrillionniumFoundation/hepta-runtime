#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private ABI/error-injection controls, separate from original Rust comparisons.

Every policy wrapper first executes the admitted real HIA. It then performs one
declared frame/return mutation. Callback failures are private capability tests,
not claims about a production Tokio driver. No raw worker enters Python.
"""
import ctypes,json,os,select,struct,time,traceback
from types import SimpleNamespace

CALL=0xfffffff0;GROW=0xffffffd0;RESOURCE=0xfffffffc;MAX=(1<<64)-1

def run(context,native,commands):
 g=SimpleNamespace(**context);rows=[];real=g.IMAGE(native.images['postspawn'])
 def word(p,n):return ctypes.c_uint64.from_address(p+n).value
 def put(p,n,v):ctypes.c_uint64.from_address(p+n).value=v
 def live(session):
  status=g.Path('/proc/'+str(session.child.pid)+'/status').read_text()
  assert 'PPid:\t'+str(os.getpid())+'\n' in status
  assert not any(x[0]==5 for x in struct.iter_unpack('<4Q',session.logs()))
 def spin(session):
  begin=time.monotonic();pending=0
  while True:
   code=session.api['poll'](session.request)
   if code!=g.WAIT:return code,pending
   pending+=1;assert time.monotonic()-begin<10;time.sleep(.0002)
 def finish(label,session,detail):
  live(session);detail.update(label=label,child_live_before_fixture_cleanup=True,cleanup=session.close())
  assert detail['cleanup']['FD_set_unchanged'];rows.append(detail)
 class Wrapped:
  def __init__(self,label,when,mutate):
   self.label=label;self.when=when;self.mutate=mutate;self.hit=0;self.errors=[];self.record={};self.calls=0;self.session=None
   self.fn=g.IMAGE(self.call)
  def call(self,i,n,o,on,w,wn):
   try:
    self.calls+=1;rc=int(real(i,n,o,on,w,wn))
    if not self.hit and self.when(rc,i,n,o,on,w,wn):
     self.hit+=1
     self.record.update(original_return=rc,output_before=ctypes.string_at(o,min(on,256)).hex(),
                        action_before=ctypes.string_at(w+256,128).hex() if w and wn>=384 else None)
     rc=self.mutate(self,rc,i,n,o,on,w,wn)
     self.record.update(injected_return=rc,output_after=ctypes.string_at(o,min(on,256)).hex(),
                        action_after=ctypes.string_at(w+256,128).hex() if w and wn>=384 else None)
    return rc
   except BaseException:
    self.errors.append(traceback.format_exc());return g.INVALID
 def reject(label,when,mutate,spec=None,expected=None):
  hook=Wrapped(label,when,mutate);s=None
  try:
   s=g.Session(native,spec or dict(mode='actual'),commands,'boundary-'+label,policy=ctypes.cast(hook.fn,g.P).value);hook.session=s
   code,pending=spin(s);assert not hook.errors,hook.errors
   assert hook.hit==1 and code==(g.INVALID if expected is None else expected),(label,hook.hit,hex(code),hook.record)
   p=g.P(1);n=g.U(1);assert s.api['result'](s.request,ctypes.byref(p),ctypes.byref(n))==g.INVALID and not p.value and n.value==0
   assert s.api['poll'](s.request)==g.INVALID
   assert s.api['drop'](s.request)==0 and s.api['drop'](s.request)==0
   finish(label,s,dict(kind='real_HIA_single_mutation_rejection',returned=code,pending=pending,calls=hook.calls,mutation=hook.record))
  finally:
   if s is not None:s.emergency()
 def rc_is(value):return lambda rc,*rest:rc==value
 def replace_return(value):return lambda hook,rc,*rest:value
 for label,rc in [('grow',GROW),('call',CALL),('wait',g.WAIT),('terminal',128)]:
  reject('u64-'+label,rc_is(rc),lambda h,r,*a:r+(1<<32))
 reject('premature-WAIT',lambda *a:True,replace_return(g.WAIT))
 reject('premature-terminal',lambda *a:True,replace_return(128))
 for label,at,value in [('magic',0,0),('kind-zero',8,0),('kind-three',8,3),('kind-high',8,1<<32),('need-zero',16,0),('need-high',16,1<<63),('reserved',24,1)]:
  def change(h,r,i,n,o,on,w,wn,at=at,value=value):put(o,at,value);return r
  reject('grow-'+label,rc_is(GROW),change)
 for label,at,value in [('magic',0,0),('sequence',8,0),('action-zero',16,0),('action-high',16,1<<32),('argument',24,1),
                       ('reserved32',32,1),('reserved40',40,1),('input-at',48,MAX),('input-size',56,1),('reply-at',64,1),('reply-size',72,1),
                       ('value',80,1),('extent',88,1),('reserved96',96,1),('reserved104',104,1),('reserved112',112,1),('reserved120',120,1)]:
  def change(h,r,i,n,o,on,w,wn,at=at,value=value):put(w+256,at,value);return r
  reject('effect-'+label,rc_is(CALL),change)
 finals=[('magic',0,0),('outcome',8,2),('terminal',16,2),('identity-extent',24,MAX),('origin',32,5),('errno',40,4096),
         ('diagnostic-extent',48,MAX),('sequence',56,0),('identity-kind',64,9)]
 finals.extend(('reserved-'+str(at),at,1) for at in range(72,128,8))
 finals.extend([('success-origin',32,1),('success-errno',40,1),('success-kind',64,1),
                ('nested-magic',128,0),('nested-status',136,2),('nested-kind',144,1),('nested-errno',152,1),
                ('nested-uid-high',168,1<<32),('nested-argv-overrun',192,MAX),('nested-diagnostic',200,1),('nested-reserved',208,1)])
 for label,at,value in finals:
  def change(h,r,i,n,o,on,w,wn,at=at,value=value):assert at+8<=on;put(o,at,value);return r
  reject('final-'+label,rc_is(128),change)
 for label,at,value in [('origin-zero',32,0),('kind-zero',64,0),('errno-zero',40,0),('terminal-set',16,1),('empty-diagnostic',48,0)]:
  def change(h,r,i,n,o,on,w,wn,at=at,value=value):put(o,at,value);return r
  reject('error-'+label,rc_is(128),change,dict(mode='errno',errno=13))
 # A failure while the actual Child guard is held must keep cleanup authority.
 reject('held-before-identity-u64',lambda rc,i,n,o,on,w,wn:rc==CALL and word(w+272,0)==15,
        lambda h,r,*a:r+(1<<32))
 # Re-entry is rejected while the real outer poll owns the request.
 h=Wrapped('busy',lambda rc,i,n,o,on,w,wn:rc==CALL and word(w+272,0)==15,
           lambda h,r,*a:(h.record.update(reentrant_drop=h.session.api['drop'](h.session.request)) or r))
 s=None
 try:
  s=g.Session(native,dict(mode='actual'),commands,'boundary-busy',policy=ctypes.cast(h.fn,g.P).value);h.session=s
  answer=s.run();assert not h.errors and h.hit==1 and h.record['reentrant_drop']==g.BUSY
  finish('reentrant-drop-busy',s,dict(kind='actual_poll_reentry',answer=answer,mutation=h.record))
 finally:
  if s is not None:s.emergency()

 # Every effect consumes a complete frame; the following runs the real HIA
 # against one private input mutation while preserving the complete caller TU.
 for label,at,value in [('magic',0,0),('pid-high',8,1<<32),('pidfd-bool',16,2),('initial-overrun',56,MAX),('expected-overrun',64,MAX),
                       ('reserved72',72,1),('reserved80',80,1),('reserved88',88,1),('identity-magic',96,0),('identity-status',104,2),
                       ('identity-uid-high',136,1<<32),('identity-reserved',176,1)]:
  copied=[];errors=[];hits=[]
  def invoke(i,n,o,on,w,wn,at=at,value=value):
   try:
    if not copied:
     raw=bytearray(ctypes.string_at(i,n));assert at+8<=n;struct.pack_into('<Q',raw,at,value)
     copied.append(ctypes.create_string_buffer(bytes(raw)));hits.append(commands.evidence('boundary-input-'+label,bytes(raw)))
    return int(real(ctypes.addressof(copied[0]),n,o,on,w,wn))
   except BaseException:errors.append(traceback.format_exc());return g.INVALID
  cb=g.IMAGE(invoke);s=None
  try:
   s=g.Session(native,dict(mode='actual'),commands,'boundary-input-'+label,policy=ctypes.cast(cb,g.P).value)
   code,_=spin(s);assert not errors and hits and code==g.INVALID,(label,hex(code),errors)
   finish('input-'+label,s,dict(kind='actual_HIA_invalid_private_input',input=hits[0],returned=code))
  finally:
   if s is not None:s.emergency()

 # Constructor metadata and capability validation uses a genuine, owned
 # identity mapping. Only the private struct view is altered, never its pages.
 s=g.Session(native,dict(mode='actual'),commands,'boundary-constructor')
 try:
  actual=g.Result();assert native.observe(ctypes.byref(native.tables.identity),ctypes.byref(native.anchor),s.child.pid,ctypes.byref(actual))==0
  expected=ctypes.create_string_buffer(b'/usr/bin/cat\0');dev,ino=struct.unpack_from('<2Q',s.actual,48)
  try:
   checks=['null-policy','null-owner','null-scheduler','null-initial','null-expected','huge-expected','self','magic','bytes','extent','map-base','map-data','map-capacity']
   checks+=['callback-'+name for name,_ in g.Scheduler._fields_[1:]]+['context']
   for label in checks:
    value=g.Result.from_buffer_copy(actual);value.self=ctypes.addressof(value)
    scheduler=g.Scheduler.from_buffer_copy(s.sched);out=g.P(1)
    args=[native.images['postspawn'],s.owner,ctypes.byref(scheduler),ctypes.byref(value),expected,len(expected.value)+1,dev,ino,s.deadline,0,ctypes.byref(out)]
    if label=='null-policy':args[0]=None
    elif label=='null-owner':args[1]=None
    elif label=='null-scheduler':args[2]=None
    elif label=='null-initial':args[3]=None
    elif label=='null-expected':args[4]=None
    elif label=='huge-expected':args[5]=MAX
    elif label=='self':value.self=0
    elif label=='magic':value.magic=0
    elif label=='bytes':value.bytes=None
    elif label=='extent':value.extent=127
    elif label=='map-base':value.allocation.base=None
    elif label=='map-data':value.allocation.data=None
    elif label=='map-capacity':value.allocation.capacity=MAX
    elif label=='context':scheduler.context=None
    else:setattr(scheduler,label.removeprefix('callback-'),None)
    code=s.api['new'](*args);assert code==g.INVALID and not out.value,(label,code,out.value)
    rows.append(dict(label='constructor-'+label,kind='private_ABI_rejection',returned=code))
  finally:assert native.result_free(ctypes.byref(actual))==0
  finish('constructor-all-cleanup',s,dict(kind='constructor_failure_loan_cleanup'))
 finally:s.emergency()

 # Actual Pending states: unpolled, scheduler budget, original Sleep and FIFO.
 for kind in ('unpolled','budget','sleep','queued'):
  s=g.Session(native,dict(mode='actual'),commands,'lifecycle-'+kind)
  try:
   if kind=='budget':assert native.schedule_budget(s.sched.context,1)==0
   if kind=='queued':
    assert ctypes.CFUNCTYPE(g.U,g.P,g.P)(s.cap.lock_poll)(s.cap.context,s.key)==0;s.held=True
   polls=0
   if kind!='unpolled':
    until=time.monotonic()+3
    while True:
     code=s.api['poll'](s.request);polls+=1;assert code==g.WAIT,(kind,code)
     view=(g.U*5)();assert native.schedule_view(s.sched.context,view)==0
     if kind!='queued' or view[1]==2:break
     assert time.monotonic()<until;time.sleep(.0002)
   before=s.logs();assert not any(x[0]==3 for x in struct.iter_unpack('<4Q',before))
   assert s.api['drop'](s.request)==0 and s.api['drop'](s.request)==0
   view=(g.U*5)();assert native.schedule_view(s.sched.context,view)==0 and view[1]==0
   assert s.api['poll'](s.request)==g.INVALID
   finish('drop-'+kind,s,dict(kind='real_pending_or_unpolled_drop',polls=polls,events_before=commands.evidence('drop-'+kind+'-before',before)))
  finally:s.emergency()

 # Registration failure contract: a producer can fail before registration or
 # register then undo its complete registration before returning RESOURCE.
 NEW=ctypes.CFUNCTYPE(g.U,g.P,g.P,g.U,g.U,g.U);DROP=ctypes.CFUNCTYPE(g.U,g.P,g.P)
 for case in ('before-registration','after-rollback','drop-retry'):
  callbacks=[];calls=[];original_new=native.schedule_new
  def setup(*args):
   rc=original_new(*args)
   if rc:return rc
   scheduler=ctypes.cast(args[-1],ctypes.POINTER(g.Scheduler)).contents
   raw_new=NEW(scheduler.selection_new);raw_drop=DROP(scheduler.selection_drop)
   def register(c,key,kind,low,high):
    calls.append(['new',kind])
    if case=='before-registration':return RESOURCE
    rc=raw_new(c,key,kind,low,high)
    if rc:return rc
    if case=='after-rollback':
     rc=raw_drop(c,key);calls.append(['producer-rollback',rc]);return RESOURCE if rc==0 else rc
    return 0
   def retire(c,key):
    calls.append(['drop'])
    if case=='drop-retry' and sum(x[0]=='drop' for x in calls)==1:return RESOURCE
    return raw_drop(c,key)
   a=NEW(register);b=DROP(retire);callbacks.extend((a,b,raw_new,raw_drop));scheduler.selection_new=ctypes.cast(a,g.P).value;scheduler.selection_drop=ctypes.cast(b,g.P).value
   return 0
  native.schedule_new=setup;s=None
  try:
   s=g.Session(native,dict(mode='actual'),commands,'registration-'+case)
   native.schedule_new=original_new
   if case=='drop-retry':
    assert native.schedule_budget(s.sched.context,1)==0;assert s.api['poll'](s.request)==g.WAIT
    assert s.api['drop'](s.request)==RESOURCE
    view=(g.U*5)();assert native.schedule_view(s.sched.context,view)==0 and view[1]==1
    assert s.api['drop'](s.request)==0
    assert sum(x[0]=='drop' for x in calls)==2
   else:
    assert s.api['poll'](s.request)==RESOURCE
    view=(g.U*5)();assert native.schedule_view(s.sched.context,view)==0 and view[1]==0
    assert s.api['drop'](s.request)==0
    assert not any(x[0]=='drop' for x in calls)
   finish('registration-'+case,s,dict(kind='failure_atomic_registration_and_retry',calls=calls))
  finally:
   native.schedule_new=original_new
   if s is not None:s.emergency()

 # All simple scheduler returns are full u64, not low-bit booleans.
 CB1=ctypes.CFUNCTYPE(g.U,g.P);CB2=ctypes.CFUNCTYPE(g.U,g.P,g.P);CB3=ctypes.CFUNCTYPE(g.U,g.P,g.P,g.U)
 for name,proto in [('is_cancelled',CB1),('is_stopped',CB1),('poll_budget',CB2),('cancel_poll',CB2),('stop_poll',CB2),('timer_poll',CB3)]:
  callbacks=[];calls=[];original_new=native.schedule_new
  def setup(*args):
   rc=original_new(*args)
   if rc:return rc
   scheduler=ctypes.cast(args[-1],ctypes.POINTER(g.Scheduler)).contents;orig=proto(getattr(scheduler,name))
   def altered(*a):calls.append(list(a));return int(orig(*a))+(1<<32)
   cb=proto(altered);callbacks.extend((orig,cb));setattr(scheduler,name,ctypes.cast(cb,g.P).value);return 0
  native.schedule_new=setup;s=None
  try:
   s=g.Session(native,dict(mode='actual'),commands,'scheduler-u64-'+name);native.schedule_new=original_new
   code,_=spin(s);assert code==g.INVALID and calls
   finish('scheduler-u64-'+name,s,dict(kind='private_callback_full_u64_rejection',calls=len(calls)))
  finally:
   native.schedule_new=original_new
   if s is not None:s.emergency()

 # The child wait record is checked before cached terminal state is committed.
 TRY=ctypes.CFUNCTYPE(g.U,g.P,g.P,ctypes.POINTER(g.U))
 for name,at,value in [('kind',0,3),('status-with-pending',1,1),('errno-with-pending',2,1),('reserved',3,1)]:
  callbacks=[];calls=[];original_test_new=native.test_new
  def setup(pid,out):
   rc=original_test_new(pid,out)
   if rc:return rc
   cap=ctypes.cast(out,ctypes.POINTER(g.Child)).contents;original=TRY(cap.try_wait)
   def altered(c,key,frame):
    rc=original(c,key,frame)
    if rc:return rc
    before=list(frame[:4]);frame[at]=value;calls.append(dict(before=before,after=list(frame[:4])));return 0
   cb=TRY(altered);callbacks.extend((original,cb));cap.try_wait=ctypes.cast(cb,g.P).value;return 0
  native.test_new=setup;s=None
  try:
   s=g.Session(native,dict(mode='actual'),commands,'wait-frame-'+name);native.test_new=original_test_new
   code,_=spin(s);assert code==g.INVALID and len(calls)==1
   finish('wait-frame-'+name,s,dict(kind='actual_try_wait_frame_rejection',calls=calls))
  finally:
   native.test_new=original_test_new
   if s is not None:s.emergency()

 # FD 0 runs in an owned fork child, with the same loaded immutable images.
 # The first test producer pidfd is obtained at zero; the caller retains no
 # fake fd. A second variant moves that borrowed fd to >=64, leaving zero for
 # the actual OwnedChild signal pidfd constructor.
 move=g.configure(native.test,'postspawn_test_move_internal_fd',[g.P,g.U]);fdview=g.configure(native.test,'postspawn_test_internal_fd',[g.P])
 for variant in ('internal-zero','signal-zero'):
  before=g.live_fds();readfd,writefd=os.pipe2(os.O_CLOEXEC);pid=os.fork()
  if pid==0:
   os.close(readfd);s=None
   try:
    try:os.close(0)
    except OSError as error:assert error.errno==9
    original_owner_new=native.owner_new;observed={}
    def construct(images,anchor,child,out):
     c=ctypes.cast(child,ctypes.POINTER(g.Child)).contents;observed['internal_before']=fdview(c.context)
     assert observed['internal_before']==0
     if variant=='signal-zero':assert move(c.context,64)==0;observed['internal_after']=fdview(c.context);assert observed['internal_after']>=64
     rc=original_owner_new(images,anchor,child,out)
     if rc==0:
      observed['fd0_target']=os.readlink('/proc/self/fd/0');assert 'pidfd' in observed['fd0_target']
     return rc
    native.owner_new=construct
    s=g.Session(native,dict(mode='actual'),commands,'fd0-'+variant,controlled=False);native.owner_new=original_owner_new
    answer=s.run();live(s);cleanup=s.close();s=None
    result=dict(status='PASS',kind='owned_fork_actual_fd0',variant=variant,observed=observed,answer=answer,cleanup=cleanup)
    data=json.dumps(result).encode();at=0
    while at<len(data):at+=os.write(writefd,data[at:])
    os.close(writefd);os._exit(0)
   except BaseException:
    if s is not None:s.emergency()
    os.write(writefd,json.dumps(dict(status='FAIL',traceback=traceback.format_exc())).encode());os.close(writefd);os._exit(1)
  os.close(writefd);data=bytearray();until=time.monotonic()+30;reaped=False
  try:
   while True:
    left=until-time.monotonic();assert left>0,'FD0 control exchange deadline'
    ready,_,_=select.select([readfd],[],[],left);assert ready
    part=os.read(readfd,65536)
    if not part:break
    data.extend(part)
   waited,status=os.waitpid(pid,0);reaped=True;assert waited==pid and status==0,bytes(data)
  finally:
   os.close(readfd)
   if not reaped:
    # This exact unreaped fork child remains owned by this parent; its PID
    # cannot have been recycled before the wait below.
    try:os.kill(pid,9)
    except ProcessLookupError:pass
    assert os.waitpid(pid,0)[0]==pid
  assert g.live_fds()==before
  value=json.loads(data);assert value['status']=='PASS'
  def bind_child_evidence(v):
   if isinstance(v,dict):
    if {'path','bytes','sha256'}<=v.keys():commands.guard.capture(g.Path(v['path']),{k:v[k] for k in ('bytes','sha256')})
    for x in v.values():bind_child_evidence(x)
   elif isinstance(v,list):
    for x in v:bind_child_evidence(x)
  bind_child_evidence(value)
  value['record']=commands.evidence('fd0-'+variant+'.json',bytes(data));rows.append(value)
 return dict(schema='hia.postspawn.private-boundary-controls.v1',controls=len(rows),rows=rows,
  original_method_comparisons=False,production_Tokio_scheduler_qualified=False,
  producer_registration_failure_contract='failed new leaves no live registration; failed drop retains registration for retry',
  all_callback_faults_test_only=True,all_mutated_HIA_frames_test_only=True)
