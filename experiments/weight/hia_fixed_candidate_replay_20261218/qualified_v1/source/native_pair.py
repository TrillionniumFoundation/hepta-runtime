"""Qualified native wrapper reused for one eight-call saved-candidate task."""
import ctypes,os,time
from io_support import need,sha,canonical,Guarded
FEnv=ctypes.c_uint32*8
COUNTERS={"native_calls":0,"native_calls_returned":0,"native_head_calls":0,"native_argmax_calls":0}
START=time.monotonic()
OUT=None
def budget(p):need(time.monotonic()-START<p["wall_seconds"],"frozen worker wall cap")
def log(value):
    with (OUT/"NATIVE_CALL_LOG.jsonl").open("ab") as f:
        f.write(canonical(value)+b"\n");f.flush();os.fsync(f.fileno())

class FloatingEnvironment:
    def __init__(self,path):
        self.library=ctypes.CDLL(path,mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.get=self.library.fegetenv;self.set=self.library.fesetenv
        self.get.argtypes=[ctypes.POINTER(FEnv)];self.get.restype=ctypes.c_int
        self.set.argtypes=[ctypes.POINTER(FEnv)];self.set.restype=ctypes.c_int
        need(ctypes.sizeof(FEnv)==32,'pinned x86-64 glibc fenv_t')
    def capture(self):
        value=FEnv();need(self.get(ctypes.byref(value))==0,'fegetenv');return value
    def install(self,value):need(self.set(ctypes.byref(value))==0,'fesetenv')


def invoke(function,environment,raw,output_size,kind,ordinal,p):
    budget(p);need(COUNTERS['native_calls']<p['native_call_cap'],'native invocation cap')
    source=Guarded(raw);output=Guarded(b'\xa5'*output_size)
    log({'phase':'before_native','ordinal':ordinal,'kind':kind,'input_sha256':sha(raw),**COUNTERS})
    started=time.monotonic();saved=environment.capture()
    try:
        before=environment.capture();COUNTERS['native_calls']+=1;COUNTERS['native_'+kind+'_calls']+=1
        status=int(function(source.pointer,len(raw),output.pointer,output_size));COUNTERS['native_calls_returned']+=1
        after=environment.capture()
    finally:environment.install(saved)
    restored=environment.capture()
    record={'ordinal':ordinal,'kind':kind,'status':status,'input_sha256':sha(raw),
        'output_sha256':sha(output.data()),'input_unchanged':source.all()==source.before,
        'canaries_unchanged':source.canaries() and output.canaries(),
        'mxcsr_before':before[7],'mxcsr_after':after[7],'mxcsr_restored':restored[7],
        'mxcsr_restoration_passed':before[7]==after[7]==saved[7]==restored[7],
        'wall_seconds':time.monotonic()-started}
    record['passed']=status==0 and record['input_unchanged'] and record['canaries_unchanged'] and record['mxcsr_restoration_passed']
    if status:record['complete_output_unchanged']=output.all()==output.before
    log(dict(record,phase='after_native'));return output.data(),record

