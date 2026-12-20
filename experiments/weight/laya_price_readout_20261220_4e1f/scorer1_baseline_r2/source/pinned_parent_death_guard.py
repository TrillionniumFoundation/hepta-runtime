"""Previously qualified Linux install function; unrelated legacy CLI removed."""
import ctypes,os,signal,sys
def need(ok,label):
    if not ok:raise RuntimeError(label)
def install(expected_parent):
    need(sys.platform=="linux" and expected_parent>1,"Linux and explicit original parent required")
    need(os.getppid()==expected_parent,"original parent already changed")
    libc=ctypes.CDLL(None,use_errno=True);prctl=libc.prctl
    prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong];prctl.restype=ctypes.c_int
    if prctl(1,int(signal.SIGKILL),0,0,0)!=0:raise OSError(ctypes.get_errno(),"PR_SET_PDEATHSIG")
    # If the original parent died before prctl, Linux may have reparented us.
    if os.getppid()!=expected_parent:os.kill(os.getpid(),signal.SIGKILL)
    actual=ctypes.c_int(0)
    if prctl(2,ctypes.addressof(actual),0,0,0)!=0:raise OSError(ctypes.get_errno(),"PR_GET_PDEATHSIG")
    need(actual.value==int(signal.SIGKILL),"installed signal readback")
    need(os.getppid()==expected_parent,"parent changed after readback")
    return {"parent_pid":expected_parent,"pid":os.getpid(),"pdeathsig":actual.value,"scope":"this scientific PID, not arbitrary descendants"}
