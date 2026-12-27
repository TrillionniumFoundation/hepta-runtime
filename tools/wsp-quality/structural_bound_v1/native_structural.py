"""Exact pinned 2-u64 HIA caller. Numeric encoding does not grant statistical authority."""
import ctypes,fcntl,hashlib,os,platform,re
from pathlib import Path
class NativeStructuralBound:
    def __init__(self,path,expected_sha256):
        if platform.system()!="Linux" or platform.machine()!="x86_64":raise RuntimeError("Linux x86-64 required")
        if not isinstance(expected_sha256,str) or re.fullmatch("[0-9a-f]{64}",expected_sha256) is None:raise ValueError("exact SHA256 required")
        raw=Path(path).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected_sha256:raise ValueError("ELF identity")
        self.fd=os.memfd_create("hia-structural-bound",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        self.closed=False;self.calls=0
        try:
            view=memoryview(raw)
            while view:
                n=os.write(self.fd,view)
                if n<=0:raise OSError("short write")
                view=view[n:]
            os.lseek(self.fd,0,os.SEEK_SET)
            fcntl.fcntl(self.fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
            self.library=ctypes.CDLL("/proc/self/fd/"+str(self.fd))
            self.function=self.library.wsp_structural_calls_lower_q48
            self.function.argtypes=[ctypes.c_uint64,ctypes.c_uint64]
            self.function.restype=ctypes.c_uint64
        except BaseException:
            os.close(self.fd);self.closed=True;raise
    def lower_q48(self,k,j):
        if self.closed:raise RuntimeError("closed")
        if any(type(x) is not int or not 0<=x<(1<<64) for x in (k,j)):raise ValueError("two exact u64 words required")
        self.calls+=1
        return int(self.function(k,j))
    def close(self):
        if not self.closed:os.close(self.fd);self.closed=True
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
