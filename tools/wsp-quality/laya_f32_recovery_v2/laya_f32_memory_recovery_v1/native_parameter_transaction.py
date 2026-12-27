"""Pinned sealed ELF caller for the existing HIA borrowed-byte ABI."""
import ctypes,fcntl,hashlib,os,platform,re
from pathlib import Path
class NativeParameterTransaction:
    def __init__(self,path,sha256):
        if platform.system()!="Linux" or platform.machine()!="x86_64":raise RuntimeError("Linux x86-64 required")
        if type(sha256) is not str or re.fullmatch("[0-9a-f]{64}",sha256) is None:raise ValueError("exact SHA256 required")
        raw=Path(path).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=sha256:raise ValueError("native ELF identity mismatch")
        self.fd=os.memfd_create("hia-parameter-transaction",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        self.closed=False;self.calls=0
        try:
            view=memoryview(raw)
            while view:
                n=os.write(self.fd,view)
                if n<=0:raise OSError("short write")
                view=view[n:]
            # Stable Linux UAPI values, also checked against available Python names.
            for name,value in {"F_ADD_SEALS":1033,"F_GET_SEALS":1034,"F_SEAL_SEAL":1,"F_SEAL_SHRINK":2,"F_SEAL_GROW":4,"F_SEAL_WRITE":8}.items():
                if hasattr(fcntl,name) and getattr(fcntl,name)!=value:raise RuntimeError("unexpected Linux UAPI constant")
            fcntl.fcntl(self.fd,1033,15)
            if fcntl.fcntl(self.fd,1034)&15!=15:raise RuntimeError("incomplete ELF seals")
            self.library=ctypes.CDLL("/proc/self/fd/"+str(self.fd))
            self.function=self.library.wsp_f32_laya2379_transaction
            self.function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
            self.function.restype=ctypes.c_uint64
        except BaseException:
            os.close(self.fd);self.closed=True;raise
    def _invoke_u64_words(self,words):
        if self.closed:raise RuntimeError("closed")
        if len(words)!=6 or any(type(x) is not int or not 0<=x<(1<<64) for x in words):raise ValueError("six u64 ABI words required")
        self.calls+=1
        self.last_arguments_hex=[f"{x:016x}" for x in words]
        return int(self.function(*words))
    def apply(self,artifact,expected,replacement):
        if type(artifact) is not bytearray or type(expected) is not bytes or type(replacement) is not bytes:
            raise TypeError("bytearray artifact and exact bytes inputs required")
        a=(ctypes.c_ubyte*len(artifact)).from_buffer(artifact)
        e=(ctypes.c_ubyte*len(expected)).from_buffer_copy(expected)
        n=(ctypes.c_ubyte*len(replacement)).from_buffer_copy(replacement)
        status=self._invoke_u64_words([ctypes.addressof(a),len(artifact),ctypes.addressof(e),len(expected),ctypes.addressof(n),len(replacement)])
        if bytes(e)!=expected or bytes(n)!=replacement:raise RuntimeError("read-only input changed")
        return status
    def close(self):
        if not self.closed:os.close(self.fd);self.closed=True
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
