"""Actual live-v8 scalar payload; a proof record is never loading authority."""
import ctypes,hashlib,os,platform,stat,sys,time
from common import need,pin,ENTRY

def identity(s):
    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns

class NativeStage:
    def __init__(self,path,expected,authority,writer):
        need(authority['native_load_authorized'] is True and authority['basis']=='explicit_reviewed_operator_event','operator authority')
        need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','Linux x86-64 little endian')
        need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==8 and ctypes.sizeof(ctypes.c_uint32)==4,'SysV LP64 scalar ABI')
        self.calls=0;self.labels=set();self.writer=writer;self.fd=None
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=65536,'native file')
            h=hashlib.sha256();count=0
            while True:
                data=os.read(fd,65536)
                if not data:break
                count+=len(data);need(count<=expected['bytes'],'native grew');h.update(data)
            need(identity(st)==identity(os.fstat(fd)) and count==expected['bytes'] and h.hexdigest()==expected['sha256'],'native content identity')
            self.library=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
            self.fn=getattr(self.library,ENTRY)
            self.fn.argtypes=[ctypes.c_uint32]*3
            self.fn.restype=ctypes.c_uint64
            self.fd=fd
            writer.obj('NATIVE_LOAD.json',{'entry':ENTRY,'parameters':['u32','u32','u32'],'returns':['u64'],
                'native_artifact':expected,'opened_inode':list(identity(st)),'authority':authority,
                'load_from_same_pinned_fd':True,'live_v8_scalar_abi':True,'v9_buffer_export_claimed':False})
        except BaseException:
            os.close(fd);raise

    def call(self,expected_word,observed_word,replacement_word,label):
        need(label in ('forward','inverse') and label not in self.labels and self.calls<2,'two native calls only')
        args=[]
        for raw in (expected_word,observed_word,replacement_word):
            need(type(raw) is bytes and len(raw)==4,'four exact F32 bytes')
            args.append(int.from_bytes(raw,'little'))
        self.labels.add(label);self.calls+=1
        self.writer.put('NATIVE_'+label+'_INPUT.u32le',b''.join((expected_word,observed_word,replacement_word)))
        start=time.monotonic_ns()
        returned=int(self.fn(*args))
        elapsed=time.monotonic_ns()-start
        self.writer.put('NATIVE_'+label+'_RETURN.u64le',returned.to_bytes(8,'little'))
        rejected=returned>0xffffffff
        record={'label':label,'attempt':self.calls,'arguments_u32':args,'actual_return_u64':returned,
                'call_wall_ns':elapsed,'rejected':rejected,'error_bits':returned-2**32 if rejected else 0,
                'replacement_source':'actual return register, then little-endian serialization'}
        self.writer.obj('NATIVE_'+label+'_RECEIPT.json',record)
        need(not rejected,'native payload guard rejected; no MCP replacement available')
        output=returned.to_bytes(4,'little')
        self.writer.put('NATIVE_'+label+'_OUTPUT.f32le',output)
        return output,record

    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None
