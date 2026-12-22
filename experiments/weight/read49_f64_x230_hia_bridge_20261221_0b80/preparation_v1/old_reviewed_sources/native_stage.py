"""Explicit research native authority; never interpret a proof receipt as permission."""
import ctypes, hashlib, mmap, os, platform, stat, sys, time
from common import need, pin, sha

class NativeStage:
    def __init__(self,path,identity,authority,writer):
        need(authority['native_load_authorized'] is True,'native execution is not authorized')
        need(authority['basis']=='explicit_reviewed_operator_event','a mathematical receipt is not execution authority')
        need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','native platform')
        need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_size_t)==ctypes.sizeof(ctypes.c_long)==8,'LP64 ABI')
        self.writer=writer;self.calls=0;self.labels=set()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.fd=fd
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1,'native regular file')
        h=hashlib.sha256();count=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            count+=len(b);need(count<=identity['bytes'],'native file grew');h.update(b)
        after=os.fstat(fd)
        need(pin_identity(before)==pin_identity(after),'native file changed')
        need(count==identity['bytes'] and h.hexdigest()==identity['sha256'],'native exact identity')
        # The same opened inode is loaded. No user-selected symbol or alternate library.
        self.library=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.fn=self.library.wsp_f64_words_stage_v1
        self.fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
        self.fn.restype=ctypes.c_uint64
        self.libc=ctypes.CDLL(None,use_errno=True)
        self.libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        self.libc.mprotect.restype=ctypes.c_int
        writer.obj('NATIVE_LOAD.json',{'library':identity,'authority':authority,'opened_inode':list(pin_identity(before)),
            'entry':'wsp_f64_words_stage_v1','arguments':['read_pointer','u64 read_length','exclusive_write_pointer','u64 write_length'],
            'return_contract':'u32, observed through u64 to check high bits','dlopen_by_pinned_fd':True,
            'live_hia_export_used':False,'whole_program_formal_proof_claimed':False})

    def call(self,wire,label):
        need(label in ('forward','inverse') and label not in self.labels and self.calls<2,'native call budget')
        self.labels.add(label);self.calls+=1
        need(len(wire)==4376,'fixed actual wire byte length')
        self.writer.put('NATIVE_'+label+'_INPUT.bin',wire)
        regions=[];ptrs=[];before=[]
        try:
            for body in (wire,b'\xa5'*1568):
                n=((len(body)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
                region=mmap.mmap(-1,n,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                region[:]=b'\xcc'*n;region[32:32+len(body)]=body
                regions.append(region);ptrs.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(region)));before.append(region[:])
            need(ptrs[0]+len(regions[0])<=ptrs[1] or ptrs[1]+len(regions[1])<=ptrs[0],'native buffer overlap')
            need(self.libc.mprotect(ptrs[0],len(regions[0]),mmap.PROT_READ)==0,'input mprotect failed')
            start=time.monotonic_ns()
            status=int(self.fn(ptrs[0]+32,len(wire),ptrs[1]+32,1568))
            elapsed=time.monotonic_ns()-start
            out=regions[1][32:1600]
            record={'label':label,'return_u64':status,'high_word':status>>32,'call_wall_ns':elapsed,
                    'input_unchanged':regions[0][:]==before[0],
                    'canaries_unchanged':regions[1][:32]==before[1][:32] and regions[1][1600:]==before[1][1600:],
                    'output':pin(out),'attempt_number':self.calls}
            self.writer.put('NATIVE_'+label+'_OUTPUT.f64le',out)
            self.writer.obj('NATIVE_'+label+'_RECEIPT.json',record)
            need(status==0 and record['high_word']==0 and record['input_unchanged'] and record['canaries_unchanged'],'native stage rejected or violated ABI')
            return out,record
        finally:
            for region in reversed(regions):region.close()

    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None

def pin_identity(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
