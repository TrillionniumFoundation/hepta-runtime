"""Bounded working set: one unit of 16 contiguous rows plus a sparse record stream."""
from release import (HERE,H,W,N,ROWS,COUNTS,BEFORE,AFTER,check,sha,encode,digest)
from pathlib import Path
from collections import Counter
import hashlib,struct,ctypes,sys,os,random
ABI=dict(round32=1,edge=2,item=10,finish=8,commit=4)
STRIDE=16
TILES=H//STRIDE
LENGTH=STRIDE*W*2
END=H*W
LOG=struct.Struct('<IHH')


def finite(word):
    return 0<=word<65536 and word&0x7f80!=0x7f80


class Ref:
    @staticmethod
    def round32(x):
        if not 0<=x<2**32 or x&0x7f800000==0x7f800000:
            return -1
        high,low=divmod(x,65536)
        v=high+int(low>32768 or (low==32768 and high&1))
        return v if finite(v) else -1

    @staticmethod
    def edge(w,high):
        if not finite(w) or high not in (0,1):
            return -1
        m=w&32767
        offset=32768-(m&1)
        return max(0,m*65536+(offset if high else -offset))

    @staticmethod
    def item(idx,ordinal,previous,tile,col,offered,original,target,current,reverse):
        if not (0<=ordinal<H*64 and 0<=col<W and -1<=previous<idx<END
                and tile==ordinal//1024 and divmod(idx,W)==(ordinal//64,col)
                and idx<=offered<=END and reverse in (0,1)):
            return -1
        active=int(offered==idx)
        if not finite(original) or not finite(target) or (active and target==original):
            return -1
        after=target if active else original
        if current!=(after if reverse else original):
            return -1
        return (original if reverse else after)+65536*active

    @staticmethod
    def finish(layer,seen,written,rows,columns,tail,base,target):
        return int(layer in (0,1) and seen==H*64 and written==COUNTS[layer] and
                   rows==ROWS[layer] and columns==64 and tail==END and base==target==1)

    @staticmethod
    def commit(lower,upper,restored,fault):
        return int(lower==upper==1 and restored==128 and not fault)


def compile_hia(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/'stream.hia').read_bytes()
    program=assemble_program(src)
    file=folder/'stream.so'
    compile_program_machine(emit_program_machine(program),program=program,output=file,
                            linker='ld',timeout_seconds=60)
    return file,dict(source=sha(src),program=program.sha256,binary=digest(file))


def library(path):
    if path is None:
        return Ref
    lib=ctypes.CDLL(str(path))
    for k,n in ABI.items():
        f=getattr(lib,'bf_'+k)
        f.argtypes=[ctypes.c_int64]*n
        f.restype=ctypes.c_int64
        setattr(lib,k,f)
    return lib


def qualify(ops,full=True):
    counts=Counter()
    def compare(k,*args):
        a=getattr(ops,k)(*args)
        b=getattr(Ref,k)(*args)
        assert a==b,(k,args,a,b)
        counts[k]+=1
        return a
    examples=dict(round32=[0x3f808000],edge=[0x3f81,1],item=[3585,64,250,0,1,3585,4,5,4,0],
                  finish=[0,65536,65260,1024,64,END,1,1],commit=[1,1,128,0])
    values=(-2**63,-1,0,1,2,15,16,63,64,128,1023,1024,3583,3584,32639,32640,
            32767,32768,64928,65260,65535,65536,END-1,END,2**32-1,2**63-1)
    for key,example in examples.items():
        for i in range(len(example)):
            for v in values:
                compare(key,*(example[:i]+[v]+example[i+1:]))
    for w in range(0,65536,1 if full else 701):
        for high in (0,1):
            p=compare('edge',w,high)
            if p>=0:
                encoded=p+((w&32768)<<16)
                assert compare('round32',encoded)==w
                other=p+(1 if high else -1)
                if other>=0:
                    assert compare('round32',other+((w&32768)<<16))!=w
        compare('round32',w<<16|32768)
    rng=random.Random(3421)
    for _ in range(1280):
        index=rng.randrange(END)
        ordinal=index//W*64+rng.randrange(64)
        a,b=rng.randrange(65536),rng.randrange(65536)
        end=compare('item',index,ordinal,index-1,ordinal//1024,index%W,index,a,b,a,0)
        if end>=0:
            assert compare('item',index,ordinal,index-1,ordinal//1024,index%W,index,a,b,b,1)==65536+a
    return dict(counts)


def binary_entries(f):
    while piece:=f.read(8*256):
        check(len(piece)%8==0,'short inverse record')
        yield from LOG.iter_unpack(piece)


class Scanner:
    def __init__(self,ops,layer,columns,items,inverse=False):
        self.ops=ops
        self.layer=layer
        self.columns=columns
        check(len(columns)==64 and sorted(set(columns))==columns and 0<=columns[0]<=columns[-1]<W,
              'invalid column manifest')
        self.inverse=inverse
        self.stream=iter(items)
        self.pending=next(self.stream,None)
        self.previous=-1
        self.seen=self.written=self.rows=0
        self.coverage=Counter()
        self.min_entries=1024
        self.max_entries=0
        self.sequence=hashlib.sha256()
        self.log=hashlib.sha256()

    def tile(self,number,data):
        check(len(data)==LENGTH and self.seen==number*1024,'incomplete or reordered tile')
        ops=self.ops
        work=bytearray(data)
        stats=[]
        inverse=int(self.inverse)
        for r in range(STRIDE):
            changed=0
            for col in self.columns:
                local=r*W+col
                index=number*STRIDE*W+local
                seen=struct.unpack_from('<H',work,2*local)[0]
                src=seen
                next_idx=END
                target=0
                if self.pending is not None:
                    next_idx=self.pending[0]
                    check(0<=next_idx<END,'record outside tensor')
                    if next_idx==index:
                        if inverse:
                            _,src,target=self.pending
                        else:
                            _,target=self.pending
                marked=ops.item(index,self.seen,self.previous,number,col,next_idx,src,target,seen,inverse)
                if marked<0:
                    raise ValueError('invalid BF16, stale word or unordered mask')
                edited,word=divmod(marked,65536)
                if edited:
                    check(word==(src if inverse else target),'new word')
                    stats.append((local,src,target))
                    self.pending=next(self.stream,None)
                    self.coverage[col]+=1
                    self.log.update(LOG.pack(index,src,target))
                    struct.pack_into('<H',work,2*local,word)
                    self.written+=1
                    changed+=1
                else:
                    check(not (self.pending and next_idx==index) and seen==word,'missed slot')
                self.seen+=1
                self.previous=index
            self.rows+=int(changed>0)
        self.min_entries=min(self.min_entries,len(stats))
        self.max_entries=max(self.max_entries,len(stats))
        converted=bytes(work)
        p,q=(converted,data) if inverse else (data,converted)
        self.sequence.update(bytes.fromhex(sha(p))+bytes.fromhex(sha(q)))
        return converted,stats

    def finish(self,base_hash,edited_hash):
        left=END if self.pending is None else self.pending[0]
        mask=tuple([self.layer,self.seen,self.written,self.rows,len(self.coverage),left,
                    int(base_hash==BEFORE[self.layer]),int(edited_hash==AFTER[self.layer])])
        accepted=self.ops.finish(*mask)
        check(accepted==1 and self.pending is None,'incomplete support or digest mismatch')
        return dict(layer=self.layer,slots=self.seen,words=self.written,rows=self.rows,columns=len(self.coverage),
            omitted=self.seen-self.written,source=base_hash,target=edited_hash,record_sha=self.log.hexdigest(),
            tile_chain=self.sequence.hexdigest(),per_block=[self.min_entries,self.max_entries],allow=accepted)
