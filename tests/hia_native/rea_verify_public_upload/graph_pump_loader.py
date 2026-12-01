# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
"""Qualification-only loader of the actual HIA-linked SysV graph callable."""
import ctypes,gzip,hashlib,json,mmap,struct
from pathlib import Path
U64=ctypes.c_uint64
PTR=ctypes.c_void_p
CALLBACK=ctypes.CFUNCTYPE(U64,PTR,PTR,U64,PTR,U64)

class Pump:
    def __init__(self,build,journal=None,callback_fault=None,create_contexts=True,callback_hook=None):
        self.build=Path(build);self.record=json.loads((self.build/'BUILD.json').read_bytes())
        raw=(self.build/'binary-upload-graph.elf').read_bytes()
        assert self.record['status']=='ACTUAL_HIA_LINK_AND_PACK_PASS'
        assert self.record['elf']==dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        self.mapping=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.mapping.write(raw);self.base=ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc=ctypes.CDLL(None,use_errno=True);libc.mprotect.argtypes=[PTR,ctypes.c_size_t,ctypes.c_int]
        assert libc.mprotect(self.base,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
        self.calls=0;self.case=0;self.events={};self.callback_fault=callback_fault;self.callback_error=None
        self.output_guards=0;self.child_history=[]
        self.journal=gzip.open(journal,'wb',compresslevel=1) if journal else None
        if self.journal:self.journal.write(b'HBUGJ001')
        @CALLBACK
        def observe(opaque,context,event,pointer,extent):
            try:
                self.calls+=1;self.events[event]=self.events.get(event,0)+1
                owner=ctypes.string_at(context,8)
                if hasattr(self,'pre_observe'):self.pre_observe(context,event,pointer,extent)
                if event==2 or (event==6 and owner==b'HBUGCI01'):
                    data=ctypes.string_at(pointer,extent)
                    used=(64+struct.unpack_from('<Q',data,56)[0]) if event==2 else ctypes.c_uint64.from_address(context+232).value
                    assert used<=extent and data[used:]==b'\xa5'*(extent-used),('output tail',event,used,extent)
                    self.output_guards+=1
                if event==5:
                    output=ctypes.c_uint64.from_address(context+104).value
                    self.child_history.append((self.case,ctypes.c_uint64.from_address(output+24).value))
                if self.journal:
                    self.journal.write(struct.pack('<6Q',self.case,self.calls,context,event,pointer,extent))
                    self.journal.write(ctypes.string_at(pointer,extent))
                if self.callback_fault and self.callback_fault(self.calls,event):return 1
                if callback_hook:callback_hook(context,event,pointer,extent)
                return 0
            except BaseException as e:
                self.callback_error=repr(e);return 1
        self.observer=observe
        def fn(name,types):return ctypes.CFUNCTYPE(U64,*types)(self.base+256+self.record['symbols'][name])
        self.create_json=fn('binary_upload_json_create',[PTR,PTR])
        self.create_receipt=fn('binary_upload_receipt_create',[PTR,PTR])
        self.invoke=fn('binary_upload_graph_invoke',[PTR,PTR,U64])
        self.output=fn('binary_upload_graph_output',[PTR])
        self.length=fn('binary_upload_graph_output_length',[PTR])
        self.release=fn('binary_upload_graph_release',[PTR])
        self.destroy=fn('binary_upload_graph_destroy',[PTR])
        callback=ctypes.cast(observe,PTR) if journal or callback_fault or callback_hook else None
        self.contexts=[self.create_json(callback,None),self.create_receipt(callback,None)] if create_contexts else []
        assert all(0<x<(1<<63) for x in self.contexts),self.contexts
    def run(self,wire,receipt=False):
        self.case+=1;ctx=self.contexts[receipt];buf=ctypes.create_string_buffer(wire)
        ret=self.invoke(ctx,buf,len(wire))
        if ret!=64:raise AssertionError(('native graph return',ret,'case',self.case,'context',bytes(ctypes.string_at(ctx,512)).hex()))
        n=self.length(ctx);assert 128<=n<=134217728
        raw=ctypes.string_at(self.output(ctx),n)
        assert raw[:8]==b'HBUJR001' and struct.unpack_from('<Q',raw,8)[0]==0
        assert struct.unpack_from('<Q',raw,56)[0]==n-64
        assert self.release(ctx)==0
        assert self.callback_error is None,self.callback_error
        return raw[64:]
    def close(self):
        for ctx in self.contexts:assert self.destroy(ctx)==0
        if self.journal:self.journal.close()
        self.mapping.close()
