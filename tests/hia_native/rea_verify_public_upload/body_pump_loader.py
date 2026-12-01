# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
"""Qualification-only transport into the actual locked upload body."""
import ctypes,struct
from metadata_pump_loader import MetadataPump
from graph_pump_loader import PTR,U64
PACK=lambda *v:struct.pack('<'+'Q'*len(v),*v)

def body_request(action,name,*,prior='absent',data=None,upload='upload63a',sha=None,offset=None,size=None):
    parts=[name.encode(),b'' if prior is None else prior.encode(),b'' if data is None else data.encode(),upload.encode(),b'' if sha is None else sha.encode()]
    n,p,d,i,s=map(len,parts);mask=int(offset is not None)|2*int(size is not None)|4*int(data is not None)|8*int(sha is not None)
    payload=b''.join(parts)
    return b'HBUBQ001'+PACK(1,0,action,0,n,p,d,int(prior is not None),i,s,len(payload),
        0 if offset is None else offset,0 if size is None else size,mask,0,0,0,0,0)+payload

class BodyPump(MetadataPump):
    def __init__(self,build,journal,callback_fault=None):
        super().__init__(build,journal,callback_fault)
        assert self.meta_destroy(self.meta)==0
        def fn(name,types):return ctypes.CFUNCTYPE(U64,*types)(self.base+256+self.record['symbols'][name])
        self.meta=fn('binary_upload_body_create',[PTR,PTR,PTR,PTR])(ctypes.cast(self.observer,PTR),None,self.pool,self.entropy)
        assert 0<self.meta<(1<<63)
        self.meta_invoke=fn('binary_upload_body_invoke',[PTR,U64,PTR,U64])
        self.meta_release=fn('binary_upload_body_release',[PTR]);self.meta_destroy=fn('binary_upload_body_destroy',[PTR])
    def observe_meta(self,ctx,event,pointer,extent):
        super().observe_meta(ctx,event,pointer,extent)
        owner=ctypes.string_at(ctx,8)
        if owner not in (b'HBUBCI01',b'HBRDCI01',b'HPUBCI01',b'HMDTCI01'):return
        if event==8:
            raw=ctypes.string_at(pointer,extent)
            self.pending_effect[ctx]=dict(owner=owner.decode(),request_hex=raw.hex(),operation=struct.unpack_from('<Q',raw,24)[0],case=self.case)
        elif event==9 and ctx in self.pending_effect:
            row=self.pending_effect.pop(ctx);raw=ctypes.string_at(pointer,extent)
            row.update(result=struct.unpack_from('<q',raw,24)[0],payload_hex=raw[96:].hex())
            self.effects.append(row)
    def run_body(self,parent,wire):
        self.case+=1;self.child_log=[]
        assert struct.unpack_from('<Q',wire,32)[0]==0
        data=ctypes.create_string_buffer(wire)
        code=self.meta_invoke(self.meta,parent,data,len(wire))
        assert code==64,(code,self.callback_error,ctypes.string_at(self.meta,640).hex())
        size=ctypes.c_uint64.from_address(self.meta+168).value
        pointer=ctypes.c_uint64.from_address(self.meta+104).value
        assert 64<=size<=134217728
        out=ctypes.string_at(pointer,size)
        assert out[:8]==b'HBUBR001' and struct.unpack_from('<Q',out,8)[0] in (0,3)
        assert struct.unpack_from('<Q',out,56)[0]==len(out)-64
        assert ctypes.c_uint64.from_address(self.meta+184).value==0
        assert self.meta_release(self.meta)==0
        assert self.callback_error is None,self.callback_error
        return out
