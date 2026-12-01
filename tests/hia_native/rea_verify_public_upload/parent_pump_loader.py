# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
"""Qualification-only caller of the fixed native upload path graph."""
import ctypes,struct
from body_pump_loader import BodyPump,body_request,PACK
from graph_pump_loader import PTR,U64

def parent_request(action,root,path,**fields):
    body=body_request(action,'',**fields)
    root=root.encode();path=path.encode();payload=root+path+body[160:]
    words=struct.unpack_from('<19Q',body,8)
    return b'HBUPQ001'+PACK(1,0,action,len(root),len(path),words[5],words[6],words[7],words[8],words[9],len(payload),
        words[11],words[12],words[13],0,0,0,0,0,0,0)+payload

class ParentPump(BodyPump):
    def __init__(self,build,journal,callback_fault=None):
        super().__init__(build,journal,callback_fault)
        assert self.meta_destroy(self.meta)==0
        def fn(name,types):return ctypes.CFUNCTYPE(U64,*types)(self.base+256+self.record['symbols'][name])
        self.meta=fn('binary_upload_parent_create',[PTR,PTR,PTR,PTR])(ctypes.cast(self.observer,PTR),None,self.pool,self.entropy)
        assert 0<self.meta<(1<<63)
        self.meta_invoke=fn('binary_upload_parent_invoke',[PTR,PTR,U64])
        self.meta_release=fn('binary_upload_parent_release',[PTR]);self.meta_destroy=fn('binary_upload_parent_destroy',[PTR])
    def observe_meta(self,ctx,event,pointer,extent):
        super().observe_meta(ctx,event,pointer,extent)
        if ctypes.string_at(ctx,8)!=b'HBUPCI01':return
        if event==8:
            raw=ctypes.string_at(pointer,extent)
            self.pending_effect[ctx]=dict(owner='HBUPCI01',request_hex=raw.hex(),operation=struct.unpack_from('<Q',raw,24)[0],case=self.case)
        elif event==9 and ctx in self.pending_effect:
            row=self.pending_effect.pop(ctx);raw=ctypes.string_at(pointer,extent)
            row.update(result=struct.unpack_from('<q',raw,24)[0],payload_hex=raw[96:].hex());self.effects.append(row)
    def run_parent(self,wire):
        self.case+=1;self.child_log=[];data=ctypes.create_string_buffer(wire)
        code=self.meta_invoke(self.meta,data,len(wire))
        assert code==64,(code,self.callback_error,ctypes.string_at(self.meta,640).hex())
        size=ctypes.c_uint64.from_address(self.meta+168).value;pointer=ctypes.c_uint64.from_address(self.meta+104).value
        assert 64<=size<=134217728;out=ctypes.string_at(pointer,size)
        assert out[:8]==b'HBUPR001' and struct.unpack_from('<Q',out,8)[0] in (0,3)
        assert struct.unpack_from('<Q',out,56)[0]==len(out)-64
        assert ctypes.c_uint64.from_address(self.meta+184).value==0
        assert ctypes.c_int64.from_address(self.meta+256).value==-1
        assert ctypes.c_int64.from_address(self.meta+264).value==-1
        assert ctypes.string_at(self.meta+272,16)==bytes(16)
        assert self.meta_release(self.meta)==0
        assert self.callback_error is None,self.callback_error
        return out
