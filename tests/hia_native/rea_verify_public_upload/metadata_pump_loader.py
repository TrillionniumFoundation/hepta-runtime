# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
"""Qualification adapter: the actual installed-style callable owns all IO."""
import ctypes,json,os,struct,sys
from pathlib import Path
from graph_pump_loader import Pump,U64,PTR

class MetadataPump(Pump):
    def __init__(self,build,journal,callback_fault=None):
        self.effects=[];self.pending_effect={};self.child_log=[]
        super().__init__(build,journal,callback_fault,False,self.observe_meta)
        def fn(name,types):return ctypes.CFUNCTYPE(U64,*types)(self.base+256+self.record['symbols'][name])
        self.pool=fn('hia_process_orphans_create',[])()
        assert 0<self.pool<(1<<63)
        callback=ctypes.cast(self.observer,PTR)
        self.entropy=fn('binary_entropy_create',[PTR,PTR,PTR])(callback,None,self.pool)
        assert 0<self.entropy<(1<<63)
        self.create_meta=fn('binary_upload_meta_create',[PTR,PTR,PTR,PTR])
        self.meta=self.create_meta(callback,None,self.pool,self.entropy)
        assert 0<self.meta<(1<<63)
        self.meta_invoke=fn('binary_upload_meta_invoke_at',[PTR,U64,PTR,U64])
        self.meta_output=fn('binary_upload_meta_output',[PTR])
        self.meta_length=fn('binary_upload_meta_output_length',[PTR])
        self.meta_release=fn('binary_upload_meta_release',[PTR])
        self.meta_destroy=fn('binary_upload_meta_destroy',[PTR])
    def observe_meta(self,ctx,event,pointer,extent):
        owner=ctypes.string_at(ctx,8)
        if owner not in (b'HBUMCI01',b'HENTCI01'):return
        if event==8:
            raw=ctypes.string_at(pointer,extent)
            self.pending_effect[ctx]=dict(owner='metadata' if owner==b'HBUMCI01' else 'entropy',
                request_hex=raw.hex(),operation=struct.unpack_from('<Q',raw,24)[0],case=self.case)
        elif event==9 and ctx in self.pending_effect:
            row=self.pending_effect.pop(ctx);raw=ctypes.string_at(pointer,extent)
            row.update(result=struct.unpack_from('<q',raw,24)[0],payload_hex=raw[96:].hex())
            self.effects.append(row)
        elif event==5 and owner==b'HBUMCI01':
            out=ctypes.c_uint64.from_address(ctx+104).value
            selector=ctypes.c_uint64.from_address(out+24).value
            owned={}
            for i in range(8):
                fd=ctypes.c_int64.from_address(ctx+256+8*i).value
                if fd!=-1:
                    role=ctypes.c_uint64.from_address(ctx+512+8*i).value
                    info=os.fstat(fd)
                    owned[fd]={'role':role,'mode':info.st_mode,'uid':info.st_uid,'links':info.st_nlink}
            self.child_log.append(dict(selector=selector,owned=owned,case=self.case,effect_index=len(self.effects)))
            if selector==5:assert [v['role'] for v in owned.values()]==[1]
            if selector==6:assert [v['role'] for v in owned.values()]==[3]
    def run_meta(self,parent,wire):
        self.case+=1;self.child_log=[]
        assert struct.unpack_from('<Q',wire,32)[0]==0
        data=ctypes.create_string_buffer(wire)
        code=self.meta_invoke(self.meta,parent,data,len(wire))
        assert code==64,(code,self.callback_error,ctypes.string_at(self.meta,640).hex())
        size=self.meta_length(self.meta);assert 64<=size<=134217728
        out=ctypes.string_at(self.meta_output(self.meta),size)
        assert out[:8]==b'HBUMR001' and struct.unpack_from('<Q',out,8)[0] in (0,3)
        assert struct.unpack_from('<Q',out,56)[0]==len(out)-64
        assert ctypes.c_uint64.from_address(self.meta+184).value==0
        assert ctypes.string_at(self.meta+576,24)==bytes(24)
        assert self.meta_release(self.meta)==0
        assert self.callback_error is None,self.callback_error
        return out
    def close(self):
        assert self.meta_destroy(self.meta)==0
        # Pool and entropy are process capabilities, deliberately retired only
        # by the actual qualification worker's exit, just like the fixed helper.
        super().close()
