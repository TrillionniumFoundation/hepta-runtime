"""Consume new native row output in the unchanged shared147 mathematical core."""
import ctypes,json,os,struct,time
from bridge_common import need,sha,canonical,load_module,Ledger

def native_rows(inputs,out,problem,qwords,name,ordinal):
    from row_codec import make_wire,decode_complete_output
    from row_layout import TARGET,output_size
    from qualify_rows import execute_case,Fenv
    rows=tuple((s.h48_words,s.stop_call_put_words,s.legal_mask) for s in problem.states)
    commitments=tuple(bytes.fromhex(s) for s in (problem.parent_checkpoint_sha256,
        problem.h48_sha256,problem.world_sha256,problem.admission_receipt_sha256,
        sha(canonical(dict(name=name,Q=list(qwords))))))
    wire,trusted=make_wire(qwords,rows,commitments=commitments)
    if name=='parent': expected=(inputs/'row_previous_expected.bin').read_bytes()
    else:
        from row_reference import reference
        from exact_rounding import Arithmetic
        arithmetic=Arithmetic(319*3*97*4+319*3*2,lambda:None)
        status,expected=reference(wire,trusted,b'\xa5'*output_size(319),arithmetic)
        out.json('CANDIDATE_ROW_REFERENCE_COST.json',dict(cap=arithmetic.cap,total=arithmetic.total,counts=dict(arithmetic.counts)))
        need(status==0,'candidate exact sequential row reference')
    directory=out.root/(name+'_native_rows'); directory.mkdir()
    library=ctypes.CDLL(str(inputs/'fixed_q147_rows.so'),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    fn=getattr(library,TARGET); fn.argtypes,fn.restype=[ctypes.c_void_p,ctypes.c_uint64]*3,ctypes.c_uint64
    call,raw=execute_case(fn,dict(name=name,wire=wire,trusted=trusted,out_bytes=output_size(319)),
        0,expected,directory,ordinal,Fenv())
    return decode_complete_output(raw,trusted),call

def compile_native_inverse(inputs,out,problem,states,admission):
    from software_backend import ExactSoftwareBackend
    from shared147_inverse import compile_bound_world
    from host_buffers import HostBuffers,OFFSET
    from state_trace_codec import encode_state
    independent=load_module('bridge_inverse_reference',inputs/'inverse_reference.py')
    library=ctypes.CDLL(str(inputs/'inverse_add64.so'),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    fn=library.wsp_inverse_add64; fn.argtypes,fn.restype=[ctypes.c_void_p,ctypes.c_uint64]*3,ctypes.c_uint64
    host=HostBuffers(need); ledger=Ledger()
    trace=open(out.root/'INVERSE_CALLS_1024.bin','xb')
    state_file=open(out.root/'NEW_STATE_RECORDS.bin','xb')
    expected_ops=[]
    for s,native in zip(problem.states,states):
        for row in native.rows:
            for k in range(48):
                expected_ops.append(('mul',problem.parent_q147_words[49*row.row+k],s.h48_words[k],row.products[k]))
                expected_ops.append(('add',row.prefixes[k],row.products[k],row.prefixes[k+1]))
            expected_ops.append(('add',row.prefixes[48],row.bias,native.scores[row.target]))
    class Backend(ExactSoftwareBackend):
        def __init__(self):
            super().__init__(2000000,ledger.check,sha((inputs/'inverse_add64.so').read_bytes()),
                sha(canonical(dict(row=sha((inputs/'fixed_q147_rows.so').read_bytes()),profile='seq48 separate RN64 mul/add'))))
            self.op=self.calls=self.ref_comparisons=0
            self.native_cpu_ns=self.native_wall_ns=self.reference_cpu_ns=0
        def consume(self,kind,a,b):
            item=expected_ops[self.op]
            need(item[:3]==(kind,a,b),'compiler consumes actual native row operands in original order')
            self.op+=1; return item[3]
        def mul(self,a,b): return self.consume('mul',a,b)
        def add(self,a,b): return self.consume('add',a,b)
        def inverse_add(self,threshold,constant):
            ordinal=self.calls
            wire=struct.pack('<8Q',0x0031563436414948,1,64,threshold,constant,0,0,0)
            out.event(dict(event='inverse_intent',ordinal=ordinal,input_sha256=sha(wire)))
            with host.case(ordinal,wire,64,832) as memory:
                c,w=time.process_time_ns(),time.perf_counter_ns(); status=fn(*memory.argv)
                wall,cpu=time.perf_counter_ns()-w,time.process_time_ns()-c
                self.calls+=1; self.native_cpu_ns+=cpu; self.native_wall_ns+=wall
                pages=tuple(mm[:] for mm in memory.maps)
                output,work=pages[1][OFFSET:OFFSET+64],pages[2][OFFSET:OFFSET+832]
                original=memory.original_pages; guard=pages[0]==original[0]
                for i,size in ((1,64),(2,832)):
                    guard=guard and pages[i][:OFFSET]==original[i][:OFFSET] and pages[i][OFFSET+size:]==original[i][OFFSET+size:]
                trace.write(struct.pack('<8Q',ordinal,status,threshold,constant,cpu,wall,64,832)+wire+output+work)
                if self.calls%32==0: trace.flush(); os.fsync(trace.fileno())
                c=time.process_time_ns()
                es,eo,ew,comp=independent.evaluate(wire,b'\xa5'*64,b'\x5a'*832)
                self.reference_cpu_ns+=time.process_time_ns()-c; self.ref_comparisons+=comp
                verified=guard and status==es==0 and output==eo and work==ew
                out.event(dict(event='inverse_return',ordinal=ordinal,status=status,guard=guard,verified=verified,
                    output_sha256=sha(output),workspace_sha256=sha(work)))
                if not verified: out.put('FAILED_INVERSE_FULL_PAGES.bin',memory.actual_frame())
                need(verified,'complete native inverse output/workspace independent reference and all page guards')
                return struct.unpack_from('<Q',output,24)[0]
    backend=Backend(); pages={}; emitted=0
    def emit_state(record):
        nonlocal emitted
        i=record['state']; page=i//32
        raw=encode_state(record,problem.states[i].h48_words,admission['geometry_records'],admission['geometry']['sha256'])
        if page not in pages: pages[page]=(inputs/'original/actual/scientific'/('STATE_%02d.bin'%page)).read_bytes()
        offset=64+(i%32)*28416; previous=pages[page][offset:offset+28416]
        state_file.write(raw)
        need(raw==previous,'complete newly native-dependent STATE equals retained independent compilation')
        emitted+=1
    try:
        compiled=compile_bound_world(problem,backend,ledger,lambda r:None,emit_state)
        need(backend.op==len(expected_ops)==92829,'all native row operations consumed')
        need(backend.calls==18117 and emitted==319,'complete new native inverse execution')
        old=json.loads((inputs/'original/actual/scientific/ALL147_INVERSE_RESULT.json').read_bytes())
        need(compiled==old,'complete newly compiled intervals agree with prior independent reference')
        out.json('NEW_ALL147_RESULT.json',compiled)
    finally:
        trace.flush(); os.fsync(trace.fileno()); trace.close()
        state_file.flush(); os.fsync(state_file.fileno()); state_file.close()
        out.json('INVERSE_COST_AND_GUARDS.json',dict(native_calls=backend.calls,native_cpu_ns=backend.native_cpu_ns,
            native_wall_ns=backend.native_wall_ns,reference_cpu_ns=backend.reference_cpu_ns,
            independent_reference_comparisons=backend.ref_comparisons,native_row_operations_consumed=backend.op,
            completed_states=emitted,host_buffers=host.counts(),host_projection_and_bookkeeping_counts=dict(ledger.counts),
            retained_call_record_bytes=1024,projection_is_native=False))
    raw=(out.root/'INVERSE_CALLS_1024.bin').read_bytes()
    need(len(raw)==18117*1024,'complete inverse trace readback')
    for i in range(18117): need(struct.unpack_from('<2Q',raw,i*1024)==(i,0),'all trace ordinals/status read back')
    return compiled
