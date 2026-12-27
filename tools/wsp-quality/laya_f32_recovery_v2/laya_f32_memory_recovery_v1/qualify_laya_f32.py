"""Fresh recovery batch for the frozen Laya F32 contract; old local-only raw observations were lost. This run creates new source/native identities, observations and costs. No model quality is evaluated."""
import argparse,ctypes,hashlib,json,os,platform,struct,time
from pathlib import Path
from native_parameter_transaction import NativeParameterTransaction
PARENT='94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
CHILD='9df4e4f18d21c76fc0c661e20e7970733a41e1ee86be34ef83ec48882fbdb3e2'
WORDS='a3feaa7df716698ef1cc50a52fb9856db7aa3a961f77b59bc8a4df17c6a28741'
HEADER,PAYLOAD,FULL,COUNT=472,9516,9988,2379

def sha(raw):return hashlib.sha256(raw).hexdigest()
def dump(path,obj):
    raw=(json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
    with path.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.chmod(path,0o600)
    return {'name':path.name,'bytes':len(raw),'sha256':sha(raw)}

class Guarded:
    """One live allocation: 32 guard bytes, exact argument range, 32 guard bytes."""
    def __init__(self,data,tag):
        self.size=len(data)
        self.prefix=bytes((tag+i*17)%256 for i in range(32))
        self.suffix=bytes((tag+113+i*29)%256 for i in range(32))
        raw=self.prefix+data+self.suffix
        self.array=(ctypes.c_ubyte*len(raw)).from_buffer_copy(raw)
        self.pointer=ctypes.addressof(self.array)+32
    def data(self):return bytes(self.array)[32:32+self.size]
    def guards(self):
        raw=bytes(self.array)
        return raw[:32]==self.prefix and raw[32+self.size:]==self.suffix

def main():
    ap=argparse.ArgumentParser()
    for n in ('native','sha256','fixtures','output-dir'):ap.add_argument('--'+n,required=True)
    args=ap.parse_args();fixtures=Path(args.fixtures);out=Path(args.output_dir)
    out.mkdir(parents=True,exist_ok=False)
    parent=(fixtures/'CURRENT_CANDIDATE.safetensors').read_bytes()
    child=(fixtures/'SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors').read_bytes()
    identities=(fixtures/'F32_WORDS.private.json').read_bytes()
    assert sha(parent)==PARENT and sha(child)==CHILD and sha(identities)==WORDS
    assert len(parent)==len(child)==FULL and parent[:HEADER+264]==child[:HEADER+264]
    old,new=parent[HEADER:],child[HEADER:]
    assert len(old)==len(new)==PAYLOAD
    changed=sum(old[i:i+4]!=new[i:i+4] for i in range(0,PAYLOAD,4));assert changed==2214
    manifest=json.loads(identities)
    for row in manifest['words']:
        i=row['flat_index'];assert old[4*i:4*i+4].hex()==row['current_f32le_hex']
        assert new[4*i:4*i+4].hex()==row['diagnostic_f32le_hex']
    rows=[];start,cpu=time.perf_counter(),time.process_time()
    with NativeParameterTransaction(args.native,args.sha256) as native:
        def finish(row,ok):
            row['sequence']=len(rows)+1;row['passed']=bool(ok);rows.append(row)
            if not ok:
                dump(out/'FAILED_OBSERVATIONS.private.json',rows)
                raise AssertionError(row['label'])
        def call(label,artifact,expected,replacement,status,after=None,coordinate=None):
            before=artifact.data();required=before if after is None else after
            e=Guarded(expected,79);n=Guarded(replacement,163)
            actual=native._invoke_u64_words([artifact.pointer,artifact.size,e.pointer,e.size,n.pointer,n.size])
            result=artifact.data()
            assert result[:HEADER+264]==before[:HEADER+264], 'header/ACT modified'
            guards=artifact.guards() and e.guards() and n.guards()
            readonly=e.data()==expected and n.data()==replacement
            row={'label':label,'coordinate':coordinate,'argument_words_hex':native.last_arguments_hex,
                 'expected_status_word':str(status),'actual_status_word':str(actual),
                 'before_sha256':sha(before),'after_sha256':sha(result),'artifact_bytes':len(before),
                 'expected_input_sha256':sha(expected),'replacement_input_sha256':sha(replacement),
                 'artifact_matches_required_bytes':result==required,
                 'all_six_canary_regions_unchanged':guards,'readonly_inputs_unchanged':readonly}
            finish(row,actual==status and result==required and guards and readonly)
        artifact=Guarded(parent,13)
        call('actual_forward',artifact,old,new,0,child)
        assert all(artifact.data()[HEADER+i:HEADER+i+4]==new[i:i+4] for i in range(0,PAYLOAD,4))
        call('actual_inverse_same_live_allocation',artifact,new,old,0,parent)
        for i in range(COUNT):
            bad=bytearray(old);bad[4*i]^=1
            call('expected_old_mismatch',Guarded(parent,13),bytes(bad),new,2,coordinate=i)
        nan=struct.pack('<I',0x7fc00001)
        for i in range(COUNT):
            bad=bytearray(new);bad[4*i:4*i+4]=nan
            call('replacement_nan',Guarded(parent,13),old,bytes(bad),3,coordinate=i)
        for i in range(COUNT):
            bad=bytearray(old);bad[4*i:4*i+4]=nan
            current=parent[:HEADER]+bytes(bad)
            call('existing_and_expected_nan',Guarded(current,13),bytes(bad),new,3,coordinate=i)
        for i in range(66):
            bad=bytearray(new);bad[4*i]^=1
            call('protected_ACT_finite_change',Guarded(parent,13),old,bytes(bad),4,coordinate=i)
        finite=[0,0x80000000,1,0x80000001,0x7f7fffff,0xff7fffff]
        for i in [0,63,64,65,66,1601,1602,1609,1610,2377,2378]:
            for word in finite:
                replacement=bytearray(new);replacement[4*i:4*i+4]=struct.pack('<I',word);replacement=bytes(replacement)
                source=bytearray(parent)
                if i<66:source[HEADER+4*i:HEADER+4*i+4]=struct.pack('<I',word)
                source=bytes(source);expected=source[HEADER:]
                artifact=Guarded(source,13)
                call('finite_forward_'+f'{word:08x}',artifact,expected,replacement,0,source[:HEADER]+replacement,i)
                call('finite_inverse_'+f'{word:08x}',artifact,replacement,expected,0,source,i)
        for i in [0,64,66,1602,2378]:
            for word in [0x7f800000,0xff800000,0x7f800001,0xff800001]:
                replacement=bytearray(new);replacement[4*i:4*i+4]=struct.pack('<I',word)
                call('nonfinite_'+f'{word:08x}',Guarded(parent,13),old,bytes(replacement),3,coordinate=i)
        for size in [0,472,9572,9987,9989]:
            call('artifact_length_'+str(size),Guarded(parent[:size].ljust(size,b'\0'),13),old,new,(1<<32) if size>FULL else 1)
        for which in ['expected','replacement']:
            base=old if which=='expected' else new
            for size in [0,9252,9515,9517]:
                value=base[:size].ljust(size,b'\0')
                call(which+'_length_'+str(size),Guarded(parent,13),value if which=='expected' else old,value if which=='replacement' else new,1)
        def raw_case(label,mutate,status):
            artifact,e,n=Guarded(parent,13),Guarded(old,79),Guarded(new,163)
            arguments=[artifact.pointer,FULL,e.pointer,PAYLOAD,n.pointer,PAYLOAD]
            mutate(arguments)
            actual=native._invoke_u64_words(arguments)
            guards=artifact.guards() and e.guards() and n.guards()
            readonly=e.data()==old and n.data()==new
            row={'label':label,'argument_words_hex':native.last_arguments_hex,
                 'expected_status_word':str(status),'actual_status_word':str(actual),
                 'before_sha256':PARENT,'after_sha256':sha(artifact.data()),
                 'artifact_matches_required_bytes':artifact.data()==parent,
                 'all_six_canary_regions_unchanged':guards,'readonly_inputs_unchanged':readonly}
            finish(row,actual==status and artifact.data()==parent and guards and readonly)
        for j in (0,2,4):
            raw_case('null_pointer_'+str(j),lambda w,j=j:w.__setitem__(j,0),2<<32)
            raw_case('address_wrap_'+str(j),lambda w,j=j:w.__setitem__(j,(1<<64)-1024),3<<32)
        raw_case('mutable_expected_alias',lambda w:w.__setitem__(2,w[0]+HEADER),4<<32)
        raw_case('mutable_replacement_alias',lambda w:w.__setitem__(4,w[0]+HEADER),4<<32)
        raw_case('readonly_alias_allowed',lambda w:w.__setitem__(4,w[2]),0)
        calls=native.calls
    assert calls==len(rows)==7379
    assert (fixtures/'CURRENT_CANDIDATE.safetensors').read_bytes()==parent
    assert (fixtures/'SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors').read_bytes()==child
    successes=sum(int(x['actual_status_word'])==0 for x in rows)
    assert successes==135
    observed=dump(out/'OBSERVATIONS.private.json',{'schema':'hepta.wsp.hia-laya-f32-recovery-native-observations.v1','native_sha256':args.sha256,'rows':rows})
    here=Path(__file__).parent
    result={'schema':'hepta.wsp.hia-laya-f32-recovery-qualification.v1','status':'passed','recovery_batch':True,'old_raw_observations_recovered':False,'native_calls':calls,
            'successes':successes,'rejected_calls':calls-successes,'unexpected_statuses':0,
            'case_counts':{'actual_forward_inverse':2,'all2379_expected_mismatch':2379,'all2379_replacement_nan':2379,
                           'all2379_current_expected_nan':2379,'all66_ACT_finite_change':66,'finite_boundary_forward_inverse':132,
                           'signed_infinity_signaling_nan':20,'length_rejections':13,
                           'null_address_mutable_alias':8,'readonly_alias_success':1},
            'all_rejections_left_artifact_unchanged':True,'all_readonly_inputs_unchanged':True,
            'all_six_canary_regions_unchanged_in_all_calls':True,'canary_bytes_per_side_per_buffer':32,
            'actual_projection':{'current_preimage_sha256':PARENT,'diagnostic_target_sha256':CHILD,'artifact_bytes':FULL,
                                 'preserved_header_bytes':HEADER,'ACT_words_preserved':66,'restored_complete_historical_parent':False,'target_F32_words':COUNT,'changed_words':2214,
                                 'unchanged_words':165,'changed_bytes':7882,'word_identity_manifest_sha256':WORDS,
                                 'all2379_candidate_words_matched':True,'forward_full_artifact_matched':True,
                                 'inverse_same_allocation_full_artifact_restored':True},
            'native':{'bytes':Path(args.native).stat().st_size,'sha256':args.sha256,'symbol':'wsp_f32_laya2379_transaction'},
            'source_pins':{n:sha((here/n).read_bytes()) for n in ['generate.py','PARAMETER_TRANSACTION.core.json','CONTRACT.json','native_parameter_transaction.py','qualify_laya_f32.py','build.py','run_with_cost.py','PROTOCOL.public.json']},
            'observations':observed,'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.perf_counter()-start,
            'environment':{'python':platform.python_version(),'system':platform.system(),'machine':platform.machine()},
            'scope':{'parameter_writes_and_inverse_in_HIA_machine_code':True,'host_test_buffer_construction_and_hashing':True,
                     'host_write_fallback_used':False,'all_input_machine_refinement_proved':False,'header_parsing_in_HIA':False,
                     'persistent_file_transaction_in_HIA':False,'production_model_or_service_modified':False,
                     'statistical_authority_granted':False,'full_Actor_calls':0,'model_quality_evaluated':False,'GPU_used':False,'training_steps':0,'heldout_reads':0}}
    final=dump(out/'QUALIFICATION.public.json',result)
    print(json.dumps({'passed':True,'calls':calls,'successes':successes,'rejected':calls-successes,'qualification':final,'observations':observed},sort_keys=True))
if __name__=='__main__':main()
