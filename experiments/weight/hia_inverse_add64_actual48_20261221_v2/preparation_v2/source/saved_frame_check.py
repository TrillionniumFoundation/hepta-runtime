"""Saved-byte receiver only; does not import/call arithmetic or native code."""
from collections import Counter
import hashlib
import struct

PAGE=4096
OFFSET=32
FRAME_BYTES=12352
FRAME_MAGIC=0x0031463436414948
OUTPUT_MAGIC=0x0031523436414948

def check(cases, actual, reference, frames, events, result, need):
    need(len(cases)==len(actual)==len(reference)==48,'48 complete fixed records')
    need(Counter(c['kind'] for c in cases)=={'semantic':32,'preflight_refusal':16},'fixed groups')
    need(len({c['id'] for c in cases})==48,'unique case identities')
    need(set(frames)=={'input','reference','native'} and
        all(type(v) is bytes and len(v)==48*FRAME_BYTES for v in frames.values()),'whole frame streams')
    comparisons=bookkeeping=literal_count=0
    for ordinal,(case,got,ref) in enumerate(zip(cases,actual,reference)):
        need(got['ordinal']==ref['ordinal']==ordinal and got['name']==ref['name']==case['id'] and
            got['group']==case['kind'] and got['entry']=='wsp_inverse_add64','ordered target identity')
        wire=bytes.fromhex(case['wire_hex']);lengths=(len(wire),case['output_bytes'],case['work_bytes'])
        need(all(type(x) is int for x in lengths) and 0<lengths[0]<=65 and
            0<lengths[1]<=64 and 0<lengths[2]<=832,'bounded saved active lengths')
        header=struct.pack('<8Q',FRAME_MAGIC,ordinal,*lengths,PAGE,OFFSET,0)
        pages=[bytearray(b'\xcc'*PAGE) for _ in range(3)]
        for i,body in enumerate((wire,b'\xa5'*lengths[1],b'\x5a'*lengths[2])):
            pages[i][OFFSET:OFFSET+len(body)]=body
        original=header+b''.join(pages);lo=ordinal*FRAME_BYTES;hi=lo+FRAME_BYTES
        inp,want,have=(frames[k][lo:hi] for k in ('input','reference','native'))
        need(inp==original,'whole original seeded pages')
        status=case['expected_core_status']
        need(type(got['actual_u64']) is int and got['actual_u64']==got['core_status']==
            ref['core_status']==status==got['expected_core_status'] and got['wrapper_status']==0 and
            got['actual_u64_hex']==f'{status:016x}','complete return equality')
        if case['kind']=='semantic':
            out=bytes.fromhex(ref['output_hex']);work=bytes.fromhex(ref['workspace_hex'])
            need(len(out)==64 and len(work)==832,'full reference body lengths')
            h=struct.unpack('<8Q',out)
            need(h[:3]==(OUTPUT_MAGIC,1,1),'complete success header')
            if case['literal_result_word'] is not None:
                need(type(case['literal_result_word']) is int and h[3]==case['literal_result_word'],
                    'predetermined literal threshold word')
                literal_count+=1
            need(ref['workspace_bookkeeping_divmod']==1 and
                type(ref['bisection_comparisons']) is int and 1<=ref['bisection_comparisons']<=64,
                'independent finite-rank and bookkeeping counts')
            need(bytes.fromhex(ref['raw_output_hex'])==out and
                 bytes.fromhex(ref['raw_workspace_hex'])==work,
                 'complete raw reference return')
            pages[1][OFFSET:OFFSET+64]=out;pages[2][OFFSET:OFFSET+832]=work
        else:
            need(ref['output_hex'] is None and ref['workspace_hex'] is None and
                ref['bisection_comparisons']==ref['workspace_bookkeeping_divmod']==0,
                'preflight refusal has no reference writes or numeric search')
            need(bytes.fromhex(ref['raw_output_hex'])==b'\xa5'*lengths[1] and
                 bytes.fromhex(ref['raw_workspace_hex'])==b'\x5a'*lengths[2],
                 'complete untouched raw reference return')
        expected=header+b''.join(pages)
        need(want==have==expected,'all three full expected/native pages and guards')
        for field,raw in (('input_frame_sha256',inp),('reference_frame_sha256',want),('native_frame_sha256',have)):
            need(got[field]==hashlib.sha256(raw).hexdigest(),'saved frame SHA')
        need(got['frame_offset']==lo and got['frame_bytes']==FRAME_BYTES and
            got['all_pages_equal'] is True and got['input_unchanged'] is True,'observed whole-page identity')
        argv=got['ffi_argument_words']
        need(type(argv) is list and len(argv)==6 and tuple(int(argv[i],16) for i in (1,3,5))==lengths,
            'saved six-argument ABI')
        comparisons+=ref['bisection_comparisons'];bookkeeping+=ref['workspace_bookkeeping_divmod']
    need(literal_count==16 and comparisons<=2048 and bookkeeping==32,'literal/ref totals')
    expected_events={'before_retained_build_readback':1,
        'before_fixture_factory':1,'before_target_library_load':1,
        'before_reference':48,'before_target':48,'target_verified':48}
    need(Counter(e['kind'] for e in events)==expected_events and
        all(e['event_ordinal']==i for i,e in enumerate(events)),'complete durable event rows')
    for kind in ('before_reference','before_target','target_verified'):
        need([e['ordinal'] for e in events if e['kind']==kind]==list(range(48)), 'ordered per-case event sequence')
    expected_calls={'assembly_intents':0,'assembly_returns':0,'verify_intents':0,'verify_returns':0,
        'emit_intents':0,'emit_returns':0,'compile_intents':0,'compile_returns':0,'linker_process_intents':0,
        'reference_intents':48,'reference_returns':48,'target_intents':48,'target_returns':48,
        'private_helper_calls':0,'target_libraries_loaded':1,'fixture_factory_intents':1,
        'fixture_factory_returns':1,'retained_build_intents':1,'retained_build_returns':1,
        'reference_bisection_comparisons':comparisons,
        'reference_workspace_bookkeeping_divmod':32}
    need(result['counts']==expected_calls and result['new_build_calls']==0,
         'full fixed no-build invocation counts')
    binding=result['retained_prior_attempt_binding']
    need(binding is not None and binding['retained_elf_sha256']==
         'ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4' and
         binding['prior_collection_complete'] is False and
         binding['prior_unknown_execution_prefix_preserved'] is True and
         binding['new_assembly_verify_emit_link_calls']==0,'prior failure remains separate')
    need(result['host_buffer_counts']=={'allocations':144,'readonly_intents':48,'readonly_returns':48,
        'closed_mappings':144,'close_errors':[]},'full mapping lifecycle')
    need(result['passed'] is True and result['poisoned_outputs']==[] and
        result['bounded_inverse_add64_finite_cases_qualified'] is True and
        result['all_domain_machine_refinement_proved'] is False,'finite-only final scope')
    return {'passed':True,'complete_saved_cases':48,'complete_frames':144,
        'complete_saved_page_bytes':48*3*PAGE*3,'literal_result_words_checked':16,
        'reference_bisection_comparisons':comparisons,'reference_workspace_bookkeeping_divmod':32,
        'durable_event_rows':len(events),'new_reference_or_target_calls':0}
