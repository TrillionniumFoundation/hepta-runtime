"""Saved-word transport plus synthetic oracle; never solves actual intervals."""
from fractions import Fraction as F
import hashlib
import math
import re
import struct

from bind_saved_event import bind, jb, jload, need
from fixed_fixtures import cases as fixture_cases
from independent_reference import exact_word, expected, input_wire, MAGIC_OUT, NONE


def fraction_word(text):
    need(type(text) is str and 0 < len(text) <= 1024 and
         re.fullmatch(r'-?(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?',text) is not None,
         'bounded canonical rational endpoint spelling')
    value=F(text)
    need(str(value)==text and max(abs(value.numerator).bit_length(),value.denominator.bit_length())<=1100,
         'bounded exact endpoint rational')
    return exact_word(value)


def saved_record(value):
    need(type(value) is dict and set(value)=={'lower','upper','lower_open','upper_open','empty','reason'},
         'original complete interval schema')
    for name in ('lower_open','upper_open','empty'):
        need(type(value[name]) is bool,'literal saved interval flag')
    reason=value['reason']
    if reason is None:
        need(value['empty'] is False,'nonempty saved reason')
        code=0
    elif reason=='teacher loses a fixed-score comparison':
        need(value['empty'] is True and value['lower']==value['upper']=='0' and
             value['lower_open'] is value['upper_open'] is False,'original fixed-loss empty encoding')
        code=1
    else:
        need(reason=='incompatible terminal-score bounds' and value['empty'] is True,
             'original incompatible-bound empty reason')
        code=2
    flags=int(value['lower_open'])+2*int(value['upper_open'])+4*int(value['empty'])
    # This decodes saved expected values; no actual-row inequality is solved here.
    return struct.pack('<4Q',fraction_word(value['lower']),fraction_word(value['upper']),flags,code)


def words_from_hex(values):
    need(type(values) is list and len(values)==4,'four saved fixed-score words')
    words=[]
    for text in values:
        need(type(text) is str and 0 < len(text) <= 64,'bounded saved hex float')
        value=float.fromhex(text)
        need(math.isfinite(value) and value.hex()==text,'canonical finite saved hex word')
        words.append(struct.unpack('<Q',struct.pack('<d',value))[0])
    need(words[0]&0x7fffffffffffffff==0,'saved STOP is either signed zero')
    return words


def prepare(protocol,protocol_sha256,read,put,tick,counters):
    need(protocol['status']=='FROZEN_FOR_ONE_REVIEWED_INPUT_PREPARATION' and
         protocol['input_preparation_authorized'] is True and protocol['native_execution_authorized'] is False,
         'input-only reviewed authority')
    need(type(counters) is dict and all(type(v) is int and v==0 for v in counters.values()),
         'fresh caller-owned partial counters')
    counters['source_event_bind_intents']+=1
    aggregate=bind(protocol,read)
    counters['source_event_bind_returns']+=1
    call_table=[]

    def save_case(name,kind,wire,gold,status,records):
        ordinal=len(call_table)
        need(ordinal<37 and type(status) is int and 0<=status<1<<32,'fixed native call bound')
        source=put(f'{ordinal:02d}.INPUT.bytes',wire)
        target=put(f'{ordinal:02d}.EXPECTED.bytes',gold)
        call_table.append(dict(ordinal=ordinal,name=name,kind=kind,input=source,expected=target,
                               status=status,output_bytes=len(gold),records=records))

    counters['fixture_set_intents']+=1
    synthetic=fixture_cases()
    counters['fixture_set_returns']+=1
    need(len(synthetic)==36,'all frozen synthetic descriptions')
    for item in synthetic:
        tick()
        counters['synthetic_reference_intents']+=1
        status,gold=expected(item['input'],item['output_bytes'])
        counters['synthetic_reference_calls']+=1
        records=struct.unpack_from('<Q',item['input'],16)[0] if len(item['input'])>=64 else None
        save_case(item['name'],'synthetic',item['input'],gold,status,records)
    need(sum(c['status']==0 for c in call_table)==18,'eighteen valid and eighteen rejected fixtures')

    wire_rows=[];expected_rows=[];axis=[];empty_count=0;first_empty=NONE;states=0
    for ordinal,(summary,ref) in enumerate(zip(aggregate['cases'],protocol['case_reports'])):
        tick();counters['actual_report_read_intents']+=1
        report_raw=read(ref);counters['actual_report_reads']+=1
        report=jload(report_raw);counters['actual_report_json_returns']+=1
        need(report['schema']=='hepta.b49-teacher-g-case.v1' and
             report['new_forward']==report['new_LP']==report['new_DP_or_PMF']==0,'original case analysis only')
        case=report['case'];support=report['support'];rows=report['rows']
        need(type(case['states']) is int and 1<=case['states']<=76984 and
             case['ordinal']==summary['ordinal']==ordinal and
             case['case_id']==summary['case_id'] and case['split']==summary['split'] and
             case['states']==summary['states'] and
             ref['path'].rsplit('/',1)[1]==case['output_name']+'_G_INTERVALS.private.json',
             'complete original world axis identity')
        need(type(rows) is list and len(rows)==summary['support_states']==len(support['states'])==
             len(support['rows']) and 1<=len(rows)<=121,'complete bounded saved supported rows')
        need(support['states']==sorted(set(support['states'])) and
             all(type(i) is int and 0<=i<case['states'] for i in support['states']),
             'ordered unique saved supported state labels; no traversal')
        local_empty=0
        for position,(row,state,support_row) in enumerate(zip(rows,support['states'],support['rows'])):
            tick();counters['actual_record_intents']+=1
            need(row['ordinal']==ordinal and row['case_id']==case['case_id'] and
                 row['split']==case['split'] and row['state']==support_row['state']==state and
                 row['teacher']==support_row['teacher'],'saved row/support label identity')
            mask,teacher=row['legal_bits'],row['teacher']
            need(type(mask) is int and 1<=mask<=63 and type(teacher) is int and
                 0<=teacher<=5 and mask&(1<<teacher),'saved legal teacher and six-bit mask')
            words=words_from_hex(row['fixed_score_hex']);qraw=struct.pack('<4Q',*words)
            need(hashlib.sha256(qraw).hexdigest()==row['fixed_score_sha256'],'four original Q word identity')
            counters['actual_expected_decode_intents']+=1
            record=saved_record(row['interval'])
            counters['actual_expected_record_decodes']+=1
            empty=row['interval']['empty']
            if empty and first_empty==NONE:first_empty=len(wire_rows)
            empty_count+=empty;local_empty+=empty
            wire_rows.append((mask,teacher,*words));expected_rows.append(record)
            axis.append(dict(record=len(axis),ordinal=ordinal,case_id=case['case_id'],state=state,
                             supported_position=position,source_report=ref,teacher=teacher))
            counters['actual_wire_records']+=1
            need(counters['actual_wire_records']<=1236,'fixed completed saved record count')
        need(local_empty==summary['empty_intervals']==len(report['empty_individual_intervals']),
             'all recorded empty flags retained')
        states+=case['states']
    n=len(wire_rows)
    need(counters['actual_report_reads']==177 and states==76984 and
         n==protocol['expected_support_records']==aggregate['counts']['teacher_support_states']==1236 and
         empty_count==aggregate['counts']['empty_individual_intervals'],
         'complete fixed saved 177-world supported axis')
    header=struct.pack('<8Q',MAGIC_OUT,1,n,n-empty_count,empty_count,first_empty,32,1)
    save_case('all_177_saved_supported_intervals','actual',input_wire(wire_rows),
              header+b''.join(expected_rows),0,n)
    need(len(call_table)==37,'fixed complete native call table')
    axis_pin=put('ACTUAL_AXIS_AND_SOURCES.private.json',jb(dict(
        schema='hepta.b49-scalar-interval.saved-axis.v1',source_event=protocol['source_event'],
        expected_support_records=n,records=axis,actual_expected_intervals_recomputed=False)))
    hia=put('scalar_interval.hia',read(protocol['generated_hia']))
    host=put('HOST_AND_LINKER.json',read(protocol['host_snapshot']))
    calls_pin=put('CASES_FROZEN.json',jb(call_table))
    return dict(schema='hepta.b49-scalar-interval.input-preparation-result.v1',passed=True,
        protocol_sha256=protocol_sha256,cases=37,actual_axes=1,actual_worlds=177,
        counters=counters,native_calls=0,new_BFS=0,new_model_DP_PMF_calls=0,
        saved_expected_intervals_recomputed_by_host=False,synthetic_reference_calls=36,
        cases_manifest=calls_pin,actual_axis=axis_pin,generated_hia=hia,host_snapshot=host,
        source_event=protocol['source_event'],all_worlds_previously_exposed=True,
        implementation_quality_or_49_weight_feasibility_claimed=False)
