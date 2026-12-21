"""One pure-host functional key; synthetic bytes only, no native/norm/model call."""
from pathlib import Path
import copy
import gzip
import json
import os
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT/'source'))
from io_support import canonical, need, pin_read, sha, stable_read, write_new
from actual_inputs import strict_model, extract_head, f32_exact_word, cached_sum_bytes
from actual_wire import bound_wire, admit_bound_wire, cached_expected_output


def run(protocol, out):
    for item in protocol['source_files']:
        pin_read(ROOT, item)
    reports = []

    def check(name, callback, expected_reject=False):
        with (out/'ATTEMPTS.jsonl').open('ab') as stream:
            stream.write(canonical({'phase': 'intent', 'name': name})+b'\n'); stream.flush(); os.fsync(stream.fileno())
        error = None
        try:
            callback()
        except (ValueError, TypeError, KeyError, OverflowError, EOFError, gzip.BadGzipFile) as exc:
            error = repr(exc)
        need((error is not None) == expected_reject, 'synthetic check ' + name)
        row = {'name': name, 'expected_reject': expected_reject, 'error': error, 'passed': True}
        reports.append(row)
        with (out/'ATTEMPTS.jsonl').open('ab') as stream:
            stream.write(canonical({'phase': 'returned', **row})+b'\n'); stream.flush(); os.fsync(stream.fileno())

    model = {'network': {'w2': [[0.0]*48 for _ in range(4)], 'b2': [0.0]*4}}
    model['network']['w2'][0][0] = -0.0
    model['network']['b2'] = [1.0, -2.0, 3.0, -4.0]
    raw = gzip.compress(json.dumps(model, allow_nan=False).encode(), mtime=0)
    expected = bytearray(196*8)
    expected[:8] = (1 << 63).to_bytes(8, 'little')
    for at, value in zip((48,97,146,195), (1.0,-2.0,3.0,-4.0)):
        expected[at*8:(at+1)*8] = struct.pack('<d', value)
    check('complete196_correct_row_bias_and_negative_zero', lambda: need(extract_head(strict_model(raw)[0]) == bytes(expected), 'independent head layout'))
    malformed = {
        'duplicate_json_key': b'{"network":{},"network":{}}',
        'nonfinite_nan': b'{"network":{},"unused":NaN}',
        'nonfinite_infinity': b'{"network":{},"unused":Infinity}',
        'overflow_decimal': b'{"network":{},"unused":1e400}',
        'wrong_root': b'[]', 'missing_network': b'{}',
    }
    for name, text in malformed.items():
        check(name, lambda text=text: strict_model(gzip.compress(text, mtime=0)), True)
    check('gzip_truncated', lambda: strict_model(raw[:-1]), True)
    check('gzip_trailing_byte', lambda: strict_model(raw+b'0'), True)
    check('gzip_second_member', lambda: strict_model(raw+raw), True)
    check('compressed_byte_bound', lambda: strict_model(b'0'*(192*1024+1)), True)
    check('decompressed_byte_bound', lambda: strict_model(gzip.compress(b' ' *((8<<20)+1), mtime=0)), True)
    for name, mutation in [
        ('row_shape', lambda m: m['network']['w2'][0].pop()),
        ('bias_shape', lambda m: m['network']['b2'].pop()),
        ('bool_weight', lambda m: m['network']['w2'][0].__setitem__(1, True)),
        ('string_weight', lambda m: m['network']['w2'][0].__setitem__(1, '0')),
        ('integer_inexact', lambda m: m['network']['w2'][0].__setitem__(1, (1<<53)+1)),
        ('integer_overflow', lambda m: m['network']['w2'][0].__setitem__(1, 1<<2000)),
    ]:
        altered = copy.deepcopy(model); mutation(altered)
        check(name, lambda altered=altered: extract_head(altered), True)
    words = [0, 1<<31, 1, (1<<31)|1, 0x007fffff, 0x00800000, 0x3f800000,
             0xbf800000, 0x7f7fffff, 0xff7fffff, 0x3f000001, 0x80001000]
    for word in words:
        expected_word = int.from_bytes(struct.pack('<d', struct.unpack('<f', struct.pack('<I', word))[0]), 'little')
        check('finite_lift_%08x'%word, lambda word=word, expected_word=expected_word:
              need(f32_exact_word(word) == expected_word, 'independent hardware widening reference'))
    for word in [0x7f800000, 0xff800000, 0x7fc00000]:
        check('nonfinite_lift_%08x'%word, lambda word=word: f32_exact_word(word), True)
    for text, value, comparison in [('0/1',0,1),('16/1',1<<2152,0),('17/1',17<<2148,2),
                                    ('1/'+str(1<<2148),1,1)]:
        check('cached_scalar_'+text[:12], lambda text=text, value=value, comparison=comparison:
              need(cached_sum_bytes(text) == (value.to_bytes(528,'little'), comparison), 'independent scalar encoding'))
    for text in ['-1/1','1/0','1/3','01/2','1/'+str(1<<2149),'1//2',str(1<<4206)+'/1']:
        check('reject_scalar_'+text[:16], lambda text=text: cached_sum_bytes(text), True)
    container = bytearray(686*8)
    fixed_b = struct.pack('<d', 1.0) + bytes(48*8)
    container[441*8:490*8] = fixed_b
    reference, candidate = bytes(196*8), bytes(147*8)+fixed_b
    artifact, specification = b'synthetic-saved-model', '12'*32
    wire = bound_wire(reference, candidate, specification, bytes(container), artifact)
    header = wire[:256]
    def admitted(w=wire,h=header,c=bytes(container),a=artifact,r=reference,q=candidate,s=specification):
        return admit_bound_wire(w,h,sha(w),s,c,a,r,q)
    check('synthetic_bound_wire', admitted)
    check('tampered_header', lambda: admitted(h=bytes(256)), True)
    check('tampered_artifact', lambda: admitted(a=artifact+b'x'), True)
    check('wrong_original_role', lambda: admitted(r=candidate), True)
    check('wrong_candidate_B49', lambda: admitted(q=reference), True)
    check('wrong_specification', lambda: admitted(s='13'*32), True)
    check('tampered_row_ordinal', lambda: admitted(w=wire[:256]+b'\1'+wire[257:]), True)
    output = cached_expected_output(header, '16/1')
    check('cached_output_2048_complete_and_bound', lambda: need(len(output)==2048 and output[512:768]==header
         and struct.unpack_from('<Q',output,40)[0]==1 and output[768:1296]==(1<<2152).to_bytes(528,'little')
         and output[1296:]==bytes(752), 'whole cached output fields'))
    need(len(reports)==protocol['synthetic_check_count']==52, 'complete fixed helper checks')
    return reports


def main():
    cpu, wall = time.process_time(), time.monotonic()
    need(len(sys.argv)==3, 'protocol and SHA')
    raw = stable_read(Path(sys.argv[1]).resolve(), 131072)
    need(sha(raw)==sys.argv[2], 'frozen helper qualification')
    protocol=json.loads(raw)
    need(protocol['execution_key']=='wsp-full196-r4-artifact-interop-host-functions-20261221-4f65-v1', 'unique host key')
    out=ROOT/'helper_qualification_v1';out.mkdir(mode=0o700)
    write_new(out/'CLAIM.json',canonical({'execution_key':protocol['execution_key'],'protocol_sha256':sha(raw)})+b'\n')
    os.sched_setaffinity(0,{8});os.nice(15)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    reports=[];failure=None
    try:
        reports=run(protocol,out)
    except BaseException as error:
        failure={'error':repr(error),'traceback':traceback.format_exc()}
    result={'passed':failure is None,'failure':failure,'completed_checks':reports,
            'completed_check_count':len(reports),'actual_model_JSON_parses':0,'actual_weight_inputs':0,
            'host_norm_evaluations':0,'native_calls':0,'assembler_calls':0,'model_calls':0,'new_real_candidates':0,
            'own_CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-wall,
            'work_accounting':'complete_synthetic_checks' if failure is None else 'partial_intents_retained'}
    write_new(out/'RESULT.json',canonical(result)+b'\n')
    print(json.dumps({'passed':result['passed'],'checks':len(reports),'failure':failure,
                     'result_sha256':sha((out/'RESULT.json').read_bytes())}))
    return 0 if failure is None else 1


if __name__=='__main__':
    raise SystemExit(main())
