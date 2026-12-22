"""Decode and independently audit saved bytes; never load compiled/model code."""
import time
START = time.monotonic()
from pathlib import Path
import base64
import hashlib
import json
import resource
import signal
import struct
import zipfile

ROOT = Path(__file__).parent
PREP = Path('/workspace/scratch/0b80cd98f64f/hia_joint_safe_filter_preparation_v1')
REMOTE = '/home/qian-qi/wsp0b80-hia-joint-safe-filter-v1/'
ARCHIVE_SIZE = 1757515
ARCHIVE_SHA = '80809bea4b554e28adb051a4f23aa0e75e3c67cb6e454bd5ce23a49df93ff8aa'
INNER_SHA = '6fa73d389c5ca4a538e9a84f4ad7d9e8724f91972e0287c4ac9791f99e3f339e'


def need(x, m):
    if not x:
        raise ValueError(m)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def enc(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()


def tool_json(raw):
    need(raw.get('isError') is not True, 'successful original read')
    return raw.get('structuredContent') or json.loads(next(x['text'] for x in raw['content'] if x['type']=='text'))


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (15, 18))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(30)
    chunks, transport, version = [], [], None
    for i in range(27):
        raw = json.loads((ROOT/('ARCHIVE_CHUNK_%03d_RAW.json' % i)).read_bytes())
        raw = raw.get('result', raw)
        o = tool_json(raw)
        b = base64.b64decode(o['data_base64'], validate=True)
        if version is None:
            version = o['version']
        need(o['version'] == version and o['size'] == ARCHIVE_SIZE and o['offset'] == i*65536,
             'same immutable archive version and offsets')
        need(len(b) == min(65536, ARCHIVE_SIZE-i*65536) and o['next_offset'] == i*65536+len(b) and
             o['chunk_sha256'] == sha(b) and o['eof'] == (i == 26), 'complete exact chunk')
        chunks.append(b)
        transport.append({'offset': o['offset'], 'bytes': len(b), 'sha256': sha(b)})
    archived = b''.join(chunks)
    need(len(archived) == ARCHIVE_SIZE and sha(archived) == ARCHIVE_SHA, 'full archive identity')
    path = ROOT/'Hepta_HIA_Joint_Safe_Filter_Full_Evidence_20261221_0b80.private.zip'
    with path.open('xb') as f:
        f.write(archived)
    recovered = ROOT/'recovered'
    recovered.mkdir()
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        names = [x.filename for x in infos]
        need(len(infos) == len(set(names)) == 462 and sum(x.file_size for x in infos) <= 32 << 20,
             'fixed archive member census and bound')
        need(all(x.file_size <= 4 << 20 and not x.is_dir() and not x.flag_bits & 1 for x in infos),
             'bounded plain members')
        inner_raw = z.read('EXPORT_MEMBER_MANIFEST.json')  # z.read checks this member CRC.
        need(len(inner_raw) == 76070 and sha(inner_raw) == INNER_SHA, 'fixed inner manifest')
        inner = json.loads(inner_raw)
        pins = {x['name']: x for x in inner['files']}
        need(len(pins) == 461 and set(names) == set(pins)|{'EXPORT_MEMBER_MANIFEST.json'},
             'complete manifest coverage')
        for info in infos:
            name = info.filename
            need(not name.startswith('/') and '..' not in Path(name).parts, 'safe member name')
            b = z.read(name)  # Full read independently checks ZIP CRC for every member.
            if name in pins:
                need(len(b) == pins[name]['bytes'] and sha(b) == pins[name]['sha256'], 'member bytes/SHA '+name)
            dest = recovered/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as f:
                f.write(b)
    def raw(name):
        return (recovered/name).read_bytes()
    def obj(name):
        return json.loads(raw(name))
    p = obj('NATIVE_PROTOCOL_FROZEN.json')
    need(sha(raw('NATIVE_PROTOCOL_FROZEN.json')) == '72a24ad645a8e293e2509902be39e37d11eab776813f7605c94f60877f801405', 'frozen native protocol')
    for pin in p['runner_sources']+p['compiler_sources']+p['prepared_pins']:
        need(pin['path'].startswith(REMOTE), 'declared artifact root')
        b = raw(pin['path'][len(REMOTE):])
        need(len(b) == pin['bytes'] and sha(b) == pin['sha256'], 'fixed original source/input')
    cases = obj('prepared_inputs/CASES_FROZEN.json')
    need(len(cases) == 40 and sum(c['status'] != 0 for c in cases) == 28 and
         sum(c['kind'] == 'actual' for c in cases) == 8, 'fixed case census')
    result = obj('native_once/RESULT.json')
    checks = []
    for i, c in enumerate(cases):
        need(i == c['ordinal'], 'fixed case order')
        wire, expected = raw('prepared_inputs/'+c['input']['name']), raw('prepared_inputs/'+c['expected']['name'])
        ipage = raw('native_once/%02d.INPUT_BEFORE.page' % i)
        iafter = raw('native_once/%02d.INPUT_AFTER.page' % i)
        opage = raw('native_once/%02d.OUTPUT_BEFORE.page' % i)
        oafter = raw('native_once/%02d.OUTPUT_AFTER.page' % i)
        need(len(ipage) == ((len(wire)+64+4095)//4096)*4096 and
             len(opage) == ((len(expected)+64+4095)//4096)*4096, 'full mapping extents')
        need(ipage == b'\xcc'*32+wire+b'\xcc'*(len(ipage)-32-len(wire)), 'original input body and canaries')
        need(iafter == ipage, 'whole input unchanged')
        need(opage == b'\xcc'*32+b'\xa5'*len(expected)+b'\xcc'*(len(opage)-32-len(expected)), 'original output sentinel')
        need(oafter == b'\xcc'*32+expected+b'\xcc'*(len(opage)-32-len(expected)), 'whole frozen expected and canaries')
        call = obj('native_once/%02d.CALL.json' % i)
        need(call == result['calls'][i] and call['passed'] and call['returned_u64'] == c['status'] and
             call['return_high32'] == 0, 'actual call/summary/status binding')
        if c['status'] != 0:
            need(oafter == opage, 'all ordinary rejection output bytes unchanged')
        if c['kind'] == 'actual':
            action = raw('native_once/%02d.NATIVE_ACTIONS.u8' % i)
            need(action == expected[64:] and len(action) == 76984 and
                 sha(action) == call['native_actions']['sha256'], 'entire actual action axis')
        checks.append({'ordinal': i, 'name': c['name'], 'status': c['status'], 'passed': True})
    mf = obj('native_once/OUTPUT_MANIFEST.json')
    native_names = {k for k in pins if k.startswith('native_once/')}
    need(native_names == {'native_once/'+x['name'] for x in mf['files']}|
         {'native_once/OUTPUT_MANIFEST.json','native_once/TERMINAL_RESOURCE_CHECK.json'}, 'all declared native artifacts')
    total_native = sum(len(raw(n)) for n in native_names)
    terminal = obj('native_once/TERMINAL_RESOURCE_CHECK.json')
    need(total_native == terminal['output_bytes_including_terminal'] == 9065635 and terminal['resource_pass'], 'self-inclusive output account')
    need(len(raw('NATIVE_CLAIM.json')) == 226 and sha(raw('NATIVE_CLAIM.json')) ==
         '74ecc9087525c48a602737f9d3dfcc21dc943a671e7729c210afcebacd4928dc', 'separate outer claim')
    build = obj('native_once/BUILD.json')
    for name, field in [('filter.so','artifact_sha256'), ('MACHINE_OBJECT.o','object_sha256'),
                        ('MACHINE_TEXT.bin','machine_text_sha256'), ('CORE_PROGRAM.json','core_sha256')]:
        need(sha(raw('native_once/'+name)) == build[field], 'saved build component binding '+name)
    need(result['functional_pass'] and result['compiler_entries'] == {'assemble':1,'verify':3,'emit':2,'compile':1}, 'completed compiler census')
    need(result['counters']['native_returns'] == 40 and result['counters']['mmap_closed'] == 80, 'completed native census')
    commands = obj('native_once/COMMANDS.json')
    need(len(commands) == 2 and all(c['returncode'] == 0 and c['stdout_complete'] and c['stderr_complete'] for c in commands), 'two complete linker commands')
    h = json.loads((PREP/'NATIVE_H_OBSERVATION_1_RAW.json').read_bytes())
    status, logs = [tool_json(x['value']) for x in h]
    need(status['exit_code'] == 0 and status['output_durable'] and status['output_complete'] and
         status['terminal_publication_confirmed'] and logs['stdout']['eof'] and logs['stderr']['eof'], 'original durable complete H event')
    summary = json.loads(logs['stdout']['text'])
    need(summary['output_bytes'] == total_native and summary['native_returns'] == 40 and
         summary['resource_pass'] and summary['functional_pass'], 'original terminal stdout')
    audit = {'schema':'hepta.joint-safe-filter.independent-saved-byte-audit.v1','passed':True,
        'archive_bytes':ARCHIVE_SIZE,'archive_sha256':ARCHIVE_SHA,'ZIP_CRC_members':462,'member_SHA_checks':461,
        'native_declared_files':305,'native_output_bytes':total_native,'outer_claim_bytes':226,
        'cases':checks,'actual_axes':8,'actual_action_bytes':615872,'ordinary_rejections':28,
        'new_native_reference_model_DP_PMF_calls':0,'transport_chunks':transport,
        'cost_scope':'byte integrity, extraction and saved-result checks only; not original native execution'}
    (ROOT/'INDEPENDENT_SAVED_BYTE_AUDIT.json').write_bytes(enc(audit))
    u=resource.getrusage(resource.RUSAGE_SELF)
    cost={'own_CPU_seconds':u.ru_utime+u.ru_stime,'wall_seconds':time.monotonic()-START,'peak_RSS_KiB':u.ru_maxrss}
    (ROOT/'SAVED_BYTE_AUDIT_COST.json').write_bytes(enc(cost))
    print(json.dumps({'passed':True,'members':462,'cases':40,'native_output_bytes':total_native,'cost':cost},sort_keys=True))
    signal.alarm(0)


if __name__ == '__main__':
    main()
