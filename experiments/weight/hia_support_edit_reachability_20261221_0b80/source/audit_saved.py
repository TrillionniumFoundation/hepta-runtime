"""Read-only independent saved-byte check; never import HIA or run a graph."""
from pathlib import Path
from fractions import Fraction
import hashlib
import json
import os
import struct
import time

ROOT=Path(__file__).resolve().parent
OUT=Path('/tmp/wsp0b80-hia-build/support-reach-v2')
ORIGINAL=ROOT.parent/'residual_value_exposure/actual'


def pin(path):
    raw=path.read_bytes()
    return {'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def readpin(record):
    path=Path(record['path']);current=pin(path)
    assert current['bytes']==record['bytes'] and current['sha256']==record['sha256']
    return path.read_bytes()


def main():
    c0,w0=time.process_time_ns(),time.monotonic_ns()
    protocol=json.loads((ROOT/'PROTOCOL.json').read_text())
    for row in protocol['inputs']:readpin(row)
    result=json.loads((OUT/'RESULT.json').read_text())
    assert result['passed'] and result['pending'] is None
    assert result['key']==protocol['key'] and result['protocol_sha256']==pin(ROOT/'PROTOCOL.json')['sha256']
    manifest=json.loads((OUT/'MANIFEST.json').read_text())
    found=[]
    for row in manifest['files']:
        current=pin(OUT/row['name'])
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        found.append(row['name'])
    assert sorted(found+['MANIFEST.json'])==sorted(p.name for p in OUT.iterdir())
    assert manifest['bytes']==sum(row['bytes'] for row in manifest['files'])
    cases=json.loads(readpin(protocol['cases']))
    assert len(cases)==len(result['calls'])==10
    checks=[]
    for i,case in enumerate(cases):
        wire,expected=readpin(case['wire']),readpin(case['expected'])
        initial_in=(OUT/('%02d.input.page'%i)).read_bytes()
        actual_in=(OUT/('%02d.input.after.page'%i)).read_bytes()
        initial_out=(OUT/('%02d.output.initial.page'%i)).read_bytes()
        actual_out=(OUT/('%02d.output.actual.page'%i)).read_bytes()
        assert initial_in==actual_in and initial_in[32:32+len(wire)]==wire
        for page,body in ((initial_in,wire),(initial_out,b'\xa5'*len(expected)),(actual_out,expected)):
            assert len(page)%4096==0
            assert page[:32]==b'\xcc'*32 and page[32:32+len(body)]==body
            assert page[32+len(body):]==b'\xcc'*(len(page)-32-len(body))
        call=json.loads((OUT/('%02d.CALL.json'%i)).read_text())
        assert call==result['calls'][i] and call['ordinal']==i and call['name']==case['name']
        assert call['returned_u64']==case['status'] and call['high32']==0 and call['passed']
        check={'name':case['name'],'status':call['returned_u64'],'complete_pages_match':True}
        if case['status']:
            assert actual_out==initial_out
        else:
            header=struct.unpack_from('<8Q',actual_out,32)
            magic,version,n,root,count,hits,first,done=header
            assert magic==int.from_bytes(b'HWSPRCO1','little') and version==done==1
            flags=struct.unpack_from('<%dQ'%n,actual_out,96)
            assert all(v in (0,1) for v in flags) and flags[root]==1 and sum(flags)==count
            changed=[j for j in range(n) if struct.unpack_from('<Q',wire,64+j*24+16)[0]]
            intersection=[j for j in changed if flags[j]]
            assert hits==len(intersection) and first==(intersection[0] if intersection else (1<<64)-1)
            check.update(reachable_count=count,changed_reachable_count=hits,
                         reachable=[j for j,v in enumerate(flags) if v])
            if i<2:
                law=case['name'].removeprefix('actual_')
                path=ORIGINAL/(law+'_e6.json')
                saved=json.loads(path.read_text())
                occupancy=[Fraction(s) for s in saved['occupancy']]
                assert all(v>=0 for v in occupancy)
                saved_reachable=[j for j,v in enumerate(occupancy) if v>0]
                assert saved_reachable==check['reachable']
                assert hits==0 and changed==[11,14,17,20]
                check.update(saved_DP_occupancy_file=pin(path),
                             saved_DP_occupancy_support_identical=True)
        checks.append(check)
    events=[json.loads(path.read_text()) for path in sorted(OUT.glob('event_*.json'))]
    assert [e['ordinal'] for e in events]==list(range(len(events)))
    assert [e['case'] for e in events if e['phase']=='before_native']==[c['name'] for c in cases]
    assert [e['case'] for e in events if e['phase']=='after_native']==[c['name'] for c in cases]
    assert events[-1]['phase']=='complete' and events[-1]['passed']
    assert result['counters']['native_intents']==result['counters']['native_returns']==10
    assert result['counters']['mmap_created']==result['counters']['mmap_closed']==20
    assert result['compiler_entries']=={'assemble':1,'compile':1,'emit':2,'verify':3}
    assert result['counters']['reference_calls']==result['counters']['model_calls']==result['counters']['value_DP_calls']==0
    report={'schema':'hepta.hia.support-reach.saved-independent-audit.v1','passed':True,
            'result':pin(OUT/'RESULT.json'),'manifest':pin(OUT/'MANIFEST.json'),
            'protocol':pin(ROOT/'PROTOCOL.json'),'cases':checks,
            'verified_manifest_files':len(found),'verified_manifest_bytes':manifest['bytes'],
            'frozen_input_pins_reverified':len(protocol['inputs']),
            'complete_pages':40,'events':len(events),'new_native_calls':0,'new_BFS_calls':0,
            'new_model_calls':0,'new_value_DP_calls':0,
            'audit_CPU_ns':time.process_time_ns()-c0,'audit_wall_ns':time.monotonic_ns()-w0}
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(ROOT/'INDEPENDENT_SAVED_BYTE_AUDIT.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps({'passed':True,'files':len(found),'bytes':manifest['bytes'],
                      'audit_sha256':hashlib.sha256(raw).hexdigest()},sort_keys=True))


if __name__=='__main__':main()
