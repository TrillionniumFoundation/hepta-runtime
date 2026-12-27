"""Execute the exact retained HIA ELF on edge cases and saved TRAIN inputs."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import time
from native_terminal import NativeTerminalMajority

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def main():
    p=argparse.ArgumentParser()
    for name in ('native','workload','rows','out'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time()
    workload_raw=a.workload.read_bytes();rows_raw=a.rows.read_bytes()
    assert pin(workload_raw)=={'bytes':25476,'sha256':'9d002723eaf78aaf6fc5c156f3123a330eeff94f91722f71c8e0c1fffdcf9607'}
    assert pin(rows_raw)=={'bytes':75040,'sha256':'c616a4779b2334b133529c3acd64d3d71f86a75a85e72e10c04fea3d7aeabadd'}
    workload=json.loads(workload_raw);rows=json.loads(gzip.decompress(rows_raw))
    observations=[];changed=[];train_observations=[]
    with NativeTerminalMajority(a.native,'3539835eccac3b854d042e3fd8ca47a00205a12d42aacdb9581b075678e1a420') as gate:
        for index,case in enumerate(workload['cases']):
            result=gate.select_words(*case['arguments']);assert result==case['expected']['values'][0]
            observations.append({'index':index,'arguments_hex':[f'{x:016x}' for x in case['arguments']],'returned_hex':f'{result:016x}'})
        edge_calls=gate.calls
        for row in rows:
            action=row['parent_action'];probability=row['analytic_bank_p']
            bits=struct.unpack('<Q',struct.pack('<d',probability))[0]
            result=gate.select_words(action,bits)
            expected=action if action<4 else (5 if probability>.5 else 4)
            assert result==expected
            train_observations.append({'feature_ref':row['feature_ref'],'parent_action':action,'probability_bits_hex':f'{bits:016x}','returned':result})
            if result!=action:changed.append(row['feature_ref'])
        calls=gate.calls
    assert edge_calls==210 and len(rows)==1386 and len(changed)==7 and calls==1596
    evidence={'edge_cases':observations,'TRAIN_cases':train_observations}
    raw=(json.dumps(evidence,sort_keys=True,separators=(',',':'))+'\n').encode()
    path=a.out/'OBSERVATIONS.private.json.gz';path.write_bytes(gzip.compress(raw,mtime=0))
    result={'schema':'hepta.wsp.terminal-native-qualification.v1','native_sha256':'3539835eccac3b854d042e3fd8ca47a00205a12d42aacdb9581b075678e1a420',
            'source':pin(Path(__file__).read_bytes()),'wrapper':pin((Path(__file__).parent/'native_terminal.py').read_bytes()),
            'workload':pin(workload_raw),'TRAIN_rows':pin(rows_raw),'observations':pin(path.read_bytes()),
            'edge_native_calls':edge_calls,'TRAIN_native_calls':len(rows),'total_native_calls':calls,'changed_TRAIN_terminal_directions':len(changed),
            'passed':True,'new_Actor_calls':0,'new_training_steps':0,'new_worlds':0,'new_holdout_reads':0,
            'scope':'actual native point-posterior decision semantics on 210 edge cases and 1386 saved TRAIN inputs; no new model-quality evaluation',
            'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-start}
    (a.out/'RESULT.public.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
