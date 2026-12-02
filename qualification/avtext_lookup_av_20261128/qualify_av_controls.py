"""Same-binary closed AV input qualification; validation commands only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parents[2]


def require(ok,message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked(base,pin):
    path = base/pin['path']
    require(path.resolve()==path and path.is_file(),'canonical control input')
    raw = path.read_bytes()
    require(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'control input identity')
    return path,raw


def main():
    os.umask(0o077)
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--protocol-sha256',required=True)
    args = ap.parse_args()
    raw = (ROOT/'CONTROL_AV_PROTOCOL_V1.json').read_bytes()
    require(sha(raw)==args.protocol_sha256,'AV control protocol')
    p=json.loads(raw)
    require(p['status']=='SEALED_CLOSED_AV_INPUT_CONTROLS' and sha(Path(__file__).read_bytes())==p['driver_sha256'],'AV control source/status')
    binary,_=checked(ROOT,p['binary'])
    parent,_=checked(ROOT,p['parent_packet'])
    av,av_raw=checked(WORK,p['av_packet'])
    out=ROOT/'private/av_controls_v1'
    out.mkdir(mode=0o700,exist_ok=False)
    start=time.monotonic()
    result={'schema':'hepta.avtext.rust.av-input-controls.v1','status':'INCOMPLETE',
            'binary':p['binary'],'protocol_sha256':args.protocol_sha256,'model_forwards':0,'fits':0,'cases':[]}
    try:
        def call(name,path,digest,expected):
            unused=out/(name+'_MUST_NOT_EXIST.bin')
            command=[str(binary),'validate-av',str(parent),p['parent_packet']['sha256'],str(path),digest,str(unused)]
            proc=subprocess.run(command,capture_output=True,timeout=5,check=False)
            entry={'name':name,'exit_code':proc.returncode,'stdout':proc.stdout.decode(),
                   'stderr':proc.stderr.decode(),'expected_error':expected,'input_sha256':digest}
            result['cases'].append(entry)
            require(not unused.exists(),'validation unexpectedly wrote model/output')
            if expected is None:
                answer=json.loads(proc.stdout)
                require(proc.returncode==0 and not proc.stderr and answer=={'status':'PASS_CLOSED_PARENT_AND_AV_PROFILE_ONLY','model_forwards':0},'valid AV profile reply')
            else:
                require(proc.returncode==1 and not proc.stdout and ('AVTEXT_QUALIFICATION_FAILED: '+expected) in proc.stderr.decode(),'precise AV validation rejection')
        call('valid_original_subset',av,p['av_packet']['sha256'],None)
        cases=[('magic',0,b'X','AV fixed packet magic/length'),
               ('dimensions',8,struct.pack('<I',2),'AV fixed dimensions'),
               ('original_source',32,b'\x00','AV original data/subset/selection/token identity'),
               ('images',160,bytes([av_raw[160]^1]),'AV actual input array identity'),
               ('audio',113056,struct.pack('<f',123.25),'AV actual input array identity'),
               ('mean',149920,struct.pack('<f',987.0),'AV actual input array identity'),
               ('std',150176,struct.pack('<f',0.0),'AV actual input array identity'),
               ('positions',150432,struct.pack('<q',-1),'AV actual input array identity'),
               ('split',150528,struct.pack('<q',9),'AV actual input array identity'),
               ('ids',150624,struct.pack('<I',ord('!')),'AV actual input array identity')]
        for name,offset,replacement,expected in cases:
            require(av_raw[offset:offset+len(replacement)]!=replacement,'mutation must actually change bytes')
            value=av_raw[:offset]+replacement+av_raw[offset+len(replacement):]
            path=out/(name+'.bin')
            with path.open('xb') as f:f.write(value)
            call(name,path,sha(value),expected)
            path.unlink()
        for name,value in [('truncated',av_raw[:-1]),('trailing',av_raw+b'\x00')]:
            path=out/(name+'.bin')
            with path.open('xb') as f:f.write(value)
            expected='AV fixed packet magic/length' if name=='truncated' else 'input regular-file/cap gate'
            call(name,path,sha(value),expected)
            path.unlink()
        call('wrong_outer_sha',av,'0'*64,'input identity changed or SHA mismatch')
        require(len(result['cases'])==14,'fixed fourteen AV validations')
        result['status']='PASS_FIXED_AV_PROFILE_ONLY'
    except BaseException as error:
        result['status']='FAIL'
        result['error']={'type':type(error).__name__,'message':str(error)}
        raise
    finally:
        result['wall_seconds']=time.monotonic()-start
        body=(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
        path=out/'RESULT.json'
        with path.open('xb') as f:f.write(body);f.flush();os.fsync(f.fileno())
        print(json.dumps({'path':str(path.relative_to(ROOT)),'bytes':len(body),'sha256':sha(body)}))


if __name__=='__main__':
    main()
