"""Validate an entire external plan list before opening a Runtime."""
from pathlib import Path
import argparse,json
from cards import observe,parse
from runtime import execute
from shared import require,wire,sha,decode


def load_plans(raw,observations):
    require(type(raw) is bytes and 1<=len(raw)<=32768,'plan file size')
    entries=decode(raw)
    require(type(entries) is list and len(entries)==len(observations),'expected one proposal per observation')
    for command,item in zip(entries,observations,strict=True):
        require(type(command) is dict,'object required')
        parse(command,item)
    return entries


def run(tape,packet,native=True):
    entries=load_plans(packet,observe(tape))
    result=execute(tape,entries,native=native)
    require(result['proposals']==sha(wire(entries)),'proposal changed')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('fixture',type=Path)
    parser.add_argument('proposals',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--reference',action='store_true')
    arg=parser.parse_args()
    with arg.proposals.open('rb') as f:
        packet=f.read(32769)
    result=run(arg.fixture,packet,native=not arg.reference)
    with arg.output.open('xb') as f:
        f.write(wire(result)+b'\n')
    print(json.dumps(dict(sha256=sha(wire(result)),accepted=sum(t['admitted'] for t in result['rows']))))
