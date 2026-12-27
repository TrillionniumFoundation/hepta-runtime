"""Container tests only. Translate the straight-line HIA subset into scalar C."""
from build import *
from contextlib import contextmanager
from tempfile import TemporaryDirectory
import re


def translate(raw):
    ops={'compare.lt':'<','compare.le':'<=','compare.eq':'==','bool.and':'&&',
         'bool.or':'||','int.add.wrap':'+','int.sub.wrap':'-','int.mul.wrap':'*',
         'int.div.checked':'/','bit.and':'&'}
    lines=['#include <stdint.h>','typedef int64_t I;']
    names=[]
    for line in raw.decode().splitlines()[2:]:
        if line.startswith('fn '):
            name=line[3:].split('(')[0]
            names.append(name)
        elif line.startswith('block entry('):
            inputs=[k.split(':')[0] for k in line[12:-1].split(',')]
            require(len(inputs)==OPS[name[3:]],'HIA arity')
            lines.append(f'I {name}('+','.join('I p_'+k for k in inputs)+'){')
        elif line.startswith('  ret('):
            lines.append('return p_'+line[6:-1]+';')
        elif line=='end':
            lines.append('}')
        else:
            dest,op,args,meta=re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\((.*?)\)(?: (.+))?',line).groups()
            refs=['p_'+z for z in args.split(',')]
            if op=='const':
                value=str(json.loads(meta)['value'])+'LL'
            elif op=='select':
                value='{}?{}:{}'.format(*refs)
            else:
                value=ops[op].join(refs)
            lines.append(f'I p_{dest}={value};')
    require(names==['gn_'+k for k in OPS],'exports')
    return '\n'.join(lines)+'\n'


@contextmanager
def test_only():
    with TemporaryDirectory(dir=ROOT) as tmp:
        out=Path(tmp)
        src=out/'sim.c'
        src.write_text(translate(generate()))
        lib=out/'sim.so'
        cc(src,lib,('-fsanitize=undefined','-fno-sanitize-recover=undefined'))
        info=dict(binding(),binary=sha(lib.read_bytes()),checks=smoke(lib),program='translated-only')
        shim(out)
        yield out,lib,info


if __name__=='__main__':
    with test_only() as (root,lib,meta):
        print(meta)
