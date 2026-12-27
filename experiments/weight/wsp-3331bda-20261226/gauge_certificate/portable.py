"""Bounded scalar HIA translation for development without a native compiler."""
from build import *
from contextlib import contextmanager
from tempfile import TemporaryDirectory
import re


def cprogram():
    ops={'int.div.checked':'/','int.add.wrap':'+','int.sub.wrap':'-','int.mul.wrap':'*',
         'bit.and':'&','compare.le':'<=','compare.lt':'<','compare.eq':'==','bool.and':'&&','bool.or':'||'}
    text=['#include <stdint.h>','typedef int64_t I;']
    names=[]
    for line in generate().decode().splitlines()[2:]:
        if line.startswith('fn '):
            fn=line[3:].split('(')[0]
            names.append(fn)
        elif line.startswith('block entry'):
            args=['I p_'+k.split(':')[0] for k in line[12:-1].split(',')]
            need(len(args)==ABI[fn[3:]],'arity')
            text.append('I '+fn+'('+','.join(args)+'){')
        elif line.startswith('  ret('):
            text.append('return p_'+line[6:-1]+';')
        elif line=='end':
            text.append('}')
        else:
            dest,op,params,extra=re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\((.*?)\)(?: (.+))?',line).groups()
            inputs=['p_'+v for v in params.split(',')]
            if op=='const':
                rhs=str(json.loads(extra)['value'])+'LL'
            elif op=='select':
                rhs='{}?{}:{}'.format(*inputs)
            else:
                rhs=ops[op].join(inputs)
            text.append(f'I p_{dest}={rhs};')
    need(names==['gc_'+k for k in ABI],'exports')
    return '\n'.join(text)+'\n'


@contextmanager
def fallback():
    with TemporaryDirectory(dir=ROOT) as tmp:
        out=Path(tmp)
        src=out/'sim.c'
        lib=out/'sim.so'
        src.write_text(cprogram())
        compile_c(src,lib,'-fsanitize=undefined','-fno-sanitize-recover=undefined')
        meta=dict(bind(),binary=sha(lib.read_bytes()),program='translated-test',smoke=smoke(lib))
        loop(out)
        yield out,meta,lib


if __name__=='__main__':
    with fallback() as (_,meta,path):
        print(meta)
