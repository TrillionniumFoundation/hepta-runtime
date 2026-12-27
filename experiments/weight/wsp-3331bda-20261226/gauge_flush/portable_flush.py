"""Non-native test translation only."""
from build_flush import *
from contextlib import contextmanager
from tempfile import TemporaryDirectory
import re


def translate():
    ops={'int.div.checked':'/','int.add.wrap':'+','int.sub.wrap':'-','int.mul.wrap':'*',
         'bit.and':'&','compare.le':'<=','compare.lt':'<','compare.eq':'==','bool.and':'&&','bool.or':'||'}
    out=['#include <stdint.h>','typedef int64_t I;']
    for line in generate().decode().splitlines()[2:]:
        if line.startswith('fn '):
            name=line[3:].split('(')[0]
        elif line.startswith('block entry'):
            args=['I p_'+a.split(':')[0] for a in line[12:-1].split(',')]
            need(len(args)==ABI[name[3:]],'args')
            out.append(f'I {name}('+','.join(args)+'){')
        elif line=='end':
            out.append('}')
        elif line.startswith('  ret('):
            out.append('return p_'+line[6:-1]+';')
        else:
            dest,op,args,extra=re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\((.*?)\)(?: (.+))?',line).groups()
            fields=['p_'+x for x in args.split(',')]
            if op=='const':
                q=str(json.loads(extra)['value'])+'LL'
            elif op=='select':
                q='{}?{}:{}'.format(*fields)
            else:
                q=ops[op].join(fields)
            out.append(f'I p_{dest}={q};')
    return '\n'.join(out)+'\n'


@contextmanager
def fallback(build_layer=True):
    with TemporaryDirectory(dir=ROOT) as tmp:
        folder=Path(tmp)
        code=folder/'sim.c'
        lib=folder/'sim.so'
        code.write_text(translate())
        cc(code,lib,'-fsanitize=undefined','-fno-sanitize-recover=undefined')
        meta=dict(sources=sources(),binary=sha(lib.read_bytes()),program='translated-only',checks=smoke(lib))
        if build_layer:
            layer(folder)
        yield folder,meta,lib


if __name__=='__main__':
    with fallback(False) as (_,meta,lib):
        print(meta)
