"""Test only. Translate this straight-line HIA subset to C on bounded inputs."""
import json,re,tempfile
from contextlib import contextmanager
from pathlib import Path
from radius import HERE,N,Radius,build,sha,require


def translate(text):
    tokens={'compare.gt':'>','compare.lt':'<','compare.ge':'>=','compare.le':'<=',
            'compare.eq':'==','bool.and':'&&','bool.or':'||','bit.and':'&',
            'int.mul.wrap':'*','int.add.wrap':'+','int.sub.wrap':'-','int.div.checked':'/'}
    lines=['#include <stdint.h>','typedef int64_t I;']
    names=[]
    for line in text.splitlines()[2:]:
        if line.startswith('fn '):
            name=line[3:].split('(')[0]
            names.append(name)
        elif line.startswith('block entry'):
            args=line[12:-1].split(',')
            require(len(args)==build.OPS[name[3:]],'arity')
            inputs=','.join('I p_'+k.split(':')[0] for k in args)
            lines.append(f'I {name}({inputs})'+'{')
        elif line.startswith('  ret('):
            lines.append('return p_'+line[6:-1]+';')
        elif line=='end':
            lines.append('}')
        else:
            parsed=re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\((.*?)\)(?: (.+))?',line)
            key,op,raw,extra=parsed.groups()
            fields=['p_'+k for k in raw.split(',')]
            if op=='const':
                value=str(int(json.loads(extra)['value']))+'LL'
            elif op=='select':
                value='{}?{}:{}'.format(*fields)
            else:
                value=tokens[op].join(fields)
            lines.append(f'I p_{key}={value};')
    require(names==['rn_'+k for k in build.OPS],'export list')
    return '\n'.join(lines)+'\n'


@contextmanager
def fixture():
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root=Path(tmp)
        source=HERE/'radius.hia'
        code=root/'test.c'
        lib=root/'test.so'
        code.write_text(translate(source.read_text()))
        build.compile_c(code,lib)
        info=dict(source=sha(source.read_bytes()),binary=sha(lib.read_bytes()),checks=build.smoke(lib))
        build.shim(root)
        def make(words=N):
            obj=Radius.__new__(Radius)
            obj._start(root,lib,words,info,'translated-test-only')
            return obj
        yield make


if __name__=='__main__':
    with fixture() as factory:
        g=factory(1)
        import struct
        b=struct.pack('<H',0x3f80)
        d=struct.pack('<f',1.0)
        c,x,i=g.solve(b,d,1.)
        print(g.verify(b,d,1.,i['numerator'],c,x))
