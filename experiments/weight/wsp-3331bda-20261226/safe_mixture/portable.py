"""Local checks only. Bounded straight-line subset, no native compiler claims."""
import json,re,tempfile
from contextlib import contextmanager
from pathlib import Path
from mixture import HERE,Planner,build,sha,require


def translate(text):
    tokens={'compare.gt':'>','compare.lt':'<','compare.ge':'>=','compare.le':'<=',
            'compare.eq':'==','bool.and':'&&','bool.or':'||',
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
    require(names==['sm_'+k for k in build.OPS],'export list')
    return '\n'.join(lines)+'\n'


@contextmanager
def fixture():
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root=Path(tmp)
        source=HERE/'mixture.hia'
        code=root/'test.c'
        lib=root/'test.so'
        code.write_text(translate(source.read_text()))
        build.compile_c(code,lib)
        info=dict(source=sha(source.read_bytes()),binary=sha(lib.read_bytes()),checks=build.smoke(lib))
        build.run('loop',root)
        result=Planner.__new__(Planner)
        result._start(root,lib,info,'translated-test-only')
        yield result
