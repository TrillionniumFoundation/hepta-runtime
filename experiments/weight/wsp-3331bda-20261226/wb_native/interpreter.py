"""Independent straight-line evaluator, only for this finite integer HIA subset."""
from pathlib import Path
import json,re


def signed(x):
    return (x+2**63)%2**64-2**63


def divide(a,b):
    if b==0 or (a==-2**63 and b==-1):
        raise ArithmeticError('invalid quotient')
    return abs(a)//abs(b)*(1 if (a<0)==(b<0) else -1)


def execute(body,variables):
    for dest,operation,args in body:
        variables[dest]=operation(*(variables[i] for i in args))
    return variables['result']


def parse(source):
    ops={'int.add.wrap':lambda a,b:signed(a+b),
         'int.sub.wrap':lambda a,b:signed(a-b),
         'int.mul.wrap':lambda a,b:signed(a*b),
         'int.div.checked':divide,'bit.and':lambda a,b:a&b,
         'compare.ge':lambda a,b:a>=b,'compare.gt':lambda a,b:a>b,
         'compare.eq':lambda a,b:a==b,'compare.lt':lambda a,b:a<b,
         'compare.le':lambda a,b:a<=b,'select':lambda p,a,b:a if p else b,
         'bool.and':lambda a,b:a and b,'bool.or':lambda a,b:a or b}
    methods={}
    signatures={}
    for line in source.decode().splitlines()[2:]:
        if line.startswith('fn '):
            name=line[3:].split('(')[0]
            body=[]
            constants={}
        elif line.startswith('block entry('):
            fields=line[12:-1].split(',')
            inputs=[f.split(':')[0] for f in fields]
            assert len(inputs)==len(set(inputs))
            seen=set(inputs)
        elif line.startswith('  ret('):
            body.append(('result',lambda a:a,[line[6:-1]]))
        elif line=='end':
            def fn(*args,seq=body,fields=inputs,c=constants):
                return execute(seq,{**dict(zip(fields,args,strict=True)),**c})
            methods[name]=fn
            signatures[name[3:]]=staticmethod(fn)
        else:
            m=re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\((.*?)\)(?: (.+))?',line)
            dest,op,arg,meta=m.groups()
            args=arg.split(',') if arg else []
            assert not set(args)-seen and dest not in seen
            seen.add(dest)
            if op=='const':
                constants[dest]=json.loads(meta)['value']
            else:
                code=methods[json.loads(meta)['function']] if op=='call' else ops[op]
                body.append((dest,code,args))
    return type('Interpreter',(),signatures)


if __name__=='__main__':
    from execute import qualify
    print(qualify(parse(Path('horizon.hia').read_bytes())))
