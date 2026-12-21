"""Fixed 33x33 LDL-transpose factorization and seven right-hand sides."""
from layout import *
from generate_division import emit_division_helper


def matrix_at(b,i,j,base=0):
    return offset(b,b.add(b.mul(i,b.const(N)),j),base,8)


def rhs_at(b,i,r,base=WORK_Y_BASE):
    return offset(b,b.add(b.mul(i,b.const(RHS)),r),base,8)


def fm(b,a,c):return b.op('f64.bits.mul.rne',[a,c],'u64')
def fs(b,a,c):return b.op('f64.bits.add.rne',[a,b.binary('bit.xor',c,b.const(SIGN,'u64'))],'u64')


def read_call(b,name,work,values):
    loan=b.op('borrow.read',[work],'readbuf')
    answer=b.call(name,[loan]+values,'u64')
    b.op('loan.end',[loan])
    return answer


def emit_numerators(b):
    spec=[('w','readbuf'),('i','usize'),('j','usize'),('v','u64')]
    c=b.fn('ldlt_numerator',spec,['read','trap'],result='u64')
    loop=spec+[('k','usize')];b.jump('loop',arguments(c,spec)+[b.const(0)])
    c=b.block('loop',loop)
    b.branch(b.cmp('lt',c['k'],c['j']),'term',arguments(c,loop),'done',[c['v']])
    c=b.block('term',loop)
    left=b.load(c['w'],matrix_at(b,c['i'],c['k']))
    right=b.load(c['w'],matrix_at(b,c['j'],c['k']))
    diagonal=b.load(c['w'],matrix_at(b,c['k'],c['k']))
    c['v']=fs(b,c['v'],fm(b,fm(b,left,right),diagonal))
    c['k']=b.add(c['k'],b.const(1));b.jump('loop',arguments(c,loop))
    c=b.block('done',[('v','u64')]);b.ret(c['v']);b.end()
    spec=[('w','readbuf'),('i','usize'),('r','usize'),('back','bool'),('v','u64')]
    c=b.fn('triangular_numerator',spec,['read','trap'],result='u64')
    start=choose(b,c['back'],b.add(c['i'],b.const(1)),b.const(0))
    stop=choose(b,c['back'],b.const(N),c['i'])
    loop=spec+[('k','usize'),('stop','usize')]
    b.jump('loop',arguments(c,spec)+[start,stop])
    c=b.block('loop',loop)
    b.branch(b.cmp('lt',c['k'],c['stop']),'term',arguments(c,loop),'done',[c['v']])
    c=b.block('term',loop)
    at=choose(b,c['back'],matrix_at(b,c['k'],c['i']),matrix_at(b,c['i'],c['k']))
    c['v']=fs(b,c['v'],fm(b,b.load(c['w'],at),b.load(c['w'],rhs_at(b,c['k'],c['r']))))
    c['k']=b.add(c['k'],b.const(1));b.jump('loop',arguments(c,loop))
    c=b.block('done',[('v','u64')]);b.ret(c['v']);b.end()


BASE=[('g','readbuf'),('w','mutbuf'),('out','mutbuf')]


def emit_validation(b):
    c=b.fn(RIDGE_TARGET,BASE,['read','write','trap'])
    size_tests=[b.cmp('eq',b.op('buffer.len',[c[name]],'usize'),b.const(size))
                for name,size in [('g',INPUT_BYTES),('w',WORK_BYTES),('out',OUTPUT_BYTES)]]
    c=b.guard(b.all(*size_tests),2,c)
    checks=[b.cmp('eq',b.load(c['g'],b.const(8*i)),b.const(value,'u64'))
            for i,value in enumerate((RIDGE_MAGIC,1,N,RHS,8,0,0,0))]
    c=b.guard(b.all(*checks),1,c)
    loop=BASE+[('k','usize')]
    b.jump('finite_scan',arguments(c,BASE)+[b.const(0)])
    c=b.block('finite_scan',loop)
    b.branch(b.cmp('lt',c['k'],b.const(M_WORDS+G_WORDS)), 'finite_word',arguments(c,loop),
             'symmetry_row',arguments(c,BASE)+[b.const(0)])
    c=b.block('finite_word',loop)
    c=b.guard(finite(b,b.load(c['g'],offset(b,c['k'],RIDGE_HEADER,8))),3,c)
    b.jump('finite_scan',arguments(c,BASE)+[b.add(c['k'],b.const(1))])
    row=BASE+[('i','usize')];pair=row+[('j','usize')]
    c=b.block('symmetry_row',row)
    b.branch(b.cmp('lt',c['i'],b.const(N)), 'symmetry_col',arguments(c,row)+[b.const(0)],
             'initialize',arguments(c,BASE))
    c=b.block('symmetry_col',pair)
    b.branch(b.cmp('lt',c['j'],c['i']), 'symmetry_pair',arguments(c,pair),
             'symmetry_row',arguments(c,BASE)+[b.add(c['i'],b.const(1))])
    c=b.block('symmetry_pair',pair)
    left=b.load(c['g'],matrix_at(b,c['i'],c['j'],RIDGE_HEADER))
    right=b.load(c['g'],matrix_at(b,c['j'],c['i'],RIDGE_HEADER))
    same=b.any(b.cmp('eq',left,right),b.all(b.cmp('eq',band(b,left,MAGNITUDE),b.const(0,'u64')),
                                            b.cmp('eq',band(b,right,MAGNITUDE),b.const(0,'u64'))))
    c=b.guard(same,4,c)
    b.jump('symmetry_col',arguments(c,row)+[b.add(c['j'],b.const(1))])
    c=b.block('initialize',BASE)
    b.op('buffer.fill',[c['w'],b.const(0,'u8')])
    b.jump('factor_col',arguments(c,BASE)+[b.const(0)])


def emit_factor(b):
    column=BASE+[('j','usize')];cell=column+[('i','usize')]
    c=b.block('factor_col',column)
    b.branch(b.cmp('lt',c['j'],b.const(N)), 'factor_row',arguments(c,column)+[c['j']],
             'forward_row',arguments(c,BASE)+[b.const(0)])
    c=b.block('factor_row',cell)
    b.branch(b.cmp('lt',c['i'],b.const(N)), 'factor_cell',arguments(c,cell),
             'factor_col',arguments(c,BASE)+[b.add(c['j'],b.const(1))])
    c=b.block('factor_cell',cell)
    original=b.load(c['g'],matrix_at(b,c['i'],c['j'],RIDGE_HEADER))
    c['v']=read_call(b,'ldlt_numerator',c['w'],[c['i'],c['j'],original])
    c=b.guard(finite(b,c['v']),6,c)
    full=cell+[('v','u64')]
    b.branch(b.cmp('eq',c['i'],c['j']), 'pivot',arguments(c,full),'lower',arguments(c,full))
    c=b.block('pivot',full)
    c=b.guard(b.all(b.cmp('eq',band(b,c['v'],SIGN),b.const(0,'u64')),
                   b.cmp('gt',c['v'],b.const(0,'u64'))),5,c)
    b.jump('factor_store',arguments(c,full))
    c=b.block('lower',full)
    store(b,c['w'],b.const(WORK_TEMP),c['v'])
    c['v']=read_call(b,DIV_HELPER,c['w'],[b.const(WORK_TEMP),matrix_at(b,c['j'],c['j'])])
    c=b.guard(finite(b,c['v']),6,c)
    b.jump('factor_store',arguments(c,full))
    c=b.block('factor_store',full)
    store(b,c['w'],matrix_at(b,c['i'],c['j']),c['v'])
    b.jump('factor_row',arguments(c,column)+[b.add(c['i'],b.const(1))])


def emit_solve_phase(b,phase,next_phase):
    row=BASE+[('step','usize')];cell=row+[('r','usize')]
    c=b.block(phase+'_row',row)
    next_args=arguments(c,BASE)+([b.const(0)] if next_phase!='publish' else [])
    b.branch(b.cmp('lt',c['step'],b.const(N)),phase+'_col',arguments(c,row)+[b.const(0)],next_phase,next_args)
    c=b.block(phase+'_col',cell)
    b.branch(b.cmp('lt',c['r'],b.const(RHS)),phase+'_cell',arguments(c,cell),
             phase+'_row',arguments(c,BASE)+[b.add(c['step'],b.const(1))])
    c=b.block(phase+'_cell',cell)
    i=sub(b,b.const(N-1),c['step']) if phase=='backward' else c['step']
    at=rhs_at(b,i,c['r'])
    if phase=='diagonal':
        answer=read_call(b,DIV_HELPER,c['w'],[at,matrix_at(b,i,i)])
    else:
        initial=b.load(c['g'],rhs_at(b,i,c['r'],RIDGE_HEADER+WORK_Y_BASE)) if phase=='forward' else b.load(c['w'],at)
        answer=read_call(b,'triangular_numerator',c['w'],[i,c['r'],b.const(phase=='backward','bool'),initial])
    # Both values must survive the guard's new SSA block parameters.
    c['answer']=answer;c['at']=at
    c=b.guard(finite(b,c['answer']),6,c)
    store(b,c['w'],c['at'],c['answer'])
    b.jump(phase+'_col',arguments(c,row)+[b.add(c['r'],b.const(1))])


def emit_publish(b):
    c=b.block('publish',BASE)
    for i,value in enumerate((RIDGE_OUT_MAGIC,1,N,RHS,8,0,0,0)):
        store(b,c['out'],b.const(8*i),b.const(value,'u64'))
    loop=BASE+[('k','usize')];b.jump('copy_solution',arguments(c,BASE)+[b.const(0)])
    c=b.block('copy_solution',loop)
    b.branch(b.cmp('lt',c['k'],b.const(G_WORDS)), 'copy_word',arguments(c,loop),'success',[c['out']])
    c=b.block('copy_word',loop)
    store(b,c['out'],offset(b,c['k'],RIDGE_HEADER,8),b.load(c['w'],offset(b,c['k'],WORK_Y_BASE,8)))
    b.jump('copy_solution',arguments(c,BASE)+[b.add(c['k'],b.const(1))])
    c=b.block('success',[('out','mutbuf')]);store(b,c['out'],b.const(40),b.const(1,'u64'))
    b.ret(b.const(0,'u32'));b.end()


def source_text():
    from hia_builder import Builder
    b=Builder();b.lines[0]='hia-asm.v1 '+PROFILE+' ridge33_ldlt_v1'
    emit_division_helper(b);emit_numerators(b);emit_validation(b);emit_factor(b)
    emit_solve_phase(b,'forward','diagonal_row');emit_solve_phase(b,'diagonal','backward_row')
    emit_solve_phase(b,'backward','publish');emit_publish(b)
    return '\n'.join(b.lines)+'\n'
