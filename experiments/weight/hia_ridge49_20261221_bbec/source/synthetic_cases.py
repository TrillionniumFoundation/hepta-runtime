"""Predeclared H49 mask/weight examples. These are not the 177-world data."""
import struct
import numpy as np
from layout import N,RHS,WORK_BYTES,OUTPUT_BYTES
from native_harness import need,sha
from problem_io import pack,endpoint


def masked_cases():
    rng=np.random.default_rng(2026122149)
    phi=np.column_stack((np.tanh(rng.normal(size=(128,48))),np.ones(128)))
    row=np.arange(128);group=row//16
    masks=[np.ones(128,dtype=bool),row%3!=0,row%5<2]
    parent=rng.normal(0,0.125,size=(3,49)).astype(np.float32)
    raw=np.tanh(rng.normal(size=128))
    aligned=0.75*raw+0.125*np.sin(row.astype(np.float64))
    fixtures=[];metadata=[]
    for action,mask in enumerate(masks,1):
        weights=np.zeros(128)
        for k in range(8):
            selected=mask&(group==k);need(selected.any(),'Every synthetic world/law group represented')
            weights[selected]=1.0/(8*int(selected.sum()))
        # This declared synthetic construction copies the lower Gram triangle.
        # It mirrors an exact symmetric input contract, not an actual-data repair.
        weighted=phi*np.sqrt(weights[:,None])
        gram=weighted.T@weighted
        lower=np.tril(gram)
        m=lower+np.tril(gram,-1).T+0.001*np.eye(N)
        need(np.array_equal(m,m.T),'Synthetic symmetric Gram')
        provenance={'action':action,'rows':128,'legal_rows':int(mask.sum()),
                    'weight_sum':float(weights.sum()),'world_law_groups':8,
                    'group_weight_sums':[float(weights[group==k].sum()) for k in range(8)],
                    'mask_sha256':sha(mask.tobytes()),'weight_sha256':sha(weights.tobytes()),
                    'lambda':0.001,'gram_rule':'lower((sqrt(w)*Phi).T@(sqrt(w)*Phi)) mirrored exactly',
                    'native_receives_masks':False,'native_receives_only_fixed_M_G':True}
        metadata.append(provenance)
        for target,y in [('raw',raw),('aligned',aligned)]:
            g=(phi.T@(weights*(y-phi@parent[action-1].astype(np.float64))))[:,None]
            factor=np.linalg.cholesky(m)
            delta=np.linalg.solve(factor.T,np.linalg.solve(factor,g))
            data={'m':m,'g':g,'parent_f32':parent[action-1].copy(),
                  'numpy_delta_f64':delta,'numpy_endpoint_f32':endpoint(parent[action-1],delta,1),
                  'eta_f64':np.array(1.0,dtype=np.float64)}
            fixtures.append({'name':target+'_action'+str(action),'wire':pack(m,g),
                'work_bytes':WORK_BYTES,'out_bytes':OUTPUT_BYTES,'status':0,
                'target':target,'action':action,'data':data})
    return fixtures,{'scope':'Synthetic 4 worlds times 2 laws times 16 rows',
            'hidden_feature_width':48,'bias_last':True,'phi_sha256':sha(phi.tobytes()),
            'actions':metadata},parent


def cases():
    result,metadata,parent=masked_cases();rng=np.random.default_rng(202612214901)
    def add(name,m,g,status=0):
        result.append({'name':name,'wire':pack(m,g),'work_bytes':WORK_BYTES,
                       'out_bytes':OUTPUT_BYTES,'status':status})
    eye=np.eye(N,dtype=np.float64);g=rng.normal(size=(N,RHS))
    add('identity49',eye,g)
    h=rng.integers(-2,3,size=(32,3)).astype(np.float64)@rng.integers(-2,3,size=(3,N)).astype(np.float64)
    add('rank3_legal_features_plus_ridge',h.T@h/32+0.001*eye,g)
    add('empty_legal_mask_ridge_only',0.001*eye,np.zeros((N,RHS)))
    add('wide_dyadic_diagonal49',np.diag(np.exp2(np.arange(N)%33-16)),g)
    signed=eye.copy();signed[-1,0]=-0.0
    add('opposite_signed_zero_symmetry',signed,g)
    m=eye.copy();m[-1,-1]=0;add('last_zero_pivot49',m,g,5)
    m=eye.copy();m[-1,-1]=-1;add('last_negative_pivot49',m,g,5)
    m=eye.copy();m[-1,0]=0.01;add('late_asymmetric_triangle',m,g,4)
    m=eye.copy();m[-1,-1]=np.inf;add('last_matrix_infinite',m,g,3)
    badg=g.copy();badg[-1,0]=np.nan;add('last_rhs_nan',eye,badg,3)
    m=eye.copy();m[0,0]=np.nextafter(0.0,1.0);m[0,1]=m[1,0]=np.finfo(float).max
    add('factor_division_overflow',m,g,6)
    base=result[6]
    for name,at,new in [('reject_old_dimension33',16,33),('reject_old_rhs7',24,7),
                        ('reject_reserved',56,1)]:
        raw=bytearray(base['wire']);struct.pack_into('<Q',raw,at,new)
        result.append(dict(base,name=name,wire=bytes(raw),status=1))
    result.extend([dict(base,name='short_input',wire=base['wire'][:-1],status=2),
        dict(base,name='extra_input',wire=base['wire']+b'\0',status=2),
        dict(base,name='short_workspace',work_bytes=WORK_BYTES-1,status=2),
        dict(base,name='extra_workspace',work_bytes=WORK_BYTES+1,status=2),
        dict(base,name='short_output',out_bytes=OUTPUT_BYTES-1,status=2),
        dict(base,name='extra_output',out_bytes=OUTPUT_BYTES+1,status=2)])
    return result,metadata,parent
