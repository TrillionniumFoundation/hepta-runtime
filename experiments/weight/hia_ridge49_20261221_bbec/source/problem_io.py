"""Fixed 49-coordinate, one-RHS interface; no training or quality evaluation."""
import io
import struct
import zipfile
import numpy as np
from layout import N,RHS,RIDGE_MAGIC,RIDGE_HEADER,M_WORDS,G_WORDS
from native_harness import need,sha

CASE_KEYS={'m','g','parent_f32','numpy_delta_f64','numpy_endpoint_f32','eta_f64'}
Q_KEYS={'parent_q147_f32','raw_endpoint_q147_f32','aligned_endpoint_q147_f32'}
BACKWARD_LIMIT=5e-13
RELATIVE_LIMIT=2e-9


def pack(m,g):
    need(m.shape==(N,N) and g.shape==(N,RHS),'Fixed matrix shapes')
    return (struct.pack('<8Q',RIDGE_MAGIC,1,N,RHS,8,0,0,0)
            +np.asarray(m,dtype='<f8').tobytes()+np.asarray(g,dtype='<f8').tobytes())


def encoded(arrays):
    stream=io.BytesIO();np.savez_compressed(stream,**arrays);return stream.getvalue()


def archive(blob,keys):
    need(len(blob)<=131072,'NPZ compressed size bound')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        members=z.infolist()
        need(len(members)==len(keys) and {v.filename for v in members}=={k+'.npy' for k in keys},'NPZ exact members')
        need(all(v.file_size<=32768 and not v.is_dir() for v in members),'NPZ member size bound')
        need(sum(v.file_size for v in members)<=65536,'NPZ expanded size bound')
    with np.load(io.BytesIO(blob),allow_pickle=False) as source:
        need(set(source.files)==keys,'NPZ exact keys')
        return {k:source[k].copy() for k in sorted(keys)}


def check_array(a,dtype,shape,name):
    need(a.dtype==np.dtype(dtype) and a.shape==shape,name+' dtype/shape')
    need(np.isfinite(a).all(),name+' finite')


def endpoint(parent,direction,eta):
    need(parent.shape==(N,) and direction.shape==(N,1),'Endpoint fixed shapes')
    result=(parent.astype(np.float64)+float(eta)*direction[:,0]).astype(np.float32)
    need(np.isfinite(result).all(),'Finite stored F32 endpoint')
    return result


def bit_compare(a,b):
    need(a.dtype==b.dtype==np.float32 and a.shape==b.shape,'Equal F32 shape')
    changed=int(np.count_nonzero(a.view(np.uint32)!=b.view(np.uint32)))
    return {'bitwise_equal':changed==0,'changed_words':changed,
            'max_abs_difference':float(np.max(np.abs(a.astype(np.float64)-b.astype(np.float64)))),
            'left_payload_sha256':sha(a.tobytes()),'right_payload_sha256':sha(b.tobytes())}


def parse_case(blob):
    a=archive(blob,CASE_KEYS)
    for key,dtype,shape in [('m','<f8',(49,49)),('g','<f8',(49,1)),
            ('parent_f32','<f4',(49,)),('numpy_delta_f64','<f8',(49,1)),
            ('numpy_endpoint_f32','<f4',(49,)),('eta_f64','<f8',())]:
        check_array(a[key],dtype,shape,key)
    need(np.array_equal(a['m'],a['m'].T),'M exact numeric symmetry; signed zero equivalent')
    need(float(a['eta_f64'])==1.0,'Frozen eta is one')
    reconstructed=endpoint(a['parent_f32'],a['numpy_delta_f64'],a['eta_f64'])
    need(bit_compare(reconstructed,a['numpy_endpoint_f32'])['bitwise_equal'],'Saved NumPy endpoint exact reconstruction')
    return a


def parse_q147(blob):
    a=archive(blob,Q_KEYS)
    for key in Q_KEYS:check_array(a[key],'<f4',(3,49),key)
    return a


def numbers(m,g,native,saved_numpy):
    independently_solved=np.linalg.solve(m,g)
    residual=float(np.linalg.norm(m@native-g,ord=np.inf))
    scale=float(np.linalg.norm(m,ord=np.inf)*np.linalg.norm(native,ord=np.inf)+np.linalg.norm(g,ord=np.inf))
    backward=residual/max(scale,1e-300)
    relative=float(np.linalg.norm(native-saved_numpy,ord=np.inf))/max(float(np.linalg.norm(saved_numpy,ord=np.inf)),1e-300)
    independent_relative=float(np.linalg.norm(native-independently_solved,ord=np.inf))/max(float(np.linalg.norm(independently_solved,ord=np.inf)),1e-300)
    need(backward<=BACKWARD_LIMIT and relative<=RELATIVE_LIMIT and independent_relative<=RELATIVE_LIMIT,'Fixed numerical limits')
    # The constant term in ridge J is not required for comparing fixed directions.
    objective=lambda d:float(-np.sum(d*g)+0.5*np.sum(d*(m@d)))
    return {'condition_number_2':float(np.linalg.cond(m)),
            'residual_inf':residual,'scaled_backward_error_inf':backward,
            'saved_numpy_max_abs_difference':float(np.max(np.abs(native-saved_numpy))),
            'saved_numpy_relative_inf_difference':relative,
            'independent_numpy_relative_inf_difference':independent_relative,
            'independent_numpy_max_abs_difference':float(np.max(np.abs(native-independently_solved))),
            'fixed_quadratic_without_constant':{'native':objective(native),'saved_numpy':objective(saved_numpy),
                'independent_numpy':objective(independently_solved),
                'native_minus_saved_numpy':objective(native)-objective(saved_numpy)},
            'backward_error_limit':BACKWARD_LIMIT,'relative_solution_limit':RELATIVE_LIMIT,
            'native_direction_sha256':sha(native.tobytes()),
            'saved_numpy_direction_sha256':sha(saved_numpy.tobytes()),
            'independent_numpy_direction_sha256':sha(independently_solved.tobytes())}
