"""Use only the public E6 archive and the pins in the companion study."""
import sys,struct,hashlib,json
from pathlib import Path
def prepare(study,dst):
    sys.path.insert(0,str(Path(study)/'neuron_evidence'))
    import streaming as m, worlds, numpy as np
    net=m.ACTOR.network
    probs=worlds.sample(2406872213,96,'causal')
    w=np.c_[net['w2'][:3],net['b2'][:3]].astype('<f4')
    assert w.shape==(3,49)
    inputs=[]
    ref=[]
    for p in probs:
        state=m.CTX.initial(p)
        mass,bank,pub=m.ACTOR.represent(p,state)
        h=np.tanh(net['w1']@np.r_[pub,mass,bank]+net['b1'])
        inputs.append(np.r_[h,1.])
        ref.append(m.ACTOR.predict(p,state)['q'][1:4])
    h=np.asarray(inputs,dtype='<f4')
    y=np.asarray(ref,dtype='<f8')
    buf=w.tobytes()+h.tobytes()+y.tobytes()
    Path(dst).write_bytes(buf)
    print(len(buf),hashlib.sha256(buf).hexdigest())
if __name__=='__main__':
    prepare(*sys.argv[1:])
