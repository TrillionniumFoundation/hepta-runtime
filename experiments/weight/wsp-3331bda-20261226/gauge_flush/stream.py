"""Reuse an already validated static contract. The caller binds the fixed graph."""
from flush import C,I,MAX,Refused,domain,freeze,words,need


class Prepared:
    __slots__=('_engine','_proof','_width','_env')

    def __init__(self,g,layers,bounds,*,independent=False):
        proof=g.certify(layers,bounds,independent=independent)
        policy=domain(proof.graph.inputs)
        self._engine=g
        self._proof=proof
        self._width=len(policy)
        self._env=(I*self._width)(*policy)

    @property
    def proof(self):
        return self._proof

    def check(self,x):
        if type(x) is bytes:
            data=x
        else:
            view=memoryview(x)
            if view.ndim==2:
                need(view.shape[1]==self._width,'columns')
            data=freeze(x)
        n=len(data)//4
        need(1<=n<=MAX and len(data)%(4*self._width)==0,'count')
        calls=I(0)
        api=self._engine
        code=api.inspect(C.byref(api.api),words(data),n,self._env,self._width,1,2,C.byref(calls))
        if code:
            raise Refused(code)
        need(0<calls.value<=n,'unverified coverage')
        return calls.value
