"""Detached, finite discovery projection. Not a registered or executable tool."""
from pathlib import Path
import ctypes,hashlib,json,os
MASK=(1<<64)-1
class Projection:
    def __init__(self,manifest,protocol,query):
        raw=Path(manifest).read_bytes()
        self.protocol=json.loads(Path(protocol).read_bytes())
        if hashlib.sha256(raw).hexdigest()!=self.protocol['manifest_sha256']:
            raise ValueError('catalogue bytes do not match this native profile selector')
        self.profiles=json.loads(raw)['profiles']
        self.native_query=query
    def query(self,purpose,target,scope,requires=None,limits=None):
        req=[] if requires is None else requires
        lim={} if limits is None else limits
        d=self.protocol
        if (type(purpose) is not str or type(target) is not str or type(scope) is not str or
            type(req) is not list or any(type(x) is not str for x in req) or len(req)!=len(set(req)) or
            type(lim) is not dict or any(type(v) is not int or v<=0 for v in lim.values())):return None
        if target not in d['targets'] or purpose not in d['purposes'] or scope not in d['scopes']:return None
        if not set(req)<=set(d['tokens']) or not set(lim)<={name for name,_,_ in d['packed_limits']}:return None
        meta=(d['targets'].index(target)+1)|((d['purposes'].index(purpose)+1)<<8)|((d['scopes'].index(scope)+1)<<16)
        caps=sum(1<<d['tokens'].index(x) for x in req)
        # Native max representable field exceeds each actual profile limit. Saturation
        # preserves an empty match for an oversized request rather than wrapping it.
        packed=sum(min(lim.get(n,0),(1<<w)-1)<<s for n,s,w in d['packed_limits'])
        mask=self.native_query(meta,caps&MASK,caps>>64,packed)
        if mask==MASK:return None
        if mask>>len(self.profiles):raise ValueError('unexpected finite selector mask')
        return {'status':'FINITE_SOURCE_CANDIDATES_ONLY','profiles':[p for i,p in enumerate(self.profiles) if mask&(1<<i)],'default_selection':None,'not_execution_authority':True,'registered_or_installed':False}
