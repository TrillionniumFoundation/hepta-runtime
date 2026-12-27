"""Immutable byte snapshots. Original keys are never coerced or case-folded."""
import ctypes as C
from dataclasses import dataclass
from pathlib import Path
from struct import unpack_from
from threading import RLock
from lexical import Document,Spec
from emit import ROOT,NAME,MAX
from build import verify,require,sha

U=C.c_uint64
P=C.c_void_p


class Refused(ValueError):
    def __init__(self,status):
        self.abi=status>>32
        self.core=status&0xffffffff
        super().__init__('native refusal',self.abi,self.core)


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        folder=Path(folder).resolve()
        self.record=verify(folder)
        if expected_binary is not None:
            require(self.record['binary']==expected_binary,'binary pin')
        self.library=C.CDLL(str(folder/'order.so'))
        self._order=getattr(self.library,NAME)
        self._order.argtypes=[P,U]*5
        self._order.restype=U

    def _apply(self,body,observed,target,count):
        require(all(type(x) is bytes and len(x)<=MAX for x in (body,observed,target)),'buffers')
        n=len(body)
        work=C.create_string_buffer(5*count+1)
        result=C.create_string_buffer(n)
        rc=self._order(body,n,observed,len(observed),target,len(target),work,len(work),result,n)
        if rc:
            raise Refused(rc)
        plan=tuple(unpack_from('<'+str(count)+'I',work.raw))
        require(work.raw[4*count:]==bytes([1])*(count+1),'plan incomplete')
        return result.raw,plan

    def reorder(self,raw,keys,types=None,*,nested=None,source_sha256=None,goal_sha256=None):
        return self.prepare(raw,keys,types,nested=nested,source_sha256=source_sha256,
                            goal_sha256=goal_sha256).value

    def prepare(self,raw,keys,types=None,*,nested=None,source_sha256=None,goal_sha256=None):
        require(type(raw) is bytes,'input must be immutable')
        before=sha(raw)
        require(source_sha256 is None or before==source_sha256,'source pin')
        root=Spec(keys,types)
        require(nested is None or type(nested) is dict,'nested dictionary')
        schemas={():root}
        for path,sub in (nested or {}).items():
            require(type(path) is tuple and 0<len(path)<=48 and all(type(k) is str or
                    (type(k) is int and 0<=k<65536) for k in path),'path')
            require(type(sub) is Spec,'nested spec')
            schemas[path]=sub
        require(len(schemas)<=2048,'contract capacity')
        document=Document(raw)
        stage=bytearray(raw)
        trace=[]
        for path in sorted(schemas,key=len,reverse=True):
            node=document.objects.get(path)
            require(node is not None,'object path absent')
            part=bytes(stage[node.start:node.end])
            spec=schemas[path]
            out,plan=self._apply(part,node.observed(),spec.wire(),len(node.members))
            expected,order=node.reference(part,spec)
            require(plan==order and out==expected and len(out)==len(part),'native readback')
            trace.append((path,plan))
            stage[node.start:node.end]=out
        value=bytes(stage)
        final=Document(value)
        require(document.value==final.value,'semantic drift')
        for path,contract in schemas.items():
            obj=final.objects.get(path)
            require(obj is not None and tuple(f.name for f in obj.members)==contract.keys,'order')
        after=sha(value)
        require(goal_sha256 is None or goal_sha256==after,'exact target not restored')
        return Proposal(value,before,after,tuple(trace))


@dataclass(frozen=True)
class Proposal:
    value:bytes
    source:str
    output:str
    plans:tuple


@dataclass(frozen=True)
class Snapshot:
    version:int
    value:bytes


class Slot:
    """Single trusted process. Readers only see a full immutable version."""
    def __init__(self,engine,initial):
        require(type(initial) is bytes,'snapshot')
        self._native=engine
        self._lock=RLock()
        self._state=Snapshot(0,initial)
        self._undo=None

    def read(self):
        with self._lock:
            return self._state

    def apply(self,original,keys,types=None,*,nested=None,goal_sha256=None,
              accept=None,_fault=None):
        require(_fault in (None,'prepared','corrupt','swapped','undo'),'injection')
        with self._lock:
            require(original is self._state,'stale parent')
        proposal=self._native.prepare(original.value,keys,types,nested=nested,
                                      source_sha256=sha(original.value),goal_sha256=goal_sha256)
        if _fault=='prepared':
            raise InterruptedError('before swap')
        if accept is not None:
            require(accept(proposal.value) is True,'observer declined')
        with self._lock:
            require(original is self._state,'parent changed')
            old_undo=self._undo
            try:
                installed=proposal.value
                if _fault=='corrupt':
                    installed=installed[:-1]+bytes([installed[-1]^1])
                self._state=Snapshot(original.version+1,installed)
                if _fault=='swapped':
                    raise InterruptedError('after swap')
                require(sha(self._state.value)==proposal.output,'readback')
                self._undo=original.value
                if _fault=='undo':
                    raise InterruptedError('after undo record')
                return self._state
            except BaseException:
                self._state=original
                self._undo=old_undo
                raise

    def restore(self,current,*,_interrupt=False):
        with self._lock:
            require(current is self._state and self._undo is not None,'undo unavailable')
            original=self._undo
            try:
                self._state=Snapshot(current.version+1,original)
                if _interrupt:
                    raise InterruptedError('during restore')
                require(self._state.value==original,'restore readback')
                self._undo=None
                return self._state
            except BaseException:
                self._state=current
                self._undo=original
                raise
