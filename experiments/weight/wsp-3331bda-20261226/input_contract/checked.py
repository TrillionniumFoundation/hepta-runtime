"""Same application interface, with the raw key and value validators enabled."""
from contract import Engine,Spec,Slot,Document,Refused,P,U,C,ROOT,Path,require
from strict_build import verify,NAME


class StrictEngine(Engine):
    def __init__(self,folder=ROOT,*,expected_binary=None):
        folder=Path(folder).resolve()
        self.record=verify(folder)
        if expected_binary is not None:
            require(self.record['binary']==expected_binary,'binary pin')
        self.library=C.CDLL(str(folder/'strict.so'))
        self._order=getattr(self.library,NAME)
        self._order.argtypes=[P,U]*5
        self._order.restype=U
