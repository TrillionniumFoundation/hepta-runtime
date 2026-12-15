"""Explicit bridge to the already qualified WSP18 binary64 native patch image."""
import ctypes
import json
from pathlib import Path
from api import sha

QUALIFIED_IMAGE = "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"

class Wsp18PatchBackend:
    def __init__(self,target,expected_build_receipt_sha256):
        target=Path(target).resolve(strict=True)
        receipt_raw=(target/"build.json").read_bytes()
        if sha(receipt_raw)!=expected_build_receipt_sha256:
            raise ValueError("patch build receipt identity differs")
        receipt=json.loads(receipt_raw)
        image=target/"word_patch.so"
        if sha(image.read_bytes())!=QUALIFIED_IMAGE or receipt["build"]["artifact_sha256"]!=QUALIFIED_IMAGE:
            raise ValueError("patch image differs from existing qualified WSP18")
        if not receipt["build"]["claims"]["direct_machine_code"] or receipt["build"]["claims"]["fallback_used"]:
            raise ValueError("direct native patch required")
        self.receipt_sha256=sha(receipt_raw)
        self.image_sha256=QUALIFIED_IMAGE
        self.library=ctypes.CDLL(str(image))
        self.fn=getattr(self.library,receipt["entry"])
        self.fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
        self.fn.restype=ctypes.c_uint64
        self.attempted_calls=0
        self.transcripts=[]

    def apply(self,base,patch):
        if (not isinstance(base,bytes) or len(base)!=1568
                or not isinstance(patch,bytes) or len(patch)>196*24 or len(patch)%24):
            raise ValueError("bounded fit53 payload and patch required")
        a=ctypes.create_string_buffer(base,len(base))
        b=ctypes.create_string_buffer(patch,max(1,len(patch)))
        out=ctypes.create_string_buffer(b"\xa5"*len(base),len(base))
        before=(a.raw,b.raw,out.raw)
        self.attempted_calls+=1
        status=int(self.fn(a,len(base),b,len(patch),out,len(base)))
        raw=out.raw
        self.transcripts.append({"call":self.attempted_calls,"base_sha256":sha(base),
            "patch_sha256":sha(patch),"output_sha256":sha(raw),"status":status,
            "read_only_inputs_unchanged":(a.raw,b.raw)==before[:2],
            "refusal_output_unchanged":raw==before[2] if status!=len(base) else None})
        if (a.raw,b.raw)!=before[:2]:
            raise ArithmeticError("patch modified a read-only input")
        if status!=len(base):
            if raw!=before[2]:
                raise ArithmeticError("patch refusal partially wrote output")
            raise ValueError("patch refused: "+hex(status))
        return raw
