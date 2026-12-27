"""Local fixture with the published dimensions and counts but no checkpoint bytes."""
from pathlib import Path
from unittest.mock import patch
from collections import Counter
import struct,zipfile,tempfile,hashlib
import tiles,execute
from release import HERE,H,W,COUNTS,PATCH
from tiles import Ref


def arrayfile(dtype,n,bytes_):
    head=repr(dict(shape=(n,),descr=dtype,fortran_order=False)).encode()+b'\n'
    return b'\x93NUMPY\x01\x00'+struct.pack('<H',len(head))+head+bytes_


def exercise():
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        root=Path(tmp)
        (root/'edit').mkdir()
        cols=[12+53*j for j in range(64)]
        before=[];after=[]
        with zipfile.ZipFile(root/PATCH,'x',zipfile.ZIP_DEFLATED) as archive:
            for j,k in enumerate((15,19)):
                start=hashlib.sha256()
                changed=hashlib.sha256()
                idx=bytearray();target=bytearray()
                with (root/f'span-{k}').open('xb') as f:
                    for row in range(H):
                        data=bytearray(struct.pack('<H',0x3f80)*(W))
                        f.write(data);start.update(data)
                        for i,c in enumerate(cols):
                            if (not i and row<(276 if j==0 else 544)) or (j==1 and row==1023):
                                continue
                            idx.extend(struct.pack('<i',row*W+c))
                            word=0x3f30+i
                            target.extend(struct.pack('<H',word))
                            struct.pack_into('<H',data,c*2,word)
                        changed.update(data)
                assert len(idx)==COUNTS[j]*4 and len(target)==COUNTS[j]*2
                before.append(start.hexdigest());after.append(changed.hexdigest())
                archive.writestr(f't{j}_idx.npy',arrayfile('<i4',COUNTS[j],idx))
                archive.writestr(f't{j}_val.npy',arrayfile('<u2',COUNTS[j],target))
        with patch.multiple(tiles,BEFORE=before,AFTER=after),patch.multiple(execute,BEFORE=before,AFTER=after):
            result=[]
            for j in range(2):
                f=execute.forward(Ref,root,root,j,cols,Counter(),False)
                b=execute.backward(Ref,root,j,cols)
                assert f['summary']==b['summary']
                result.append(f['summary'])
        return result


if __name__=='__main__':
    print([(r['words'],r['columns'],r['rows']) for r in exercise()])
