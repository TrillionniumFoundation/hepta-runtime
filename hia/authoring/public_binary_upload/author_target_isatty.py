#!/usr/bin/env python3
"""Bind fixed Linux termios2 effects to the actual GCC 3.14.4 target profile."""
import argparse,hashlib,json
from pathlib import Path


def pin(data):return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())


def main():
    p=argparse.ArgumentParser()
    for name in ('body','body-proof','metadata','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    inputs={'binary_upload_body_callable.S':(a.body,json.loads(a.body_proof.read_bytes())['assembly']['source']),
            'binary_upload_meta_callable.S':(a.metadata,dict(bytes=30988,sha256='ea47beee81be80fcb7466fa826fd6de55862d5b9f570314f182242393426cab9'))}
    proof=dict(schema='hepta.runtime.upload-gcc3144-isatty.author.v1',target_profile='Linux x86_64 CPython 3.14.4 GCC / glibc 2.43',
               effect_request=0x802c542a,old_effect_request=0x5401,request_selected_by_caller=False,
               runtime_libc_required=False,whole_original_inverses=True,executed=False,public_route=False,files={})
    for name,(path,expected) in inputs.items():
        raw=path.read_bytes();assert pin(raw)==expected,(path,pin(raw),expected)
        before=b'    mov esi, 0x5401\n';after=b'    mov esi, 0x802c542a\n'
        assert raw.count(before)==1
        current=raw.replace(before,after);assert current.replace(after,before)==raw
        (a.output/name).write_bytes(current)
        proof['files'][name]=dict(input={'path':str(path.resolve()),**pin(raw)},output=pin(current),
            before=before.decode(),after=after.decode(),whole_original_inverse=True)
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    (a.output/'author.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps(proof['files'],sort_keys=True))


if __name__=='__main__':main()
