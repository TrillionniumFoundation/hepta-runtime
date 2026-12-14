#!/usr/bin/env python3
"""One-time ROG registration of the independently verified Mac public receipt.

The reviewer must obtain expected_sha256 from the Mac enrollment result over
the verified control channel. This tool cannot establish Mac provenance from
an arbitrary public key by itself, and can never replace an existing anchor.
No private key or provider API is an input.
"""
from __future__ import annotations
import argparse
from pathlib import Path
from adoption_controller import Layout
from adoption_security import read_private, load_authority, create_private, mkdir_private, sha, canonical, failure
from kaggle_transport import AdapterError


def register(public_file, expected_sha256, *, _layout=None):
    layout=_layout or Layout.production()
    body=read_private(Path(public_file),limit=16384)
    if sha(body)!=expected_sha256:failure("ADOPTION_PUBLIC_AUTHORITY_TRANSFER_MISMATCH")
    authority=load_authority(Path(public_file))
    mkdir_private(layout.authority_root)
    # O_EXCL means even byte-identical replacement needs a separate explicit
    # recovery procedure; a regular task cannot rotate this trust anchor.
    create_private(layout.authority_file,body)
    mkdir_private(layout.grants)
    mkdir_private(layout.admissions)
    return {"schema":"hepta-kaggle-adoption-authority-registration-v1",
            "authority_file":str(layout.authority_file),"authority_sha256":sha(body),
            "controller_id":authority.controller_id,"public_key_sha256":authority.public_key_sha256,
            "private_key_received":False,"cloud_mutation_performed":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-file",type=Path,required=True)
    parser.add_argument("--sha256",required=True)
    args=parser.parse_args(argv)
    try:
        result=register(args.public_file,args.sha256)
        print(canonical({"ok":True,"result":result}).decode());return 0
    except AdapterError as exc:
        print(canonical({"ok":False,"error":exc.as_dict()}).decode());return 1


if __name__=="__main__":raise SystemExit(main())
