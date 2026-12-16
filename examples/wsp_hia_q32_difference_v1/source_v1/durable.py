# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Small create-only evidence helper; no dispatch or scientific work."""
import hashlib
import json
import os
from pathlib import Path

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def write_new(path,raw):
    path=Path(path)
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    fd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return identity(raw)

def write_json(path,value):
    return write_new(path,(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode())

def verify_seal(root):
    root=Path(root)
    seal=json.loads((root/"SOURCE_SEAL.json").read_bytes())
    if seal["schema"]!="wsp-hia-q32-difference-source-seal-v1":
        raise ValueError("source seal schema")
    for name,pin in seal["files"].items():
        path=root/name
        if path.is_symlink() or identity(path.read_bytes())!=pin:
            raise ValueError("sealed source differs: "+name)
    return identity((root/"SOURCE_SEAL.json").read_bytes())
