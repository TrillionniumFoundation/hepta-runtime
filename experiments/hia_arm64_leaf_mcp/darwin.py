# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the fixed arithmetic assembler on Apple Silicon. Ad hoc signing only."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys

SOURCE = "8335876c722482106cc1ae7b41e8350c871e3ad478c0fd684422146d3b60db8d"
MAKER = "0d9651d25dd708e83332258259d49f26db650a33fa2145ed160863efb86535fb"
EXPECTED = "c34b4beb84856bb1d0c32e2092c571a7e7895332bee8f3b578e95350bd738e5c"
SIGNED = "917bdac80c6d475a3f702752896d5e32a3f824ccd4d2916db95711b76694b8b0"


def check(data,stamp):
    if sha256(data).hexdigest()!=stamp:
        raise ValueError("digest")
    return data


def verify(path,key):
    check(path.read_bytes(),key)
    subprocess.run(["/usr/bin/codesign","--verify","--strict",path],check=True,timeout=20)


def build(src,maker,dest):
    verify(maker,MAKER)
    code = check(src.read_bytes(),SOURCE)
    raw = subprocess.check_output([maker],input=b"arm64-apple-macos13.cli\n"+code,timeout=30)
    check(raw,EXPECTED)
    with dest.open("xb") as out:
        out.write(raw)
    dest.chmod(0o700)
    subprocess.run(["/usr/bin/codesign","--sign","-","--identifier","foundation.hepta.hia-leaf",dest],
                   check=True,timeout=20)
    verify(dest,SIGNED)
    print(SIGNED)


if __name__=="__main__":
    os.umask(0o077)
    build(Path(sys.argv[1]),Path(sys.argv[2]).resolve(strict=True),Path(sys.argv[3]).absolute())
