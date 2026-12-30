# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the fixed arithmetic assembler on Apple Silicon. Ad hoc signing only."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys

SOURCE = "d3305ce40826059be99dd0d04f71fa4b39ac72f78483126294c641bee5ca4b49"
MAKER = "0d9651d25dd708e83332258259d49f26db650a33fa2145ed160863efb86535fb"
EXPECTED = "557920c54b56898af51fbd12bdcbc35b1ef468230398984c07970c12fb1bc012"
SIGNED = "842070ee94a88929a8618d8fdec16b25b8996fcd686ac46dfdd1baaadbdf0602"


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
    subprocess.run(["/usr/bin/codesign","--sign","-","--identifier","foundation.hepta.hia-shift",dest],
                   check=True,timeout=20)
    verify(dest,SIGNED)
    print(SIGNED)


if __name__=="__main__":
    os.umask(0o077)
    build(Path(sys.argv[1]),Path(sys.argv[2]).resolve(strict=True),Path(sys.argv[3]).absolute())
