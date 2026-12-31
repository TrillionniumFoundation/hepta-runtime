# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional SDK link check. No signing, deployment or application execution."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf.check import TARGETS, inspect_leaf, need
from experiments.hia_u8_leaf.verify import fixtures


def link(out):
    root = HERE.parent/"hia_u8_apple"
    native = root/"native.py"
    caller = root/"caller.c"
    need(sys.platform == "darwin", "Apple host")
    need(sha256(native.read_bytes()).hexdigest() == "15230176d9e5ae0c7c3c971fa8925694df69469a85d432c65073403fbcf39c61", "link audit")
    need(sha256(caller.read_bytes()).hexdigest() == "1d72509d30dad8b843f2177c76d59065b88b452ce6e7da720338bdbfda236824", "caller")
    helpers = runpy.run_path(str(native))
    invoke, verify = helpers["invoke"], helpers["verify"]
    _, fresh = fixtures()
    os.umask(0o077)
    out.mkdir(mode=0o700)
    sdk = invoke(out, "/usr/bin/xcrun", "--no-cache", "--sdk", "iphoneos",
                 "--show-sdk-path").decode().strip()
    target = TARGETS[2]
    cc = ["/usr/bin/clang", "-target", target, "-isysroot", sdk]
    invoke(out, *cc, "-Os", "-std=c11", "-c", str(caller), "-o", "caller.o")
    results = {}
    for name, entry in fresh.items():
        obj = b64decode(entry["objects"][target], validate=True)
        info = inspect_leaf(target, obj, entry["proposal"])
        body = obj[320:320+info["text_bytes"]]
        prior = b64decode(entry["objects"][TARGETS[1]], validate=True)
        need(prior[320:320+len(body)] == body, "macOS/iOS leaf text")
        folder = out/name
        folder.mkdir(mode=0o700)
        with (folder/"calc.o").open("xb") as f:
            f.write(obj)
        exe = folder/"trial"
        invoke(out, *cc, "caller.o", str(folder/"calc.o"), "-o", str(exe))
        results[name] = verify(out, exe, body, platform=2, minimum=16)
    print(json.dumps(dict(target=target, sdk=Path(sdk).name, executed=False, linked=results),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("ios.py NEW_DIRECTORY")
    link(Path(sys.argv[1]).resolve())
