# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cross-link the same 41 fixed programs with the local iPhoneOS SDK. Never run them."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent


def link(out):
    os.umask(0o077)
    file = HERE/"native.py"
    if sys.platform != "darwin" or sha256(file.read_bytes()).hexdigest() != "15230176d9e5ae0c7c3c971fa8925694df69469a85d432c65073403fbcf39c61":
        raise ValueError("expected Apple toolchain and pinned native.py")
    helpers = runpy.run_path(str(file))
    checked, invoke, need = (helpers[x] for x in ("checked", "invoke", "need"))
    cases = helpers["fixtures"]()
    from experiments.hia_u8_apple.check import compare_apple
    objects = json.loads(checked(HERE/"ios.json", "fc2264c54c12eba842a215edf0e04f52ee2f09301229d6db5b19e3893f8cf8e5"))
    linux = json.loads(checked(helpers["BASE"]/"fixtures.json", "6f10a7f2a9be62cda990ea570201937dcc0ee09292dd043e66cade3323f6530b"))
    caller = HERE/"caller.c"
    checked(caller, "1d72509d30dad8b843f2177c76d59065b88b452ce6e7da720338bdbfda236824")
    out.mkdir(mode=0o700)
    xcrun = ["/usr/bin/xcrun", "--no-cache", "--sdk", "iphoneos"]
    sdk = Path(invoke(out, *xcrun, "--show-sdk-path").decode().strip()).resolve(strict=True)
    need((sdk/"usr/lib/libSystem.tbd").is_file(), "local iPhoneOS SDK required")
    cc = ["/usr/bin/clang", "-target", "arm64-apple-ios16.0", "-isysroot", str(sdk)]
    invoke(out, *cc, "-Os", "-std=c11", "-c", str(caller), "-o", "caller.o")
    result = {"target": "arm64-apple-ios16.0", "sdk": sdk.name, "executed": False,
              "caller": sha256((out/"caller.o").read_bytes()).hexdigest(), "cases": {}}
    for name, (_, body, answer) in cases.items():
        obj = b64decode(objects[name], validate=True)
        info = compare_apple(result["target"], obj, b64decode(linux[name]["object"], validate=True))
        need(info["values"] == answer and obj[320:320+info["apple_text_bytes"]] == body, name)
        directory = out/name
        directory.mkdir(mode=0o700)
        path = directory/"calc.o"
        with path.open("xb") as f:
            f.write(obj)
        exe = directory/"trial"
        invoke(out, *cc, "caller.o", str(path), "-o", str(exe))
        result["cases"][name] = helpers["verify"](out, exe, body, platform=2, minimum=16)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("link_ios.py NEW_DIR")
    link(Path(sys.argv[1]).resolve())
