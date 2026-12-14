#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the actual native helper to the unchanged actual subprocess helper."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import time

Q=lambda *values:struct.pack("<"+"Q"*len(values),*values)
SHA=lambda data:hashlib.sha256(data).hexdigest()


def wire(names):
    return b"SVCRQ001"+Q(len(names))+b"".join(Q(len(n.encode()))+n.encode() for n in names)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("helper","original","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    a.helper=a.helper.resolve(strict=True)
    a.output=a.output.absolute()
    a.output.mkdir(parents=True,exist_ok=False)
    pins={"helper":SHA(a.helper.read_bytes()),"original":SHA(a.original.read_bytes())}
    rows=[]

    def compare(label,names,env=None):
        started=time.monotonic()
        original=subprocess.run([sys.executable,"-I","-S","-B",str(a.original)],
            input=json.dumps(dict(platform="linux",services=names)).encode(),capture_output=True,env=env,timeout=45)
        native=subprocess.run([str(a.helper)],input=wire(names),capture_output=True,env=env,timeout=45)
        row=dict(case=label,names=names,seconds=time.monotonic()-started,
                 original_return=original.returncode,native_return=native.returncode,
                 original_stdout_hex=original.stdout.hex(),original_stderr_hex=original.stderr.hex(),
                 native_stdout_hex=native.stdout.hex(),native_stderr_hex=native.stderr.hex())
        row["exact_value"]=original.returncode==native.returncode==0 and json.loads(original.stdout)==json.loads(native.stdout)
        row["exact_canonical"]=native.stdout==json.dumps(json.loads(original.stdout),ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
        rows.append(row)
        (a.output/(label+".json")).write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
        print(json.dumps({key:row[key] for key in ("case","seconds","original_return","native_return","exact_value","exact_canonical")}),flush=True)
        assert row["exact_value"] and row["exact_canonical"],label

    compare("real-missing",["hia-native-gap-748d-definitely-missing.service"])
    compare("real-systemctl",["dbus.service","systemd-journald.service"])
    cases={
        "dual-scope":b"printf 'LoadState=loaded\\nActiveState=active\\nDescription=HIA test\\n'; printf 'a\\r\\nb\\rc\\n' >&2\n",
        "nonzero-not-found":b"printf 'LoadState=not-found\\n'; printf 'manager failed\\n' >&2; exit 4\n",
        "invalid-utf8":b"printf '\\377'; exit 0\n",
        "signaled":b"kill -TERM $$\n",
        "timeout":b"exec /bin/sleep 10\n",
    }
    for label,body in cases.items():
        directory=a.output/label
        directory.mkdir()
        fixture=directory/"systemctl"
        fixture.write_bytes(b"#!/bin/sh\n"+body)
        fixture.chmod(0o700)
        env=dict(os.environ,PATH=str(directory))
        compare(label,["test@unit.service"],env)
        if label=="timeout":
            compare("budget",["one","two","three"],env)
    compare("missing-executable",["missing"],dict(os.environ,PATH="/hia-native-gap-no-such-directory"))
    for mode,label in ((1,"large-stdout"),(2,"large-stderr"),(3,"large-interleave")):
        directory=a.output/label
        directory.mkdir()
        source=""".intel_syntax noprefix
.global _start
.section .text
_start:
 mov r12d, 145
 lea rsi,[rip+prefix]
 mov edx,8
 mov edi,1
 call emit
again:
"""
        for fd in ((1,) if mode==1 else (2,) if mode==2 else (1,2)):
            source+=f" mov edi,{fd}\n lea rsi,[rip+data]\n mov edx,65536\n call emit\n"
        source+=""" dec r12
 jnz again
 mov edi,1
 lea rsi,[rip+tail]
 mov edx,tail_end-tail
 call emit
 xor edi,edi
 mov eax,60
 syscall
emit:
 mov eax,1
 syscall
 cmp rax,-4
 je emit
 test rax,rax
 jle failed
 add rsi,rax
 sub rdx,rax
 jnz emit
 ret
failed:
 mov edi,99
 mov eax,60
 syscall
.section .rodata
prefix: .ascii "Ignored="
data: .fill 65536,1,120
tail: .ascii "\\nLoadState=loaded\\nDescription=tail-after-eight-MiB\\n"
tail_end:
.section .note.GNU-stack,"",@progbits
"""
        (directory/"fixture.S").write_text(source)
        subprocess.run(["/usr/bin/as","--64","-o",str(directory/"fixture.o"),str(directory/"fixture.S")],check=True)
        subprocess.run(["/usr/bin/ld","-static","--build-id=none","-z","noexecstack","-o",str(directory/"systemctl"),str(directory/"fixture.o")],check=True)
        compare(label,["large-capture.service"],dict(os.environ,PATH=str(directory)))
    directory=a.output/"cancel"
    directory.mkdir()
    childfile=directory/"pid"
    fixture=directory/"systemctl"
    fixture.write_text("#!/bin/sh\nprintf '%s' \"$$\" > "+str(childfile)+"\nexec /bin/sleep 30\n")
    fixture.chmod(0o700)
    process=subprocess.Popen([str(a.helper)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             env=dict(os.environ,PATH=str(directory)))
    process.stdin.write(wire(["cancel.service"]))
    process.stdin.close()
    deadline=time.monotonic()+5
    while not childfile.exists() and process.poll() is None and time.monotonic()<deadline:
        time.sleep(0.01)
    assert childfile.exists(),"actual native child did not start"
    child=int(childfile.read_text())
    process.send_signal(signal.SIGTERM)
    process.wait(timeout=10)
    stdout=process.stdout.read()
    stderr=process.stderr.read()
    try:
        os.kill(child,0)
        gone=False
    except ProcessLookupError:
        gone=True
    cancel=dict(case="cancel",native_return=process.returncode,stdout_hex=stdout.hex(),stderr_hex=stderr.hex(),
                actual_child_pid=child,original_child_gone=gone,signal="SIGTERM")
    (a.output/"cancel.json").write_text(json.dumps(cancel,sort_keys=True,indent=2)+"\n")
    assert process.returncode==130 and not stdout and gone,cancel
    childfile.unlink()
    process=subprocess.Popen([str(a.helper)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             env=dict(os.environ,PATH=str(directory)))
    process.stdin.write(wire(['output-owner-closed.service']));process.stdin.close()
    deadline=time.monotonic()+5
    while not childfile.exists() and process.poll() is None and time.monotonic()<deadline:
        time.sleep(.01)
    assert childfile.exists(),'native manager did not start before output owner closure'
    child=int(childfile.read_text());closed_at=time.monotonic()
    process.stdout.close();process.wait(timeout=5)
    stderr=process.stderr.read()
    try:
        os.kill(child,0);gone=False
    except ProcessLookupError:gone=True
    output_closed=dict(case='output-owner-closed',native_return=process.returncode,
        stderr_hex=stderr.hex(),actual_child_pid=child,original_child_gone=gone,
        seconds_after_close=time.monotonic()-closed_at)
    (a.output/'output-owner-closed.json').write_text(json.dumps(output_closed,sort_keys=True,indent=2)+'\n')
    assert process.returncode==130 and not stderr and gone,output_closed
    invalid=[]
    for raw in (b"",b"SVCRQ001"+Q(0),wire(["bad/name"]),wire(["valid"])+b"x"):
        native=subprocess.run([str(a.helper)],input=raw,capture_output=True,timeout=5)
        invalid.append(dict(input_hex=raw.hex(),returncode=native.returncode,stdout_hex=native.stdout.hex(),stderr_hex=native.stderr.hex()))
        assert native.returncode==64 and native.stdout==b"",invalid[-1]
    (a.output/"invalid.json").write_text(json.dumps(invalid,sort_keys=True,indent=2)+"\n")
    assert pins==dict(helper=SHA(a.helper.read_bytes()),original=SHA(a.original.read_bytes()))
    report=dict(schema="hepta.runtime.service-status-helper.qualification.v1",pins=pins,
                original_differentials=len(rows),all_exact_values=True,all_exact_canonical=True,
                actual_systemctl_executed=True,cancellation=cancel,invalid_requests=len(invalid),
                output_owner_closed=output_closed,
                native_image_executed=True,semantic_python_fallback=False,public_route_qualified=False,
                application_capture_byte_cap=None,dynamic_capture=True,darwin_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
