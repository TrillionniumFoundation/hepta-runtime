"""One text-only source_text call. No compiler, reference, fixture or ELF."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys
import time
import traceback


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pin_read(pin):
    path = Path(pin["path"])
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
         st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o600 and
         str(path.resolve()) == pin["path"], "direct private source")
    data = path.read_bytes()
    need(len(data) == pin["bytes"] and hashlib.sha256(data).hexdigest() == pin["sha256"],
         "complete source pin")
    return data


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "output progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    need(Path(path).read_bytes() == raw, "complete output readback")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    need(len(sys.argv) == 3, "protocol and SHA")
    raw = Path(sys.argv[1]).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == sys.argv[2], "generation protocol")
    p = json.loads(raw)
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
         str(Path(sys.executable).resolve()) == p["python"], "fixed isolated interpreter")
    for pin in p["inputs"]:
        pin_read(pin)
    claim, out = Path(p["claim"]), Path(p["output"])
    need(not claim.exists() and not out.exists(), "new one-shot generation paths")
    claim.mkdir(mode=0o700)
    out.mkdir(mode=0o700)
    write(claim / "INTENT.json", (json.dumps({"key": p["key"],
          "protocol_sha256": sys.argv[2], "source_text_intents": 1,
          "automatic_retry": False}, sort_keys=True) + "\n").encode())
    resource.setrlimit(resource.RLIMIT_CPU, (4, 5))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(15)
    c, w = time.process_time_ns(), time.monotonic_ns()
    result = {"passed": False, "key": p["key"], "source_text_intents": 1,
              "source_text_returns": 0, "assembler": 0, "verify": 0, "emit": 0,
              "link": 0, "fixture": 0, "reference": 0, "ELF_load": 0, "native": 0}
    try:
        sys.path.insert(0, p["source_root"])
        import generate_program
        text = generate_program.source_text()
        result["source_text_returns"] = 1
        need(type(text) is str, "text only")
        body = text.encode("utf-8")
        need(body.startswith(b"hia-asm.v1 hepta.hia.program.v9 wsp_midpoint_rank_v1\n") and
             len(body) <= 262144, "v9 text and byte cap")
        names = re.findall(r"^fn ([A-Za-z0-9_]+)\(", text, flags=re.M)
        need(names == p["function_names"] and len(set(names)) == 13, "thirteen exact functions")
        need("hepta" not in sys.modules and "independent_reference" not in sys.modules and
             not any(n.startswith(("hepta.", "numpy", "scipy", "torch")) for n in sys.modules),
             "no compiler/reference/framework import")
        for pin in p["inputs"]:
            pin_read(pin)
        result["text"] = write(out / "midpoint_aggregate.hepta", body)
        result["function_names"] = names
        result["blocks"] = len(re.findall(r"^block ", text, flags=re.M))
        result["instruction_lines"] = sum(line.startswith("  ") for line in text.splitlines())
        result["passed"] = True
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        signal.alarm(0)
        result.update(generator_cpu_ns=time.process_time_ns() - c,
                      generator_wall_ns=time.monotonic_ns() - w,
                      total_process_CPU_seconds=resource.getrusage(resource.RUSAGE_SELF).ru_utime +
                          resource.getrusage(resource.RUSAGE_SELF).ru_stime,
                      no_numerical_qualification_claimed=True, automatic_retry=False)
        receipt = write(out / "RESULT.json",
                        (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
        write(claim / "TERMINAL.json", (json.dumps({"passed": result["passed"], "result": receipt},
                                                 sort_keys=True) + "\n").encode())
    print(json.dumps({"passed": result["passed"], "result": receipt}, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
