# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded local fixture run, never a cloud or scientific qualification."""
import hashlib, io, json, os, pathlib, resource, signal, sys, time, unittest

HERE = pathlib.Path(__file__).resolve().parent
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def put(path, raw):
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    start = time.monotonic()
    protocol = json.loads((HERE / "STAGE_QUALIFICATION_PROTOCOL.json").read_text())
    identities = {}
    for name, rec in protocol["sources"].items():
        raw = (HERE / name).read_bytes()
        if len(raw) != rec["bytes"] or sha(raw) != rec["sha256"]:
            raise RuntimeError("qualification_source_identity")
        identities[name] = rec
    out = HERE.parent / "stage_qualification_v1"
    out.mkdir(mode=0o700, exist_ok=False)
    put(out / "ATTEMPT.json", json.dumps({
        "protocol": sha((HERE / "STAGE_QUALIFICATION_PROTOCOL.json").read_bytes()),
        "sources": identities, "no_network_or_provider": True
    }, sort_keys=True).encode() + b"\n")
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    signal.alarm(12)
    sys.path.insert(0, str(HERE))
    import test_colab_input_stage
    output = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_colab_input_stage)
    result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    signal.alarm(0)
    text = output.getvalue().encode()
    put(out / "unittest.txt", text)
    receipt = {
        "schema": "colab-input-stage-pure-qualification-v1",
        "status": "PASS" if result.wasSuccessful() and result.testsRun == 24 else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures),
        "errors": len(result.errors), "skips": len(result.skipped),
        "wall_seconds": time.monotonic() - start,
        "affinity": sorted(os.sched_getaffinity(0)),
        "python": sys.version, "executable": sys.executable,
        "stdout": {"bytes": len(text), "sha256": sha(text)},
        "operations": {"real_provider": 0, "H": 0, "native": 0, "model": 0,
                       "solver": 0, "DP": 0, "allocation": 0, "child_processes": 0},
        "scope": "local filesystem/flock and fake Contents faults only",
        "not_deployed_or_cloud_validated": True
    }
    put(out / "RESULT.json", json.dumps(receipt, sort_keys=True, indent=2).encode() + b"\n")
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())

