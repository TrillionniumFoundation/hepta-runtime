import datetime, hashlib, json, os, pathlib, resource, subprocess, sys, time, zipfile
root = pathlib.Path("/home/qian-qi/wsp33_crosslaw_terminal_alias_20261214_5177_v1")
source = root / "source"
transport = root / "transport_v1"
transport.mkdir(mode=0o700, exist_ok=False)
os.umask(0o077)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def write(path, value):
    with path.open("x") as f:
        json.dump(value, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")
published_commit = sys.argv[1]
if len(published_commit) != 40 or any(x not in "0123456789abcdef" for x in published_commit):
    raise ValueError("exact published commit required")
protocol_sha = "0df45dce003740674758eb970af6cd3a3f827248dd7077c963ac3b0da6a10454"
protocol = source / "PROTOCOL_FROZEN.json"
if sha(protocol.read_bytes()) != protocol_sha:
    raise ValueError("protocol bytes differ")
if sha((source / "SOURCE_SEALED.json").read_bytes()) != "f0da3b2aa62a4b8ea567f76739f6db126ae3e805ec2e391f721bab23ca45ba91":
    raise ValueError("source seal differs")
python = pathlib.Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12")
if sha(python.read_bytes()) != "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff":
    raise ValueError("python executable differs")
deps = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/deps"
archive = "/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip"
cpu = min(os.sched_getaffinity(0))
env = dict(os.environ, PYTHONPATH=deps, PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
    PYTHONHASHSEED="0", OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1",
    MKL_NUM_THREADS="1", VECLIB_MAXIMUM_THREADS="1", NUMEXPR_NUM_THREADS="1")
argv = [str(python), str(source / "run_diagnostic.py"), "--snapshot-archive", archive,
    "--protocol", str(protocol), "--protocol-sha256", protocol_sha,
    "--output", str(root / "run_v1"), "--private-output", str(root / "private_v1")]
write(transport / "EXECUTION_STARTED.json", dict(schema="wsp33-single-scan-transport-attempt-v1",
    utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), published_commit=published_commit,
    protocol_sha256=protocol_sha, argv=argv, cpu_affinity=[cpu], science_timeout_seconds=60,
    retry_permitted=False, environment_overrides={k:env[k] for k in (
        "PYTHONPATH","PYTHONNOUSERSITE","PYTHONDONTWRITEBYTECODE","PYTHONHASHSEED",
        "OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS","NUMEXPR_NUM_THREADS")}))
started = time.perf_counter()
before = resource.getrusage(resource.RUSAGE_CHILDREN)
timeout = False
with (transport / "science.stdout.log").open("xb") as out, (transport / "science.stderr.log").open("xb") as err:
    try:
        result = subprocess.run(argv, env=env, stdout=out, stderr=err, timeout=60,
            check=False, preexec_fn=lambda:os.sched_setaffinity(0, {cpu}))
        exit_code = result.returncode
    except subprocess.TimeoutExpired:
        timeout = True
        exit_code = None
after = resource.getrusage(resource.RUSAGE_CHILDREN)
receipt = dict(schema="wsp33-single-scan-transport-receipt-v1", published_commit=published_commit,
    protocol_sha256=protocol_sha, science_process_started=True, science_attempts=1,
    timeout=timeout, exit_code=exit_code, host_wall_seconds=time.perf_counter()-started,
    child_user_cpu_seconds=after.ru_utime-before.ru_utime,
    child_system_cpu_seconds=after.ru_stime-before.ru_stime,
    cpu_affinity=[cpu], source_archive_written=False, retry_permitted=False)
write(transport / "EXECUTION_RECEIPT.json", receipt)
files = {}
for dirname in ("source", "run_v1", "private_v1", "transport_v1"):
    path = root / dirname
    if path.exists():
        for p in sorted(path.rglob("*")):
            if p.is_file():
                raw = p.read_bytes()
                files[str(p.relative_to(root))] = dict(bytes=len(raw), sha256=sha(raw))
write(root / "EVIDENCE_MANIFEST_V1.json", dict(schema="wsp33-private-complete-evidence-manifest-v1",
    files=files, private_witness_must_not_be_published=True))
bundle = root / "wsp33_complete_evidence_v1.zip"
with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_DEFLATED) as z:
    for relative in files:
        z.write(root / relative, relative)
    z.write(root / "EVIDENCE_MANIFEST_V1.json", "EVIDENCE_MANIFEST_V1.json")
print(json.dumps(dict(receipt=receipt, evidence_zip=dict(path=str(bundle),
    bytes=bundle.stat().st_size, sha256=sha(bundle.read_bytes())))))
if timeout or exit_code != 0:
    raise SystemExit(1)
