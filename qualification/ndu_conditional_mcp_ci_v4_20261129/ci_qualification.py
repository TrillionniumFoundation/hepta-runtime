#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original-ELF preparation and one frozen seven-call stdio qualification.
No compilation, Python oracle, model forward, checkpoint edit, or automatic retry.
The original compiled source and this worker's source are deliberately distinct.
"""
import argparse, base64, ctypes, errno, hashlib, io, json, os, resource, signal
import stat, subprocess, sys, tarfile, time, traceback, urllib.error, urllib.parse
import urllib.request, zipfile
from pathlib import Path

CONF = json.loads(r'''{
  "repository": "TrillionniumFoundation/hepta-runtime",
  "compiled_commit": "c05b5d4871dfbdd93750786a50330f0c0643318b",
  "compiled_tree": "e4dbd7027da602ced304230dd692a2317b540be6",
  "branch": "research/wsp-conditional-mcp-v4-once-20261129-cd3d",
  "run_key": "ndu-conditional-mcp-c05b5d4-seven-stdio-v4-once-20261129-cd3d",
  "prefix": "qualification/ndu_conditional_mcp_ci_v4_20261129",
  "workflow": ".github/workflows/ndu-conditional-mcp-v4-once.yml",
  "package": {
    "run_id": 46247380944,
    "artifact_id": 15306573236,
    "zip_bytes": 13545971,
    "zip_sha256": "faed427e72d4776fb4af52664c2bc150798fe7b613b3e49c187f41149e025e7e",
    "tar_sha256": "6ebf809f1121f149843cd4efca50ea55c7da80323ddde0d9af7832422c97d07c",
    "manifest": {
      "bytes": 1667,
      "sha256": "151baa56a898da28895fbfc32070b7de438a08ec06369a635ccaa7661a172f85"
    },
    "expected_manifest": {
      "build_command": "cargo build --locked --all-features --release --bins --examples",
      "cargo": "cargo 1.95.0 (f2d3ce0bd 2026-03-21)",
      "cargo_lock_sha256": "fbf014467cade82c182646e3a19ad54a3890e8d2e3c2cf90a770133847f4c26b",
      "deployment_performed": false,
      "files": [
        {
          "build_path": "target/release/hepta-runtime",
          "bytes": 26905576,
          "mode": "0755",
          "path": "bin/hepta-runtime",
          "sha256": "0cb377c5c71539b82a625cc198a1e21aa7b0c02aae34bdd01b1eb158b0486b97"
        },
        {
          "build_path": "target/release/examples/weight-source-bound-research",
          "bytes": 4864664,
          "mode": "0755",
          "path": "bin/weight-source-bound-research",
          "sha256": "85985a54a6843fafdd1750ac9ef77902855bb34bd545dbbf6207cbde2961f800"
        },
        {
          "build_path": "target/release/examples/weight-smallhcsn-research",
          "bytes": 820752,
          "mode": "0755",
          "path": "bin/weight-smallhcsn-research",
          "sha256": "1ad6794548b0361c65f5a4c96723080d5d67da094a6c08c6a83eafaa1f27bf6c"
        },
        {
          "build_path": "target/release/examples/weight-smallhcsn-hidden-research",
          "bytes": 1059016,
          "mode": "0755",
          "path": "bin/weight-smallhcsn-hidden-research",
          "sha256": "aefb6318871ea7801d863ee58a8f7b4d267a29137ff6c60863659fd659942fe6"
        }
      ],
      "model_execution_performed": false,
      "production_eligible": false,
      "run_attempt": "1",
      "run_id": "46247380944",
      "rustc": "rustc 1.95.0 (59807616e 2026-04-14)",
      "schema": "hepta.weight.research-executable-package.v1",
      "source_commit": "c05b5d4871dfbdd93750786a50330f0c0643318b",
      "source_tree": "e4dbd7027da602ced304230dd692a2317b540be6"
    }
  },
  "required_runs": [
    {
      "id": 46247380944,
      "job_ids": [
        141297467019,
        141297466745
      ]
    },
    {
      "id": 46247380934,
      "job_ids": []
    }
  ],
  "pins": [
    {
      "path": "qualification/ndu_conditional_mcp_ci_v4_20261129/run_seven_stdio_calls.py",
      "bytes": 39920,
      "sha256": "b70b41dd9e9061cac270b3bdea77cd56192e7008e456efc8d6a239730357d044"
    },
    {
      "path": "qualification/ndu_conditional_mcp_ci_v4_20261129/PROTOCOL_V4.json",
      "bytes": 18419,
      "sha256": "46bf50ed338f78045962f515641ca6d599371845d961f23a3cde736f5ce61a15"
    },
    {
      "path": "qualification/ndu_conditional_mcp_ci_v4_20261129/EXACT_DRIVER_DELTA_V4.json",
      "bytes": 8374,
      "sha256": "fd940f566c1f8d0a9e6a237451b266269934c9cd1c32573322d6a658836dd88d"
    },
    {
      "path": "qualification/ndu_conditional_mcp_20261129/SOURCE_PROFILE_V1.json",
      "bytes": 3698,
      "sha256": "7cf71024ca9bd7e8886fd1de65a31c38b699dff0a78e5eb526e33b234f37d783"
    },
    {
      "path": "src/mcp/weight_conditional_compile.rs",
      "bytes": 8568,
      "sha256": "df009e02426f71a27c3cff88919258def3be1d7cf9c958deb54cec95f3489440"
    },
    {
      "path": "src/mcp/weight_conditional_compile_exact.rs",
      "bytes": 3604,
      "sha256": "efd0d39b51b33f6ce80cd3ea645cd271b10baaf58f4a509eb0bc4b74904461ea"
    },
    {
      "path": "src/mcp/weight_conditional_compile_input.rs",
      "bytes": 5976,
      "sha256": "6de7034563455da1d24e3cd7d53a2fd37adf9eb9500f5f87f3b7addc6f4d5797"
    },
    {
      "path": "src/mcp/weight_conditional_compile_algebra.rs",
      "bytes": 6000,
      "sha256": "35edb021fc941c666ad22e8a886ce77f498cbcdaa03f4be92afb7b2e05731121"
    },
    {
      "path": "src/mcp/weight_conditional_compile_mcp.rs",
      "bytes": 7457,
      "sha256": "d4c122ecea6d4686a4a930e99f99081ce3b500d1919798d399764fd07d2b99ff"
    },
    {
      "path": "Cargo.lock",
      "bytes": 90300,
      "sha256": "fbf014467cade82c182646e3a19ad54a3890e8d2e3c2cf90a770133847f4c26b"
    }
  ],
  "ci_binding_scope": "Owner and root independently inspected original GitHub runs, source and API artifact/ELF pins; the single qualification worker verifies the complete original archive and mounted ELF before final-plan admission. This offline driver verifies frozen receipt bytes, not fresh GitHub authenticity.",
  "limits": {
    "whole_wall_seconds": 60,
    "operation_window_seconds": 55,
    "rpc_seconds": 8,
    "native_processes": 1,
    "rpc_requests": 9,
    "notifications": 1,
    "tool_calls": 7,
    "native_cpu_seconds": 20,
    "native_address_space_bytes": 2147483648,
    "native_rss_bytes": 536870912,
    "parent_cpu_seconds": 10,
    "parent_soft_address_space_bytes": 536870912,
    "parent_rss_bytes": 268435456,
    "stdin_total_bytes": 1048576,
    "stdout_total_bytes": 16777216,
    "stderr_total_bytes": 2097152,
    "wire_frame_bytes": 8388608,
    "owned_artifact_bytes": 67108864,
    "native_file_bytes": 8388608,
    "open_files": 128,
    "graceful_eof_seconds": 2,
    "term_seconds": 1,
    "kill_reap_seconds": 2,
    "poll_seconds": 0.02
  },
  "supervision": {
    "prepare_wall_seconds": 180,
    "outer_wall_seconds": 70,
    "outer_cpu_soft_seconds": 15,
    "outer_cpu_hard_seconds": 30,
    "outer_as_soft_bytes": 268435456,
    "outer_as_hard_bytes": 2147483648,
    "outer_stream_each_bytes": 2097152,
    "evidence_plain_bytes": 100663296,
    "evidence_inline_zip_bytes": 4194304,
    "archive_files": 2048,
    "archive_depth": 12
  }
}''')
STARTED = time.monotonic()
PHASE = None
ROOT = None
REPO = Path(__file__).resolve().parents[2]
META = None
COMMANDS = []

class Rejected(RuntimeError):
    pass

def need(ok, message):
    if not ok:
        raise Rejected(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")

def pairs_unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON field")
        out[key] = value
    return out

def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs_unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(Rejected("nonfinite JSON")))

def elapsed():
    return time.monotonic() - STARTED

def time_left(limit):
    remaining = limit - elapsed()
    need(remaining > 0, "fixed whole-phase deadline elapsed")
    return remaining

def interrupt(_signal, _frame):
    raise TimeoutError("fixed supervisor deadline or external termination")

def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def put(path, raw, mode=0o600):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "short create-only write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}

def record(name, value):
    return put(META / name, encoded(value))

def stable(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_nlink)

def inspect(path, cap, collect=False, executable=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "canonical existing path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= cap,
             "bounded single-link regular file required")
        digest, total, chunks = hashlib.sha256(), 0, []
        while raw := os.read(fd, 262144):
            total += len(raw)
            need(total <= cap, "file grew beyond cap")
            digest.update(raw)
            if collect:
                chunks.append(raw)
        need(stable(before) == stable(os.fstat(fd)) and total == before.st_size,
             "file changed during complete read")
    finally:
        os.close(fd)
    if executable:
        need(before.st_mode & 0o111 and not before.st_mode & (stat.S_ISUID | stat.S_ISGID),
             "ordinary non-set-ID executable required")
        try:
            os.getxattr(path, "security.capability", follow_symlinks=False)
        except OSError as error:
            need(error.errno == errno.ENODATA, "file-capability absence not established")
        else:
            raise Rejected("file capabilities prohibited")
    return (b"".join(chunks) if collect else None,
            {"path": str(path), "bytes": total, "sha256": digest.hexdigest(),
             "ordinary_executable_verified": executable})

def pinned(item, cap, collect=False, executable=False):
    raw, observed = inspect(item["path"], cap, collect, executable)
    need(observed["bytes"] == item["bytes"] and observed["sha256"] == item["sha256"],
         "complete fixed-file identity mismatch")
    return raw, observed

def run_command(argv, name):
    time_left(CONF["supervision"]["prepare_wall_seconds"])
    intent = record(name + "_INTENT.json", {"argv": argv, "cwd": str(REPO),
                    "maximum_invocations": 1, "timeout_seconds": 10})
    started = time.monotonic()
    proc = subprocess.Popen(argv, cwd=REPO, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=min(10, time_left(180)))
    except (BaseException,):
        timed_out = True
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
        stdout, stderr = proc.communicate(timeout=2)
        put(META / (name + ".stdout"), stdout); put(META / (name + ".stderr"), stderr)
        record(name + "_PROCESS.json", {"intent": intent, "argv": argv, "returncode": proc.returncode,
               "reaped": proc.returncode is not None, "failed_or_interrupted": True,
               "wall_seconds": time.monotonic() - started})
        raise
    put(META / (name + ".stdout"), stdout); put(META / (name + ".stderr"), stderr)
    process = {"intent": intent, "argv": argv, "returncode": proc.returncode,
               "reaped": True, "timed_out": timed_out, "wall_seconds": time.monotonic() - started,
               "stdout_bytes": len(stdout), "stdout_sha256": sha(stdout),
               "stderr_bytes": len(stderr), "stderr_sha256": sha(stderr)}
    record(name + "_PROCESS.json", process); COMMANDS.append(process)
    need(proc.returncode == 0 and stderr == b"", "source identity command failed; exact output retained")
    need(len(stdout) <= 262144, "source identity output cap")
    return stdout.decode("utf-8").strip()

def source_binding():
    def git(*args):
        return run_command(["git", "-c", "core.preloadIndex=false", *args], "GIT_%02d" % len(COMMANDS))
    head = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    parent = git("rev-parse", "HEAD^")
    need(head == os.environ["GITHUB_SHA"] and parent == CONF["compiled_commit"],
         "worker must be the reviewed direct source-only child of original compiled commit")
    allowed = sorted([
        CONF["prefix"] + "/ci_qualification.py", CONF["prefix"] + "/run_seven_stdio_calls.py",
        CONF["prefix"] + "/PROTOCOL_V4.json", CONF["prefix"] + "/EXACT_DRIVER_DELTA_V4.json",
        CONF["workflow"]])
    changed = git("diff", "--name-status", "--no-renames", parent, head).splitlines()
    need(sorted(changed) == sorted("A\t" + path for path in allowed),
         "only five reviewed preparation sources may be added")
    need(git("status", "--porcelain", "--untracked-files=all") == "", "source checkout must be clean")
    source_dir = META / "sources"; source_dir.mkdir(mode=0o700)
    observed = []
    for item in CONF["pins"]:
        raw, pin = pinned({**item, "path": str(REPO / item["path"])}, 131072, True)
        put(source_dir / Path(item["path"]).name, raw)
        observed.append({**pin, "repository_path": item["path"]})
    for path in [CONF["prefix"] + "/ci_qualification.py", CONF["workflow"]]:
        raw, pin = inspect(REPO / path, 131072, True)
        put(source_dir / Path(path).name, raw)
        observed.append({**pin, "repository_path": path})
    return {"worker_commit": head, "worker_tree": tree, "worker_parent": parent,
            "compiled_commit": CONF["compiled_commit"], "compiled_tree": CONF["compiled_tree"],
            "only_added_paths": allowed, "observed_sources": observed, "git_processes": COMMANDS,
            "compilations": 0, "new_models": 0}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def api(path, name, token):
    time_left(180)
    url = "https://api.github.com/repos/" + CONF["repository"] + path
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Hepta-Original-ELF-Qualification"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=min(15, time_left(180))) as response:
        need(response.status == 200, "fixed GitHub metadata request did not succeed")
        raw = response.read(2097153)
        need(len(raw) <= 2097152, "GitHub metadata cap")
    put(META / name, raw)
    return parse(raw)

def storage_url_allowed(url):
    value = urllib.parse.urlsplit(url)
    host = (value.hostname or "").lower()
    allowed = (host.endswith(".blob.core.windows.net") or
               host.endswith(".githubusercontent.com") or
               host.endswith(".amazonaws.com"))
    return value.scheme == "https" and value.username is None and value.password is None and \
           value.port in (None, 443) and allowed

def download_original(token):
    path = "/actions/artifacts/%d/zip" % CONF["package"]["artifact_id"]
    request = urllib.request.Request("https://api.github.com/repos/" + CONF["repository"] + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Hepta-Original-ELF-Qualification"})
    opener = urllib.request.build_opener(NoRedirect())
    try:
        response = opener.open(request, timeout=min(15, time_left(180)))
    except urllib.error.HTTPError as error:
        need(error.code in (301, 302, 303, 307, 308), "fixed original artifact redirect failed")
        location = error.headers["Location"]
        error.close()
    else:
        response.close()
        raise Rejected("original artifact API must supply the expected storage redirect")
    need(storage_url_allowed(location), "unadmitted artifact storage host")
    # The read token is never forwarded to object storage or saved in any evidence.
    for redirect in range(4):
        try:
            response = opener.open(urllib.request.Request(location, headers={"User-Agent":
                                   "Hepta-Original-ELF-Qualification"}),
                                   timeout=min(15, time_left(180)))
            break
        except urllib.error.HTTPError as error:
            need(error.code in (301, 302, 303, 307, 308) and redirect < 3,
                 "bounded storage redirect failed")
            location = urllib.parse.urljoin(location, error.headers["Location"]); error.close()
            need(storage_url_allowed(location), "storage redirect host not admitted")
    destination = ROOT / "package" / "ORIGINAL.zip"
    digest, total = hashlib.sha256(), 0
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with response:
            need(response.status == 200, "original storage response failed")
            while raw := response.read(262144):
                time_left(180)
                total += len(raw)
                need(total <= CONF["package"]["zip_bytes"], "original archive exceeded frozen size")
                digest.update(raw)
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view); need(count > 0, "short archive write"); view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(destination.parent)
    need(total == CONF["package"]["zip_bytes"] and digest.hexdigest() == CONF["package"]["zip_sha256"],
         "original archive whole SHA/size mismatch")
    _, fresh = inspect(destination, 16777216)
    need(fresh["sha256"] == digest.hexdigest() and fresh["bytes"] == total, "archive fresh readback mismatch")
    return fresh

def restore_package(zip_pin):
    package = CONF["package"]
    expected = package["expected_manifest"]
    original_manifest = None
    with zipfile.ZipFile(zip_pin["path"]) as archive:
        members = archive.infolist()
        need(len(members) == 2 and {x.filename for x in members} ==
             {"manifest.json", "weight-source-bound-research.tar.gz"}, "exact original ZIP member set")
        need(all(not x.is_dir() and not x.flag_bits & 1 and
                 stat.S_IFMT(x.external_attr >> 16) != stat.S_IFLNK for x in members),
             "regular unencrypted original ZIP members required")
        original_manifest = archive.read("manifest.json")
        need(len(original_manifest) == package["manifest"]["bytes"] and
             sha(original_manifest) == package["manifest"]["sha256"], "original package manifest exact bytes")
        need(parse(original_manifest) == expected, "original package manifest fixed schema/values")
        tar_info = archive.getinfo("weight-source-bound-research.tar.gz")
        need(tar_info.file_size <= 16777216, "bounded original tar")
        tar_raw = archive.read(tar_info)
        need(sha(tar_raw) == package["tar_sha256"], "original tar complete SHA")
        tar_pin = put(ROOT / "package" / "ORIGINAL.tar.gz", tar_raw)
    manifest_pin = put(META / "ORIGINAL_PACKAGE_MANIFEST.json", original_manifest)
    verified_entries = []
    native_pin = None
    with tarfile.open(tar_pin["path"], "r:gz") as archive:
        members = archive.getmembers()
        entries = {entry["path"]: entry for entry in expected["files"]}
        need(len(members) == 5 and len({x.name for x in members}) == 5 and
             {x.name for x in members} == {"manifest.json", *entries},
             "exact original tar member set")
        need(all(x.isfile() for x in members), "no original links/devices/directories admitted")
        need(sum(x.size for x in members) <= 67108864, "original expanded-byte cap")
        inner = archive.extractfile("manifest.json").read(16385)
        need(inner == original_manifest, "outer and inner original manifest bytes must agree")
        for name, fixed in entries.items():
            member = archive.getmember(name)
            need(member.size == fixed["bytes"], "original member size differs")
            source = archive.extractfile(member)
            digest, total = hashlib.sha256(), 0
            native = name == "bin/hepta-runtime"
            fd = None
            if native:
                destination = ROOT / "package" / "hepta-runtime"
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
            try:
                with source:
                    while raw := source.read(262144):
                        time_left(180)
                        total += len(raw); need(total <= fixed["bytes"], "original member grew")
                        digest.update(raw)
                        if fd is not None:
                            view = memoryview(raw)
                            while view:
                                count = os.write(fd, view); need(count > 0, "short original ELF write")
                                view = view[count:]
                if fd is not None:
                    os.fchmod(fd, 0o755); os.fsync(fd)
            finally:
                if fd is not None:
                    os.close(fd)
            need(total == fixed["bytes"] and digest.hexdigest() == fixed["sha256"],
                 "complete original executable identity differs")
            verified_entries.append({"path": name, "bytes": total, "sha256": digest.hexdigest(),
                                     "retained_separately": native})
            if native:
                fsync_dir(destination.parent)
                _, native_pin = inspect(destination, 33554432, executable=True)
                need(native_pin["bytes"] == total and native_pin["sha256"] == digest.hexdigest(),
                     "mounted original ELF fresh readback")
                with destination.open("rb") as stream:
                    elf = stream.read(64)
                need(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == 62,
                     "original Linux x86_64 little-endian ELF required")
    need(native_pin is not None, "original native entry missing")
    custody = {"schema": "hepta.ndu.original-ci-package.custody.v1",
               "status": "PASS_COMPLETE_ORIGINAL_ZIP_TAR_MANIFEST_ALL_FOUR_ELFS",
               "original_artifact_id": package["artifact_id"], "original_run_id": package["run_id"],
               "original_source_commit": CONF["compiled_commit"], "original_source_tree": CONF["compiled_tree"],
               "zip": zip_pin, "tar": tar_pin, "manifest": manifest_pin,
               "exact_regular_members": {"outer_zip": 2, "inner_tar": 5},
               "all_original_executables": verified_entries, "mounted_native": native_pin,
               "new_compilations": 0, "new_native_starts": 0, "new_model_forwards": 0,
               "archive_extraction": "Only the pinned original runtime ELF is materialized; all four original entry streams are fully hashed. No extractall, symlinks, traversal, or executable invocation."}
    record("ORIGINAL_PACKAGE_CUSTODY.json", custody)
    return manifest_pin, native_pin

def prepare():
    need(os.environ.get("GITHUB_RUN_ATTEMPT") == "1" and
         os.environ.get("GITHUB_REF") == "refs/heads/" + CONF["branch"], "one original first-created worker event")
    need(os.environ.get("GITHUB_REPOSITORY") == CONF["repository"], "same-repository artifact scope")
    need(not ROOT.exists(), "private preparation directory must not exist")
    ROOT.mkdir(mode=0o700)
    fsync_dir(ROOT.parent)
    META.mkdir(mode=0o700); (ROOT / "package").mkdir(mode=0o700)
    fsync_dir(ROOT)
    record("PREPARATION_CLAIM.json", {"schema": "hepta.ndu.original-elf.prepare-claim.v1",
           "run_key": CONF["run_key"], "github_run_id": os.environ["GITHUB_RUN_ID"],
           "github_run_attempt": "1", "max_archive_downloads": 1,
           "max_native_starts_in_preparation": 0, "automatic_retry": False})
    signal.signal(signal.SIGALRM, interrupt); signal.signal(signal.SIGTERM, interrupt); signal.alarm(180)
    source = source_binding()
    record("WORKER_SOURCE_BINDING.json", source)
    token = os.environ.get("NDU_ARTIFACT_READ_TOKEN")
    need(token is not None and len(token) > 0, "read-only original-artifact token unavailable")
    original_runs = []
    for fixed in CONF["required_runs"]:
        run = api("/actions/runs/%d" % fixed["id"], "ORIGINAL_RUN_%d.json" % fixed["id"], token)
        need(run["id"] == fixed["id"] and run["head_sha"] == CONF["compiled_commit"] and
             run["status"] == "completed" and run["conclusion"] == "success" and run["run_attempt"] == 1,
             "original required CI identity/terminal success")
        jobs = api("/actions/runs/%d/jobs?per_page=100" % fixed["id"],
                   "ORIGINAL_JOBS_%d.json" % fixed["id"], token)
        need(jobs["total_count"] > 0 and jobs["total_count"] == len(jobs["jobs"]) and
             all(x["status"] == "completed" and x["conclusion"] == "success" for x in jobs["jobs"]),
             "all original required jobs must be present and successful")
        if fixed["job_ids"]:
            need(sorted(x["id"] for x in jobs["jobs"]) == sorted(fixed["job_ids"]),
                 "original exact/prospective-merge job identities differ")
        original_runs.append({"id": run["id"], "head_sha": run["head_sha"],
                              "run_attempt": 1, "conclusion": "success",
                              "job_ids": [x["id"] for x in jobs["jobs"]]})
    artifact = api("/actions/artifacts/%d" % CONF["package"]["artifact_id"], "ORIGINAL_ARTIFACT_API.json", token)
    need(artifact["id"] == CONF["package"]["artifact_id"] and artifact["expired"] is False and
         artifact["size_in_bytes"] == CONF["package"]["zip_bytes"] and
         artifact["digest"] == "sha256:" + CONF["package"]["zip_sha256"] and
         artifact["workflow_run"]["id"] == CONF["package"]["run_id"] and
         artifact["workflow_run"]["head_sha"] == CONF["compiled_commit"],
         "original artifact API binding")
    zip_pin = download_original(token)
    # Nothing below this point uses a network token. It never enters the actual-step environment.
    token = None
    package_manifest, native = restore_package(zip_pin)
    python_path = Path(sys.executable).resolve(strict=True)
    _, python = inspect(python_path, 33554432, executable=True)
    record("PYTHON_IDENTITY.json", {"ordinary_executable": python, "sys_version": sys.version,
           "implementation": sys.implementation.name, "platform": sys.platform,
           "metadata_only": True})
    ci = {"schema": "hepta.ndu.conditional-mcp.final-ci-binding.v1",
          "source_commit": CONF["compiled_commit"], "source_tree": CONF["compiled_tree"],
          "all_required_gates_passed": True, "actual_scientific_execution": 0,
          "package_ci_run_id": CONF["package"]["run_id"], "package_ci_run_attempt": 1,
          "package_manifest_sha256": package_manifest["sha256"],
          "original_required_run_ids": [x["id"] for x in CONF["required_runs"]],
          "original_runs_verified_by_this_worker": original_runs,
          "original_artifact_id": CONF["package"]["artifact_id"],
          "original_archive_full_sha256_verified": zip_pin["sha256"],
          "mounted_native_full_sha256_verified": native["sha256"],
          "worker_commit": source["worker_commit"], "worker_tree": source["worker_tree"],
          "new_compilations": 0, "scope": CONF["ci_binding_scope"]}
    ci_pin = record("FINAL_CI_BINDING.json", ci)
    by_path = {x["repository_path"]: x for x in source["observed_sources"]}
    def pin(path):
        value = by_path[path]
        return {k: value[k] for k in ("path", "bytes", "sha256")}
    compiled = []
    for item in CONF["pins"]:
        if item["path"].startswith("src/mcp/"):
            compiled.append({**pin(item["path"]), "name": Path(item["path"]).name})
    plan = {"schema": "hepta.ndu.conditional-mcp.actual-plan.v1", "state": "FROZEN_FINAL_APPROVED",
            "run_key": CONF["run_key"], "source_commit": CONF["compiled_commit"],
            "source_tree": CONF["compiled_tree"], "run_directory": str(ROOT / "actual"),
            "driver": pin(CONF["prefix"] + "/run_seven_stdio_calls.py"),
            "protocol": pin(CONF["prefix"] + "/PROTOCOL_V4.json"), "python": python, "native": native,
            "package_manifest": package_manifest,
            "source_profile": pin("qualification/ndu_conditional_mcp_20261129/SOURCE_PROFILE_V1.json"),
            "compiled_sources": compiled, "ci_binding": ci_pin, "ci_binding_scope": CONF["ci_binding_scope"],
            "package_ci_run_id": CONF["package"]["run_id"],
            "cargo_lock_sha256": CONF["package"]["expected_manifest"]["cargo_lock_sha256"],
            "limits": CONF["limits"], "automatic_retry": False,
            "plan_freeze_authority": "Reviewed deterministic preparer admits only these frozen original source/archive/ELF identities. The actual Python identity is observed on this single worker. No model or permission is admitted by this environment adaptation."}
    need(len(compiled) == 5, "exact compiled source count")
    plan_pin = record("FINAL_PLAN.json", plan)
    put(META / "FINAL_PLAN_SHA256.txt", (plan_pin["sha256"] + "\n").encode("ascii"))
    resource_usage = resource.getrusage(resource.RUSAGE_SELF)
    need(resource_usage.ru_maxrss * 1024 <= 536870912, "preparation RSS cap")
    time_left(180)
    result = {"schema": "hepta.ndu.conditional-mcp.ci-prepare-result.v1",
              "status": "PASS_ORIGINAL_ELF_RESTORED_PLAN_FROZEN_ZERO_NATIVE_STARTS",
              "source": source, "final_plan": plan_pin, "python": python, "native": native,
              "original_archive": zip_pin, "original_ci_binding": ci_pin,
              "elapsed_before_publication_seconds": elapsed(),
              "self_cpu_seconds": resource_usage.ru_utime + resource_usage.ru_stime,
              "self_max_rss_bytes": resource_usage.ru_maxrss * 1024,
              "native_starts": 0, "compilations": 0, "model_forwards": 0,
              "automatic_retry": False, "signed_download_urls_persisted": False,
              "artifact_read_token_forwarded_to_actual_step": False}
    result_pin = record("PREPARATION_RESULT.json", result)
    signal.alarm(0)
    print(json.dumps({"status": result["status"], "result": result_pin, "final_plan": plan_pin,
                      "original_native_sha256": native["sha256"]}), flush=True)


def parent_death_limits(parent_pid):
    need(os.getppid() == parent_pid, "supervisor parent exited before prctl")
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, "driver PDEATHSIG failed")
    need(os.getppid() == parent_pid, "supervisor parent exited during prctl")
    resource.setrlimit(resource.RLIMIT_AS, (536870912, 2147483648))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)

def checked_plan():
    raw_hash, _ = inspect(META / "FINAL_PLAN_SHA256.txt", 65, True)
    digest = raw_hash.decode("ascii").strip()
    need(len(digest) == 64 and all(x in "0123456789abcdef" for x in digest), "plan digest syntax")
    raw, pin = inspect(META / "FINAL_PLAN.json", 131072, True)
    need(pin["sha256"] == digest, "frozen final plan mismatch")
    plan = parse(raw)
    need(plan["run_key"] == CONF["run_key"] and
         plan["source_commit"] == CONF["compiled_commit"] and plan["source_tree"] == CONF["compiled_tree"] and
         plan["state"] == "FROZEN_FINAL_APPROVED" and plan["limits"] == CONF["limits"] and
         plan["automatic_retry"] is False, "frozen final plan admission")
    need(plan["run_directory"] == str(ROOT / "actual"), "owned fresh actual path")
    for key, cap, executable in [
        ("driver", 131072, False), ("protocol", 131072, False), ("python", 33554432, True),
        ("native", 33554432, True), ("package_manifest", 16384, False),
        ("source_profile", 65536, False), ("ci_binding", 262144, False)]:
        pinned(plan[key], cap, executable=executable)
    need(plan["driver"]["sha256"] == CONF["pins"][0]["sha256"] and
         plan["protocol"]["sha256"] == CONF["pins"][1]["sha256"], "frozen V4 source pins")
    need(Path(sys.executable).resolve(strict=True) == Path(plan["python"]["path"]),
         "actual supervisor Python changed")
    native = [x for x in CONF["package"]["expected_manifest"]["files"] if x["path"] == "bin/hepta-runtime"][0]
    need(plan["native"]["bytes"] == native["bytes"] and plan["native"]["sha256"] == native["sha256"],
         "only the original successful CI runtime ELF is admitted")
    for item in plan["compiled_sources"]:
        pinned(item, 65536)
    return plan, pin

def run_actual():
    need("NDU_ARTIFACT_READ_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ and
         "GH_TOKEN" not in os.environ, "explicit artifact/GitHub token variables must be absent from actual step")
    need(ROOT.is_dir() and META.is_dir() and not (ROOT / "actual").exists(), "fresh actual directory required")
    signal.signal(signal.SIGALRM, interrupt); signal.signal(signal.SIGTERM, interrupt); signal.alarm(70)
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 2147483648))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    plan, plan_pin = checked_plan()
    preparation = parse((META / "PREPARATION_RESULT.json").read_bytes())
    need(preparation["status"] == "PASS_ORIGINAL_ELF_RESTORED_PLAN_FROZEN_ZERO_NATIVE_STARTS" and
         preparation["final_plan"]["sha256"] == plan_pin["sha256"] and preparation["native_starts"] == 0,
         "original successful preparation required")
    claim = record("OUTER_CLAIM.json", {"schema": "hepta.ndu.conditional-mcp.ci-outer-claim.v1",
                   "run_key": CONF["run_key"], "plan": plan_pin,
                   "maximum_driver_starts": 1, "maximum_native_starts": 1,
                   "supervisor_wall_seconds": 70, "unchanged_driver_wall_seconds": 60,
                   "unchanged_operations_seconds": 55, "automatic_retry": False,
                   "compiled_source": CONF["compiled_commit"], "worker_source": os.environ["GITHUB_SHA"]})
    argv = [plan["python"]["path"], "-I", "-B", plan["driver"]["path"],
            "--plan", plan_pin["path"], "--plan-sha256", plan_pin["sha256"]]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(ROOT), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "PYTHONDONTWRITEBYTECODE": "1"}
    record("DRIVER_START_INTENT.json", {"argv": argv, "environment": env,
           "cwd": str(ROOT), "plan": plan_pin, "claim": claim, "automatic_retry": False,
           "parent_death_signal": "SIGKILL", "parent_pid_checked_before_and_after_prctl": os.getpid()})
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    proc, failure, signals_sent = None, None, []
    started = time.monotonic()
    attempted = 0
    out = (META / "DRIVER.stdout").open("xb", buffering=0)
    err = (META / "DRIVER.stderr").open("xb", buffering=0)
    try:
        time_left(70)  # Check before dispatch; never launch after preflight consumed the window.
        parent = os.getpid()
        attempted = 1
        proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, start_new_session=True,
                                preexec_fn=lambda: parent_death_limits(parent))
        record("DRIVER_STARTED.json", {"pid": proc.pid, "argv": argv, "plan_sha256": plan_pin["sha256"],
                                      "one_parent_owned_process_group": True})
        while proc.poll() is None:
            left = time_left(70)
            need(os.fstat(out.fileno()).st_size <= 2097152 and os.fstat(err.fileno()).st_size <= 2097152,
                 "outer driver output cap")
            time.sleep(min(0.02, left))
        proc.wait(timeout=min(2, time_left(70)))
        need(proc.returncode == 0, "original driver failed; no retry permitted")
    except BaseException as error:
        failure = type(error).__name__ + (": " + str(error) if isinstance(error, Rejected) else "")
    finally:
        signal.alarm(0)
        if proc is not None and proc.poll() is None:
            for signum, grace in [(signal.SIGTERM, 1), (signal.SIGKILL, 2)]:
                if proc.poll() is not None:
                    break
                try:
                    os.killpg(proc.pid, signum)
                    signals_sent.append(signal.Signals(signum).name)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    continue
        os.fsync(out.fileno()); os.fsync(err.fileno()); out.close(); err.close()
        fsync_dir(META)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    process = {"schema": "hepta.ndu.conditional-mcp.ci-outer-process.v1",
               "run_key": CONF["run_key"], "plan": plan_pin, "argv": argv,
               "driver_launch_attempts": attempted, "driver_starts": int(proc is not None),
               "driver_pid": proc.pid if proc is not None else None,
               "driver_returncode": proc.returncode if proc is not None else None,
               "driver_reaped": proc is not None and proc.returncode is not None,
               "signals_sent": signals_sent,
               "wall_seconds_since_dispatch_intent": time.monotonic() - started,
               "whole_outer_seconds_before_publication": elapsed(),
               "waited_descendants_user_seconds": after.ru_utime - before.ru_utime,
               "waited_descendants_system_seconds": after.ru_stime - before.ru_stime,
               "waited_descendants_max_rss_kib": after.ru_maxrss,
               "resource_scope": "RUSAGE_CHILDREN includes waited descendants. Do not add its CPU to separately reported driver/native CPU. Parent-death signals are not descendant-reap receipts.",
               "error": failure, "automatic_retry": False}
    process_pin = record("OUTER_PROCESS.json", process)
    passed = False
    actual_result = None
    try:
        need(failure is None and process["driver_reaped"] and proc.returncode == 0 and signals_sent == [],
             "single driver must terminate normally and be reaped")
        need(elapsed() <= 70, "outer terminal wall budget")
        _, final_plan_pin = checked_plan()
        need(final_plan_pin == plan_pin, "final plan changed during execution")
        result_raw, result_pin = inspect(ROOT / "actual" / "RESULT.json", 2097152, True)
        actual_result = parse(result_raw)
        need(actual_result["status"] == "PASS_DEDICATED_READ_ONLY_STDIO_MCP_SEVEN_CALLS" and
             actual_result["passed"] is True and actual_result["plan_sha256"] == plan_pin["sha256"],
             "single actual result must pass unchanged seven-call gates")
        terminal = actual_result["native_process"]
        need(terminal["counts"] == {"native_processes": 1, "rpc_requests": 9, "notifications": 1, "tool_calls": 7}
             and terminal["reaped"] is True and terminal["returncode"] == 0 and
             terminal["signals_sent"] == [] and terminal["cleanup_errors"] == [],
             "exact native count and complete graceful terminal")
        need(len(actual_result["case_results"]) == 7 and
             all(actual_result[k] == 0 for k in ["model_forwards", "gradient_steps", "checkpoint_mutations",
                                                "python_oracle_invocations"]) and
             actual_result["old_32_cases_repeated"] is False, "no extra scientific work")
        time_left(70)  # Include complete post-execution byte and result admission in the fixed budget.
        passed = True
    except BaseException as error:
        failure = failure or type(error).__name__ + (": " + str(error) if isinstance(error, Rejected) else "")
    report = {"schema": "hepta.ndu.conditional-mcp.ci-outer-result.v1",
              "status": "PASS_SINGLE_ORIGINAL_ELF_SEVEN_CALLS" if passed else "FAILED_OR_UNKNOWN_NO_RETRY",
              "passed": passed, "run_key": CONF["run_key"], "outer_process": process_pin,
              "original_compiled_commit": CONF["compiled_commit"], "worker_commit": os.environ["GITHUB_SHA"],
              "original_artifact_id": CONF["package"]["artifact_id"], "final_plan": plan_pin,
              "error": failure, "driver_starts": int(proc is not None),
              "native_counts": actual_result.get("native_process", {}).get("counts") if actual_result else None,
              "native_reaped": actual_result.get("native_process", {}).get("reaped") if actual_result else None,
              "unknown_boundary": "A missing native terminal remains UNKNOWN; killing the driver is not proof of native reap. No automatic retry.",
              "new_compilations": 0, "new_model_forwards": 0, "new_gradient_steps": 0,
              "python_oracle_invocations": 0, "old_32_cases_repeated": False,
              "authority_boundary": "Finite read-only MCP transport/profile qualification only. No authenticated law, shared-head solution, tensor binding, checkpoint edit, or global NDU optimum."}
    pin = record("OUTER_RESULT.json", report)
    print(json.dumps({"status": report["status"], "result": pin, "process": process_pin}), flush=True)
    return 0 if passed else 2

def archive_evidence():
    need(ROOT.is_dir() and META.is_dir(), "original evidence root missing")
    signal.signal(signal.SIGALRM, interrupt); signal.signal(signal.SIGTERM, interrupt); signal.alarm(60)
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    rows, nodes, total = [], 0, 0
    pending = [(META, 0)]
    if (ROOT / "actual").is_dir():
        pending.append((ROOT / "actual", 0))
    while pending:
        directory, depth = pending.pop()
        need(depth <= 12, "evidence depth cap")
        for path in sorted(directory.iterdir()):
            nodes += 1; need(nodes <= 2048, "evidence node cap")
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.append((path, depth + 1))
            else:
                _, pin = inspect(path, 67108864)
                total += pin["bytes"]; need(total <= 100663296, "evidence aggregate cap")
                rows.append({**pin, "relative_path": str(path.relative_to(ROOT))})
    rows.sort(key=lambda row: row["relative_path"])
    manifest = {"schema": "hepta.ndu.conditional-mcp.ci-evidence-manifest.v1",
                "run_key": CONF["run_key"], "source_commit": CONF["compiled_commit"],
                "worker_commit": os.environ["GITHUB_SHA"],
                "files": rows, "file_count_excluding_manifest": len(rows), "bytes_excluding_manifest": total,
                "package_bytes_excluded": True,
                "package_custody": "metadata/ORIGINAL_PACKAGE_CUSTODY.json",
                "original_package_artifact_id": CONF["package"]["artifact_id"],
                "no_new_executions": True, "credentials_or_signed_download_urls_included": False}
    manifest_pin = put(ROOT / "EVIDENCE_MANIFEST.json", encoded(manifest))
    destination = ROOT / "EVIDENCE.zip"
    with destination.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zipped:
            for row in rows:
                # Verify before reading the immutable original file into the evidence archive.
                pinned(row, 67108864)
                zipped.write(row["path"], row["relative_path"])
            zipped.write(manifest_pin["path"], "EVIDENCE_MANIFEST.json")
        stream.flush(); os.fsync(stream.fileno())
    fsync_dir(ROOT)
    expected = {row["relative_path"]: row for row in rows}
    expected["EVIDENCE_MANIFEST.json"] = manifest_pin
    with zipfile.ZipFile(destination) as checked:
        members = checked.infolist()
        need(len(members) == len(expected) and len({x.filename for x in members}) == len(expected)
             and {x.filename for x in members} == set(expected), "complete evidence ZIP member set")
        for member in members:
            fixed = expected[member.filename]
            need(not member.is_dir() and member.file_size == fixed["bytes"], "evidence member extent")
            digest, count = hashlib.sha256(), 0
            with checked.open(member) as stream:
                while raw := stream.read(262144):
                    count += len(raw); need(count <= fixed["bytes"], "evidence member grew")
                    digest.update(raw)
            need(count == fixed["bytes"] and digest.hexdigest() == fixed["sha256"],
                 "archived original evidence bytes differ from complete manifest")
    _, zip_pin = inspect(destination, 100663296)
    receipt = {"schema": "hepta.ndu.conditional-mcp.ci-evidence-archive.v1",
               "archive": zip_pin, "manifest": manifest_pin, "original_file_count": len(rows),
               "inline_cap_bytes": 4194304, "inline_complete": zip_pin["bytes"] <= 4194304,
               "scope": "Original preparation and actual-step evidence, with original package excluded and referenced by exact API/whole-byte identity. Never execute or replay these records."}
    put(ROOT / "ARCHIVE_RECEIPT.json", encoded(receipt))
    print("NDU_EVIDENCE_ARCHIVE " + json.dumps(receipt, sort_keys=True), flush=True)
    if receipt["inline_complete"]:
        # This is a byte-custody channel, not a second qualification or stdout reinterpretation.
        with destination.open("rb") as stream:
            index = 0
            while raw := stream.read(16384):
                print("NDU_EVIDENCE_CHUNK " + json.dumps({"index": index, "bytes": len(raw),
                      "sha256": sha(raw), "base64": base64.b64encode(raw).decode("ascii")},
                      sort_keys=True), flush=True)
                index += 1
        print("NDU_EVIDENCE_END " + json.dumps({"chunks": index, "archive": zip_pin},
              sort_keys=True), flush=True)

def main():
    global PHASE, ROOT, META
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("phase", choices=["prepare", "run", "archive"])
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    need(sys.platform == "linux", "Linux worker required")
    PHASE, ROOT = args.phase, args.root
    need(ROOT.is_absolute() and ROOT.parent.resolve(strict=True) == ROOT.parent and
         ROOT.name == "ndu-conditional-mcp-v4-once-20261129-cd3d", "fixed canonical private root")
    META = ROOT / "metadata"
    os.umask(0o077)
    try:
        if PHASE == "prepare":
            prepare(); return 0
        if PHASE == "run":
            return run_actual()
        archive_evidence(); return 0
    except BaseException as error:
        signal.alarm(0)
        failure = {"schema": "hepta.ndu.conditional-mcp.ci-phase-failure.v1", "phase": PHASE,
                   "run_key": CONF["run_key"], "error_type": type(error).__name__,
                   "reason": str(error) if isinstance(error, Rejected) else None,
                   "errno": getattr(error, "errno", None), "http_status": getattr(error, "code", None),
                   "elapsed_before_failure_publication_seconds": elapsed(),
                   "automatic_retry": False,
                   "traceback": traceback.format_exc().splitlines()[:-1],
                   "boundary": "Failure preserves the original attempt. Absence of a native terminal cannot be upgraded to success or a new retry key."}
        if META.exists():
            record(PHASE.upper() + "_FAILURE.json", failure)
        print(json.dumps({"phase": PHASE, "status": "FAILED_NO_RETRY",
                          "error_type": failure["error_type"], "reason": failure["reason"]}), flush=True)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
