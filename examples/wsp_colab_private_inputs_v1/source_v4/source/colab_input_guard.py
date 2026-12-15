# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Embedded cloud-side input gate; contains no API client or credentials."""

def _hepta_colab_input_main(declaration, encoded_source):
    import base64, hashlib, json, os, pathlib, runpy, stat, sys, tempfile

    def fail(code):
        raise RuntimeError(code)
    def sha(raw):
        return hashlib.sha256(raw).hexdigest()
    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                fail("HEPTA_INPUT_DUPLICATE_JSON")
            out[k] = v
        return out
    def parse(raw):
        return json.loads(raw, object_pairs_hook=unique)
    def stable(st):
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    def directory(path):
        p = pathlib.PurePosixPath(path)
        if not p.is_absolute() or any(x in ("", ".", "..") for x in p.parts[1:]):
            fail("HEPTA_INPUT_DIRECTORY_PATH")
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in p.parts[1:]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=fd)
                os.close(fd)
                fd = nxt
            return fd
        except BaseException:
            os.close(fd)
            raise
    def original(dirfd, name, cap, expected=None):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
        try:
            first = os.fstat(fd)
            if (not stat.S_ISREG(first.st_mode) or first.st_nlink != 1
                    or first.st_uid != os.geteuid() or not 0 <= first.st_size <= cap):
                fail("HEPTA_INPUT_FILE_UNSAFE")
            h, count, parts = hashlib.sha256(), 0, []
            with os.fdopen(os.dup(fd), "rb") as f:
                while True:
                    chunk = f.read(1048576)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > cap:
                        fail("HEPTA_INPUT_FILE_LIMIT")
                    h.update(chunk)
                    if expected is None:
                        parts.append(chunk)
            current = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if stable(first) != stable(os.fstat(fd)) or stable(first) != stable(current):
                fail("HEPTA_INPUT_FILE_CHANGED")
            if count != first.st_size:
                fail("HEPTA_INPUT_FILE_SIZE")
            if expected is not None:
                if count != expected["bytes"] or h.hexdigest() != expected["sha256"]:
                    fail("HEPTA_INPUT_FILE_HASH")
                return {"name": name, "bytes": count, "sha256": h.hexdigest()}
            return b"".join(parts)
        finally:
            os.close(fd)

    # The provider's immutable original request is beside its original code.py,
    # outside the user working directory. It binds this exact job and code.
    wrapper = pathlib.Path(__file__).absolute()
    jobfd = directory(str(wrapper.parent))
    try:
        request = parse(original(jobfd, "request.json", 65536))
        wrapper_raw = original(jobfd, wrapper.name, 262144)
    finally:
        os.close(jobfd)
    root = declaration["remote_root"]
    rootfd = directory(root)
    try:
        owner = parse(original(rootfd, "OWNER.json", 65536))
        c = owner["context"]
        if (owner.get("schema") != "hepta-colab-private-remote-owner-v1"
                or owner.get("remote_root") != root
                or owner.get("files") != declaration["files"]
                or c.get("task_id") != declaration["task_id"]
                or c.get("task_intent_sha256") != declaration["intent_sha256"]
                or c.get("manifest_sha256") != declaration["manifest_sha256"]
                or c.get("code_sha256") != sha(wrapper_raw)):
            fail("HEPTA_INPUT_OWNER_MISMATCH")
        for key in ("job_id", "payload_sha256", "endpoint", "kernel_id", "session_id"):
            if c.get(key) != request.get(key) or not c.get(key):
                fail("HEPTA_INPUT_ORIGINAL_JOB_MISMATCH")
        if request.get("code_sha256") != sha(wrapper_raw):
            fail("HEPTA_INPUT_ORIGINAL_CODE_MISMATCH")
        names = set(os.listdir(rootfd))
        expected_names = {"OWNER.json"} | {x["name"] for x in declaration["files"]}
        if names != expected_names:
            fail("HEPTA_INPUT_MEMBER_SET")
        checked = [original(rootfd, r["name"], r["bytes"], r)
                   for r in declaration["files"]]
    finally:
        os.close(rootfd)

    attestation = {
        "schema": "hepta-colab-input-attestation-v1",
        "request_id": declaration["task_id"],
        "intent_sha256": declaration["intent_sha256"],
        "manifest_sha256": declaration["manifest_sha256"],
        "remote_root": root, "files": checked,
        "job_id": request["job_id"], "payload_sha256": request["payload_sha256"],
        "endpoint": request["endpoint"], "kernel_id": request["kernel_id"],
        "session_id": request["session_id"],
        "all_file_bytes_verified": True, "before_task_execution": True,
        "exclusive_namespace_required": True,
    }
    target = pathlib.Path.cwd() / "hepta-input-attestation.json"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(json.dumps(attestation, sort_keys=True,
                               separators=(",", ":")).encode() + b"\n")
            f.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    source = base64.b64decode(encoded_source, validate=True)
    if sha(source) != declaration["original_source_sha256"]:
        fail("HEPTA_INPUT_ORIGINAL_SOURCE_HASH")
    prior = os.environ.get("HEPTA_PRIVATE_INPUT_ROOT")
    os.environ["HEPTA_PRIVATE_INPUT_ROOT"] = root
    try:
        with tempfile.TemporaryDirectory(prefix="hepta-colab-private-source-") as tmp:
            original_path = pathlib.Path(tmp) / "source.py"
            fd = os.open(original_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb", closefd=False) as f:
                    f.write(source); f.flush(); os.fsync(fd)
            finally:
                os.close(fd)
            sys.argv = [str(original_path)]
            runpy.run_path(str(original_path), run_name="__main__")
    finally:
        if prior is None:
            os.environ.pop("HEPTA_PRIVATE_INPUT_ROOT", None)
        else:
            os.environ["HEPTA_PRIVATE_INPUT_ROOT"] = prior

