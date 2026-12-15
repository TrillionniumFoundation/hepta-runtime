# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded byte transport only. No checkpoint, NumPy, RNG, or provider imports."""
from pathlib import Path, PurePosixPath
import hashlib, json, os, stat

def need(ok, message):
    if not ok:
        raise ValueError(message)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def parse(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def nonfinite(_):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)

def token(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def version(s):
    return {"dev": s.st_dev, "ino": s.st_ino, "mode": s.st_mode,
            "bytes": s.st_size, "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns}

def no_links(path):
    path = Path(path)
    need(path.is_absolute() and str(path) == str(Path(os.path.normpath(str(path)))), "absolute normalized path")
    for part in [*reversed(path.parents), path]:
        if part.exists() or part.is_symlink():
            need(not part.is_symlink(), "no path-component symlink")
    return path

def read(path, cap, pin=None):
    p = no_links(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap, "bounded regular file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(cap + 1)
        after = os.fstat(fd)
        need(token(before) == token(after) == token(p.lstat()) and len(raw) == before.st_size,
             "stable complete source bytes")
        if pin is not None:
            need(ident(raw) == pin, "exact whole-file identity")
        return raw, version(before)
    finally:
        os.close(fd)

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def mkdir(path):
    p = no_links(path)
    p.mkdir(mode=0o700, parents=False, exist_ok=False)
    syncdir(p.parent)
    syncdir(p)

def put(path, raw):
    p = no_links(path)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    no_links(p.parent)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    syncdir(p.parent)
    return ident(raw)

def safe(name):
    p = PurePosixPath(name)
    need(type(name) is str and bool(name) and "\\" not in name and "\0" not in name
         and not p.is_absolute() and str(p) == name
         and all(x not in ("", ".", "..") for x in p.parts), "safe regular member")
    return name


# Replaced once by the byte-only builder. This is metadata, never a model object.
CONFIG = __FROZEN_CONFIG__
import contextlib, io, platform, resource, runpy, signal, sys, tarfile, time, traceback, zipfile, zlib

def lower_limit(kind, soft, hard):
    old = resource.getrlimit(kind)
    need(old[1] == resource.RLIM_INFINITY or old[1] >= hard, "inherited hard resource bound supports FREEZE")
    resource.setrlimit(kind, (soft, hard))
    return list(old)

def current_runtime(root):
    py = CONFIG["python"]
    need(tuple(sys.version_info[:3]) == (3, 13, 18) and sys.byteorder == "little"
         and platform.machine() == "x86_64", "original observed CPython platform")
    executable = Path(sys.executable).resolve()
    need(executable == Path(py["path"]).resolve(), "exact current Python path")
    read(str(executable), 32 * 1024**2, {k: py[k] for k in ("bytes", "sha256")})
    need(0 in os.sched_getaffinity(0), "observed CPU0 remains available")
    os.sched_setaffinity(0, {0})
    before = {"AS": list(resource.getrlimit(resource.RLIMIT_AS)),
              "CPU": list(resource.getrlimit(resource.RLIMIT_CPU)),
              "FSIZE": list(resource.getrlimit(resource.RLIMIT_FSIZE))}
    vfs = os.statvfs(Path.cwd())
    unlimited_or_at_least = lambda value, lower: value == resource.RLIM_INFINITY or value >= lower
    evaluate_observation = {
        "schema": "fresh-freeze-preseed-evaluate-resource-observation-v1",
        "observed_before_wrapper_limit_reduction": True,
        "inherited_limits": before, "affinity_after_binding": sorted(os.sched_getaffinity(0)),
        "filesystem_available_bytes": vfs.f_bavail * vfs.f_frsize,
        "filesystem_block_bytes": vfs.f_frsize,
        "checks": {
            "AS_hard_permits_original2GiB": unlimited_or_at_least(before["AS"][1], 2 * 1024**3),
            "AS_soft_currently_at_least2GiB": unlimited_or_at_least(before["AS"][0], 2 * 1024**3),
            "CPU_hard_permits_resource_v2_500s": unlimited_or_at_least(before["CPU"][1], 500),
            "CPU_soft_currently_at_least499s": unlimited_or_at_least(before["CPU"][0], 499),
            "filesystem_reserve2GiB_observed": vfs.f_bavail * vfs.f_frsize >= 2 * 1024**3,
            "future_EVALUATE_custody_and_current_lease_admission_established": False},
        "current_source_declared_managed_FREEZE_timeout_seconds": 600,
        "existing_Router_static_Colab_wall_limit_seconds": 600,
        "resource_v2_EVALUATE_managed_timeout_seconds": 600,
        "status": "OBSERVED_RESOURCE_V2_FACTS_REQUIRES_ROOT_PRESEED_REVIEW",
        "no_seed_allowed_by_this_observation": True,
        "future_lease_capabilities_not_attested": True,
        "remaining": "Resource-v2 fits the unchanged600s Router gate. Root must verify the actual formal plan, complete EVALUATE output custody before the single entropy, and require fresh resource/profile admission on the later EVALUATE lease. No cross-lease capability guarantee or seed authorization is made here."}
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    effective = min([32 * 1024**2] + [x for x in (soft, hard) if x != resource.RLIM_INFINITY])
    evaluate_observation["effective_FSIZE_bytes"] = effective
    evaluate_observation["checks"]["effective_FSIZE_supports_science32MiB"] = effective >= 32 * 1024**2
    # Retain the original admission observations even when a later limit check refuses FREEZE.
    put(root / "PRESEED_EVALUATE_RESOURCE_OBSERVATION.json", canonical(evaluate_observation))
    need(effective >= 8 * 1024**2, "effective file limit supports bounded FREEZE transport")
    lower_limit(resource.RLIMIT_AS, 1024**3, 1024**3)
    lower_limit(resource.RLIMIT_CPU, 60, 61)
    resource.setrlimit(resource.RLIMIT_FSIZE, (effective, hard))
    for key in CONFIG["thread_environment"]:
        os.environ[key] = "1"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    return {"python": py, "version": list(sys.version_info[:3]), "affinity": sorted(os.sched_getaffinity(0)),
            "resource_limits_before": before,
            "resource_limits_effective": {
                "AS": list(resource.getrlimit(resource.RLIMIT_AS)),
                "CPU": list(resource.getrlimit(resource.RLIMIT_CPU)),
                "FSIZE": list(resource.getrlimit(resource.RLIMIT_FSIZE))},
            "NumPy_imported_for_this_FREEZE": False, "new_numerical_profile_observation": False,
            "evaluation_profile_is_prior_root_reviewed_contract": True,
            "preseed_evaluate_resource_observation": evaluate_observation}

def managed_input(cwd):
    mount = no_links(os.environ["HEPTA_PRIVATE_INPUT_ROOT"])
    need(mount.is_dir(), "managed private input mount exists")
    raw, _ = read(mount / "OWNER.json", 1024**2)
    obj = parse(raw)
    need(obj["schema"] == "hepta-colab-private-remote-owner-v1"
         and obj["remote_root"] == str(mount), "actual managed input owner")
    c = obj["context"]
    need(c["schema"] == "hepta-colab-private-input-context-v1"
         and c["task_id"] == CONFIG["request_id"]
         and c["account_identity_sha256"] == CONFIG["account_identity_sha256"],
         "same authorized qiqian task identity")
    need(type(c["job_id"]) is str and len(c["job_id"]) == 36
         and str(cwd) == "/content/hepta_jobs/" + c["job_id"] + "/work",
         "current managed job directory")
    need(obj["files"] == [{"name": CONFIG["input_name"], **CONFIG["input_pin"]}],
         "one exact original private input")
    body, v = read(mount / CONFIG["input_name"], 8 * 1024**2, CONFIG["input_pin"])
    return raw, body, v

def unpack(raw, destination):
    need(len(CONFIG["members"]) == 123, "exact123 input member count")
    decoded = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        members = archive.getmembers()
        need(len(members) == len(CONFIG["members"]), "fixed regular input set")
        total = 0
        for m in members:
            name = safe(m.name)
            need(name not in decoded and name in CONFIG["members"]
                 and m.isreg() and not m.issym() and not m.islnk()
                 and not m.pax_headers and m.sparse is None, "only expected original regular members")
            pin = CONFIG["members"][name]
            need(m.size == pin["bytes"] and 0 <= m.size <= 4 * 1024**2, "member bound")
            total += m.size
            need(total <= 8 * 1024**2, "complete logical input bound")
            stream = archive.extractfile(m)
            need(stream is not None, "member bytes")
            b = stream.read(m.size + 1)
            need(ident(b) == pin, "each complete original input identity")
            decoded[name] = b
    need(set(decoded) == set(CONFIG["members"]), "complete input member set")
    mkdir(destination)
    for name, raw_member in sorted(decoded.items()):
        put(destination / name, raw_member)
    return decoded

def verify_qualification_review(decoded, root):
    binding = CONFIG["qualification_binding"]
    carrier = CONFIG["qualification_root_review"]
    raw = carrier["content_utf8"].encode()
    need(ident(raw) == carrier["identity"], "exact original root qualification review")
    review = parse(raw)
    need(review["schema"] == "fresh32-v2-qualification-root-original-review-v1"
         and review["status"] == "PASS_ALL65_ORIGINALS_AND_SAME_SEAL18_CHECKS"
         and review["members"] == 65 and review["original_source_files_exact"] == 31
         and review["qualification_checks"] == 18
         and review["all_original_member_SHA_verified"] is True
         and review["original_archive_full_root_SHA_verified"] is True
         and review["formal_collect_release_completed"] is True
         and review["production_adoption"] is False, "root independently verified complete original65")
    need(review["source_seal"] == CONFIG["science_seal"]
         and review["original_absolute_root"] == CONFIG["qualification_original_root"]
         and review["original_child_evidence_directory"] == binding["directory"]
         and review["complete"] == binding["COMPLETE"]
         and review["result"] == binding["RESULTS"]
         and review["owner"] == binding["OWNER"], "actual same-seal original qualification chain")
    qroot = "qualification/"
    request_raw = decoded[qroot + "QUALIFY_REQUEST.json"]
    owner_raw = decoded[qroot + "qualify_attempt_v1/OWNER_RESULT.json"]
    complete_raw = decoded[qroot + "qualify_attempt_v1/evidence/COMPLETE.json"]
    result_raw = decoded[qroot + "qualify_attempt_v1/evidence/RESULTS.json"]
    need(review["request"] == ident(request_raw)
         and ident(owner_raw) == binding["OWNER"]
         and ident(complete_raw) == binding["COMPLETE"]
         and ident(result_raw) == binding["RESULTS"], "unchanged actual request owner and evidence bytes")
    owner, complete, result = parse(owner_raw), parse(complete_raw), parse(result_raw)
    need(owner["request"] == review["request"] and owner["stage"] == "QUALIFY"
         and owner["status"] == "CHILD_SUCCEEDED" and owner["child_started"] is True
         and owner["reaped"] is True and type(owner["exit_code"]) is int and owner["exit_code"] == 0
         and owner["child_evidence_directory"] == binding["directory"]
         and complete["results"] == binding["RESULTS"]
         and complete["status"] == result["status"] == "PASS_FRESH_HOLDOUT_PURE_LINKS"
         and result["source_seal"] == CONFIG["science_seal"]
         and result["protocol"] == CONFIG["science_protocol"]
         and result["counts"]["checks"] == 18, "historical completed original owner; not a new execution")
    need(sum(pin["bytes"] for name, pin in CONFIG["members"].items()
             if name.startswith(qroot)) == review["logical_bytes"], "complete original65 byte total")
    for name in CONFIG["science_files"]:
        need(decoded["source/" + name] == decoded[qroot + "source_v2/" + name],
             "current scientific source exactly equals actually qualified source")
    put(root / "ROOT_QUALIFICATION_REVIEW.original.json", raw)

def qualification_custody(decoded):
    old = no_links(CONFIG["qualification_original_root"])
    need(not old.exists(), "original historical evidence directory restored create-only")
    old.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    no_links(old.parent)
    mkdir(old)
    rows = {}
    prefix = "qualification/"
    for name, raw in sorted(decoded.items()):
        if not name.startswith(prefix):
            continue
        relative = safe(name[len(prefix):])
        put(old / relative, raw)
        read(old / relative, 1024**2, CONFIG["members"][name])
        rows[relative] = {"identity": CONFIG["members"][name], "absolute_path": str(old / relative)}
    need(len(rows) == 65, "all65 original qualification members restored")
    return {"schema": "fresh-freeze-prior-qualification-byte-custody-v1",
            "restored_original_absolute_root": str(old), "members": rows,
            "prior_execution_repeated": False, "new_qualification_calls": 0,
            "owner_request_evidence_bytes_changed": False,
            "old_PIDs_are_historical_not_current_process_authority": True,
            "authority": "completed original18-check execution plus root byte-readback; this operation only copies raw bytes"}

def original_main(source, module, argv, root, label):
    # Same sealed source, same __file__, original main; no function patch or source rewrite.
    old_argv, old_path = sys.argv, list(sys.path)
    try:
        sys.argv = [module, *argv]
        sys.path.insert(0, str(source))
        with (root / (label + ".stdout")).open("x") as out, (root / (label + ".stderr")).open("x") as err:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    runpy.run_path(str(source / module), run_name="__main__")
                finally:
                    out.flush()
                    err.flush()
                    os.fsync(out.fileno())
                    os.fsync(err.fileno())
    finally:
        sys.argv, sys.path[:] = old_argv, old_path
        syncdir(root)

def verify_scientific_completion(run_root, request_pin):
    owner_raw, _ = read(run_root / "OWNER_RESULT.json", 1024**2)
    o = parse(owner_raw)
    need(o["stage"] == "FREEZE" and o["status"] == "CHILD_SUCCEEDED"
         and o["request"] == request_pin and o["child_started"] is True
         and o["reaped"] is True and type(o["exit_code"]) is int and o["exit_code"] == 0
         and o["child_evidence_directory"] == str(run_root / "evidence"),
         "actual unchanged owner completed and reaped its one child")
    evidence = run_root / "evidence"
    complete_raw, _ = read(evidence / "COMPLETE.json", 1024**2)
    c = parse(complete_raw)
    result_raw, _ = read(evidence / "RESULTS.json", 2 * 1024**2, c["results"])
    result = parse(result_raw)
    manifest_raw, _ = read(evidence / "MANIFEST.json", 2 * 1024**2, c["manifest"])
    manifest = parse(manifest_raw)
    need(c["status"] == result["status"] == "COMPLETE_PRE_ENTROPY_FREEZE"
         and result["source_seal"] == CONFIG["science_seal"]
         and result["protocol"] == CONFIG["science_protocol"]
         and result["complete_fixed_models"] == 12 and result["unique_artifacts"] == 11
         and result["generation_authorized_by_this_receipt"] is False
         and result["counts"] == c["counts"], "original fixed FREEZE result")
    actual = set()
    total = 0
    for p in evidence.rglob("*"):
        need(not p.is_symlink(), "no output symlink")
        if p.is_file():
            actual.add(p.relative_to(evidence).as_posix())
    need(actual == set(manifest["files"]) | {"MANIFEST.json", "COMPLETE.json"},
         "all scientific outputs, no omitted members")
    for name, pin in manifest["files"].items():
        safe(name)
        read(evidence / name, 8 * 1024**2, pin)
        total += pin["bytes"]
    need(total == manifest["stored_bytes"], "original scientific byte totals")
    model_raw, _ = read(evidence / "MODEL_FREEZE.json", 2 * 1024**2, result["model_freeze"])
    model = parse(model_raw)
    binding_raw, _ = read(evidence / "INPUT_BINDING.json", 2 * 1024**2, result["input_binding"])
    binding = parse(binding_raw)
    need(model["entropy_draws"] == model["new_worlds"] == model["original_Actor_calls"] == model["new_H"] == 0
         and len(model["models"]) == 12 and model["unique_models"] == 11,
         "original12 labels11 artifacts and no new entropy or forward")
    need(binding["runtime_binding"] == CONFIG["runtime_binding"]
         and binding["numerical_profile_newly_observed_by_this_phase"] is False
         and binding["entropy_draws"] == binding["new_worlds"] == binding["new_forward"] == binding["DP"] == 0,
         "prior observed profile frozen, no false current numerical observation")
    return {"directory": str(evidence), "owner_path": str(run_root / "OWNER_RESULT.json"),
            "COMPLETE": ident(complete_raw), "RESULTS": ident(result_raw), "OWNER": ident(owner_raw),
            "MODEL_FREEZE": ident(model_raw), "INPUT_BINDING": ident(binding_raw),
            "manifest": ident(manifest_raw), "counts": result["counts"]}

def preserve(root, cwd):
    files = {}
    logical = 0
    for p in root.rglob("*"):
        need(not p.is_symlink(), "no retained link")
        if not p.is_file():
            continue
        name = safe(p.relative_to(root).as_posix())
        raw, _ = read(p, 8 * 1024**2)
        logical += len(raw)
        need(len(files) < 400 and logical <= 16 * 1024**2, "bounded complete originals archive")
        files[name] = raw
    path = cwd / CONFIG["archive_name"]
    ledger = {}
    with path.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for name, raw in sorted(files.items()):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                archive.writestr(info, raw)
                ledger[name] = {**ident(raw), "CRC32": zlib.crc32(raw) & 0xffffffff}
        stream.flush()
        os.fsync(stream.fileno())
    syncdir(cwd)
    raw_archive, _ = read(path, 16 * 1024**2)
    return {"identity": ident(raw_archive), "members": ledger, "logical_bytes": logical,
            "all_created_task_files_included": True, "raw_input_TAR_included": True,
            "logs_truncated": False, "no_download_receipts_excluded": True}

def main():
    begin = time.monotonic()
    cwd = no_links(Path.cwd().resolve())
    for name in (CONFIG["archive_name"], CONFIG["receipt_name"], CONFIG["work_name"]):
        need(not (cwd / name).exists(), "current task artifacts and claim create-only")
    root = cwd / CONFIG["work_name"]
    mkdir(root)
    state = {"schema": "fresh-freeze-managed-owner-v1", "request_id": CONFIG["request_id"],
             "status": "STARTED", "phase": "FREEZE", "source_seal": CONFIG["science_seal"],
             "original_owner_calls_attempted": 0, "materializer_calls_attempted": 0,
             "new_qualification_calls": 0, "new_entropy_draws": 0,
             "new_worlds_forward_DP_train_native": 0, "accepted_FREEZE": False,
             "scientific_binding": None, "error": None, "no_retry": True}
    put(root / "TRANSPORT_STARTED.json", canonical(state))
    def alarm(*_):
        raise TimeoutError("FREEZE transport owner acceptance deadline")
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(100)
    try:
        observed = current_runtime(root)
        put(root / "CURRENT_RUNTIME_METADATA.json", canonical(observed))
        managed_raw, raw_tar, src_version = managed_input(cwd)
        put(root / "MANAGED_OWNER.original.json", managed_raw)
        put(root / "INPUTS.original.tar", raw_tar)
        decoded = unpack(raw_tar, root / "payload")
        verify_qualification_review(decoded, root)
        put(root / "QUALIFICATION_CUSTODY.json", canonical(qualification_custody(decoded)))
        source = root / "payload/source"
        need(set(p.name for p in source.iterdir()) == set(CONFIG["science_files"]),
             "exact31 scientific source directory")
        for name, pin in CONFIG["science_files"].items():
            read(source / name, 1024**2, pin)
        prior_profile = parse(decoded["profile/NUMERIC_PROFILE.original.json"])
        root_review = parse(decoded["profile/ROOT_REVIEW.original.json"])
        need(prior_profile == CONFIG["runtime_binding"]["numerical_contract"]
             and root_review["status"] == "OBSERVED_PROFILE_ADMISSIBLE_FOR_PRESEED_FREEZE"
             and root_review["runtime_binding"] == CONFIG["runtime_binding"]
             and root_review["python_image"] == CONFIG["python"],
             "root-reviewed original profile and fixed future contract")
        context = parse(decoded["source/REQUEST_CONTEXT_TEMPLATE.json"])
        context.update(phase="FREEZE", source_directory=str(source), run_root=str(root / "freeze_attempt_v1"),
                       python=CONFIG["python"], CPU=0, dependency_paths=[],
                       qualification_binding=CONFIG["qualification_binding"], runtime_binding=CONFIG["runtime_binding"])
        context["execution_context"] = {"kind": "heptacompute-colab", "provider": "colab", "account": "qiqian",
            "managed_entry": CONFIG["managed_entry"], "route_receipt": ident(managed_raw),
            "production_adoption": False}
        for context_key, paths in CONFIG["role_members"].items():
            context[context_key] = {k: str(root / "payload" / member) for k, member in paths.items()}
        context_path = root / "FREEZE_CONTEXT.json"
        put(context_path, canonical(context))
        request_path = root / "FREEZE_REQUEST.json"
        state["materializer_calls_attempted"] = 1
        original_main(source, "materialize_request.py",
                      ["--context", str(context_path), "--output", str(request_path)], root, "materializer")
        request_raw, _ = read(request_path, 2 * 1024**2)
        request_pin = ident(request_raw)
        need(parse(request_raw)["phase"] == "FREEZE", "only requested scientific phase")
        put(root / "FREEZE_DISPATCH_INTENT.json", canonical({"request": request_pin,
            "source_owner": CONFIG["science_files"]["owner.py"], "mode": "unchanged original owner main in this process",
            "original_owner_calls": 1, "maximum_scientific_children": 1,
            "new_qualification_calls": 0, "no_entropy_EVALUATE_dispatch": True}))
        state["original_owner_calls_attempted"] = 1
        original_main(source, "owner.py",
                      ["--request", str(request_path), "--sha256", request_pin["sha256"],
                       "--bytes", str(request_pin["bytes"])], root, "owner")
        state["scientific_binding"] = verify_scientific_completion(Path(context["run_root"]), request_pin)
        need(time.monotonic() - begin <= 100, "transport scientific acceptance deadline")
        state["accepted_FREEZE"] = True
        state["source_input_version"] = src_version
    except BaseException as exc:
        state["error"] = {"type": type(exc).__name__, "message": str(exc),
                          "traceback": traceback.format_exc(limit=20)}
    finally:
        signal.alarm(0)
    # The unchanged owner performs kill/wait for its child. This wrapper never retries that child.
    # If an exceptional infrastructure kill interrupts the owner, missing final authority remains UNKNOWN.
    state["status"] = "COMPLETE_FREEZE_AWAITING_ROOT_REVIEW" if state["accepted_FREEZE"] else "FAILED_OR_UNOBSERVED_NO_RETRY"
    state["acceptance_elapsed_seconds"] = time.monotonic() - begin
    put(root / "TRANSPORT_RESULT.json", canonical(state))
    archive = None
    archive_error = None
    try:
        archive = preserve(root, cwd)
    except BaseException as exc:
        archive_error = {"type": type(exc).__name__, "message": str(exc),
                         "traceback": traceback.format_exc(limit=12)}
    accepted = state["accepted_FREEZE"] and archive_error is None and time.monotonic() - begin <= 150
    receipt = {"schema": "fresh-freeze-managed-artifact-v1",
        "status": "COMPLETE_FREEZE_COLLECT_REQUIRED" if accepted else "FAILED_OR_UNOBSERVED_NO_RETRY",
        "request_id": CONFIG["request_id"], "transport_state": state,
        "archive": archive, "archive_error": archive_error,
        "complete_artifact_readback_still_required": True,
        "ENTROPY_EVALUATE_authorized": False, "production_adoption": False,
        "owner_local_directory": str(root), "preserved_original_qualification_directory": CONFIG["qualification_original_root"],
        "finalization_elapsed_seconds": time.monotonic() - begin,
        "platform_managed_timeout_seconds": 600, "archive_cap_bytes": 16 * 1024**2,
        "platform_FSIZE_not_raised": True, "one_attempt_only": True}
    raw_receipt = canonical(receipt)
    need(len(raw_receipt) <= 1024**2, "bounded complete member receipt")
    put(cwd / CONFIG["receipt_name"], raw_receipt)
    print(json.dumps({"status": receipt["status"], "receipt": ident(raw_receipt),
                      "archive": None if archive is None else archive["identity"]}, sort_keys=True), flush=True)
    if not accepted:
        raise RuntimeError("FREEZE failed or unobserved; preserve original attempt and inspect, never retry")
if __name__ == "__main__":
    main()
