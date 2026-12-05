"""Overlap independent current-run artifact inputs and exact prepared-source restoration.

Every original payload is downloaded and decoded in full. Only the original
restore command runs; native collection and Python dependency installation
remain later workflow steps. This module shares the caller's absolute job
deadline and owns all Git/API/download/restore children with the original Owner.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import zipfile

PROFILE = "hepta.runtime.collector-input-overlap.v1"
GROUPS = ("storage", "batch_planning", "batch_effects", "text", "shell",
          "view_components", "view", "json", "execution", "config", "system")
OWNER_GROUPS = ("view", "system")
MAX_DOWNLOADS = 5
MAX_API_BYTES = 2 << 20
MAX_DECODED_BYTES = 16 << 30
CLEANUP_SECONDS = 3
RESTORE_SOURCE = ".github/scripts/hia_native_prepare_transport.py"
OWNER_SOURCE = ".github/scripts/hia_native_prepare.py"
SOURCE_PAIR = ".github/scripts/hia_native_prepare_source_pair.py"


def require(value, message):
    if not value:
        raise ValueError(message)


def physical(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def base_identity(s):
    return physical(s)[:6]


def artifact_plan(scope, temporary):
    """Use the exact original names and destination paths, without wildcard merging."""
    stem = scope["runtime"] + "-" + scope["invocation"]
    rows = [
        {"key": "prepared-source", "name": "hia-native-prepared-source-" + stem,
         "output": str(temporary / "hia-native-prepared-source")},
        {"key": "build", "name": "hia-native-build-" + stem,
         "output": str(temporary / "hia-runtime-native")},
        {"key": "toolchain", "name": "hia-native-toolchain-" + stem,
         "output": str(temporary / "hia-native-toolchain")},
    ]
    rows += [{"key": "shard-" + group, "name": "hia-native-shard-" + stem + "-" + group,
              "output": str(temporary / "hia-native-shards" / ("hia-native-shard-" + stem + "-" + group))}
             for group in GROUPS]
    rows += [{"key": "owner-" + group, "name": "hia-native-partition-owner-" + stem + "-" + group,
              "output": str(temporary / "hia-native-partition-owners" /
                            ("hia-native-partition-owner-" + stem + "-" + group))}
             for group in OWNER_GROUPS]
    require(len(rows) == len({r["name"] for r in rows}) == 16
            and len({r["output"] for r in rows}) == 16, "exact sixteen disjoint payloads required")
    return rows


def bind_artifacts(run, listing, scope, context, planned):
    require(type(run) is dict and type(run.get("id")) is int and run["id"] == context["run_id"]
            and type(run.get("run_attempt")) is int and run["run_attempt"] == context["attempt"]
            and run.get("head_sha") == context["head_sha"]
            and run.get("repository", {}).get("full_name") == context["repository"]
            and run.get("status") == "in_progress" and run.get("conclusion") is None,
            "current run, attempt, event source or active state differs")
    require(type(listing) is dict and type(listing.get("total_count")) is int
            and 0 < listing["total_count"] <= 100
            and type(listing.get("artifacts")) is list
            and len(listing["artifacts"]) == listing["total_count"],
            "complete unpaginated current artifact list required")
    artifacts = listing["artifacts"]
    require(all(type(r) is dict and type(r.get("id")) is int and r["id"] > 0
                and type(r.get("name")) is str for r in artifacts)
            and len({r["id"] for r in artifacts}) == len(artifacts), "unique actual artifact IDs required")
    names = [r["name"] for r in planned]
    prefix = scope["runtime"] + "-" + scope["invocation"] + "-"
    for kind, groups in (("hia-native-shard-", GROUPS), ("hia-native-partition-owner-", OWNER_GROUPS)):
        actual = [r["name"] for r in artifacts if r["name"].startswith(kind + prefix)]
        require(sorted(actual) == sorted(kind + prefix + g for g in groups),
                "current partition payload domain differs: " + kind)
    selected = []
    for expected in planned:
        matched = [r for r in artifacts if r["name"] == expected["name"]]
        require(len(matched) == 1, "missing or ambiguous current artifact: " + expected["name"])
        row = matched[0]
        require(type(row.get("size_in_bytes")) is int and 0 < row["size_in_bytes"] <= MAX_DECODED_BYTES
                and type(row.get("digest")) is str
                and re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"])
                and row.get("expired") is False
                and type(row.get("workflow_run", {}).get("id")) is int
                and row["workflow_run"]["id"] == context["run_id"]
                and row["workflow_run"].get("head_sha") == context["head_sha"],
                "complete artifact pin or current run provenance differs")
        selected.append({**expected, "id": row["id"], "bytes": row["size_in_bytes"],
                         "sha256": row["digest"][7:], "original_api": row})
    return selected


def restore_arguments(workspace, temporary, scope, environment):
    source_sha = environment.get("HIA_READER_PREPARED_SOURCE_SHA256")
    require(type(source_sha) is str and re.fullmatch("[0-9a-f]{64}", source_sha)
            and set(source_sha) != {"0"}, "complete prepared-source output pin required")
    # These are the original workflow's argv words, including its relative
    # program path and its unchanged input/output/invocation options.
    return ["python3", "-I", "-B", "runtime/" + RESTORE_SOURCE, "restore",
            "--source", str(workspace / "runtime"),
            "--output", str(temporary / "hia-historical-public58"),
            "--artifact", str(temporary / "hia-native-prepared-source"),
            "--invocation", scope["invocation"], "--expected-sha256", source_sha,
            "--prepared-sha256", scope["prepared_sha256"]]


class ChildFailure(RuntimeError):
    def __init__(self, row):
        self.row = row
        super().__init__(row["name"] + " returned " + repr(row["returncode"]))


class Pool:
    """One original Owner, five network children and at most one source restorer."""
    def __init__(self, module, stage, workspace, deadline, readers):
        self.module, self.stage, self.workspace = module, stage, workspace
        self.deadline, self.readers = deadline, readers
        self.owner = module.Owner()
        self.rows, self.launched, self.descriptors, self.watching = [], {}, {}, {}
        self.closed = False
        self.cleanup_result = None

    def check(self, *, reserve_cleanup=True):
        self.stage.verify()
        self.owner.tick()
        if self.owner.interrupted:
            raise InterruptedError("current input owner received signal " + str(self.owner.interrupted))
        # The original three-second cleanup belongs inside the one job clock.
        limit = self.deadline - CLEANUP_SECONDS if reserve_cleanup else self.deadline
        require(time.monotonic() < limit, "original collector job has no remaining input/cleanup time")
        for name, row in tuple(self.watching.items()):
            child = self.launched[name]
            if child.returncode is not None and row["returncode"] is None:
                row.update(returncode=child.returncode, finished_at_ns=time.monotonic_ns())
            for suffix, maximum in (("stdout", row["stdout_limit"]), ("stderr", MAX_API_BYTES)):
                held = self.descriptors.get((row["name"], suffix))
                if held is None:
                    continue
                fd, identity = held
                actual = os.fstat(fd)
                named = os.stat(row["name"] + "." + suffix, dir_fd=self.stage.fd, follow_symlinks=False)
                require(base_identity(actual) == identity == base_identity(named)
                        and 0 <= actual.st_size <= named.st_size <= maximum,
                        "current child stream identity or complete extent differs")
            if child.returncode not in (None, 0):
                raise ChildFailure(row)
            if child.returncode == 0:
                del self.watching[name]
        return limit - time.monotonic()

    def launch(self, name, command, *, stdout_limit=MAX_API_BYTES, env=None):
        self.check()
        require(re.fullmatch("[a-z0-9_-]+", name) and name not in self.launched,
                "one unique ordinary current child name required")
        row = {"name": name, "command": list(command), "cwd": str(self.workspace),
               "started_at_ns": time.monotonic_ns(), "pid": None, "start_ticks": None,
               "returncode": None, "stdout_limit": stdout_limit}
        self.rows.append(row)
        before = set(self.owner.processes)
        first, child = None, None
        try:
            child = self.owner.launch(name, command, self.stage.path, cwd=self.workspace, env=env)
        except BaseException as error:
            first = error
        try:
            born = set(self.owner.processes) - before
            require(len(born) <= 1, "one direct child registration per original launch required")
            if born:
                child = self.owner.processes[born.pop()]
                self.launched[name] = child
                self.watching[name] = row
                actual = self.module.proc_table().get(child.pid)
                require(actual is not None and actual["ppid"] == os.getpid(), "actual direct child birth required")
                row.update(pid=child.pid, start_ticks=actual["start_ticks"], ppid=actual["ppid"],
                           pidfd_registered=child.pid in self.owner.direct_pidfds)
            for suffix in ("stdout", "stderr"):
                fd = os.open(name + "." + suffix, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=self.stage.fd)
                # Own the descriptor before any later stat/predicate can fail.
                self.descriptors[(name, suffix)] = fd, None
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "original child stream is not ordinary")
                self.descriptors[(name, suffix)] = fd, base_identity(info)
        except BaseException as error:
            if first is None:
                first = error
            else:
                BaseException.add_note(first, "retained current child identity: " + repr(error))
        if first is not None:
            raise first
        require(child is not None and self.launched.get(name) is child, "registered current child absent")
        return row

    def wait(self, name):
        while self.launched[name].returncode is None:
            self.check()
            time.sleep(.01)
        self.check()
        return next(row for row in self.rows if row["name"] == name)

    def command(self, name, command, *, env=None):
        self.launch(name, command, env=env)
        row = self.wait(name)
        raw = self.stage.read(name + ".stdout", limit=MAX_API_BYTES)
        row["complete_stdout"] = self.readers.pin(raw)
        row["complete_stderr"] = self.readers.pin(self.stage.read(name + ".stderr", limit=MAX_API_BYTES))
        return raw

    def remaining(self):
        # The unchanged full ZIP/CRC/independent payload reader calls this
        # between all chunks, so another failed child aborts extraction too.
        return self.check()

    def cleanup(self):
        require(self.cleanup_result is None, "the original input Owner cleanup is single-use")
        self.cleanup_result = self.owner.cleanup()
        require(self.cleanup_result["complete"] and self.cleanup_result["observed_echild"]
                and self.cleanup_result["remaining_children"] == []
                and self.cleanup_result["errors"] == [], "current input owner did not fully reap")
        require(time.monotonic() < self.deadline, "cleanup returned after the original whole-job deadline")
        return self.cleanup_result

    def close(self):
        if self.closed:
            return
        self.closed = True
        first = None
        for fd, _identity in self.descriptors.values():
            try:
                os.close(fd)
            except BaseException as error:
                if first is None:
                    first = error
        self.descriptors.clear()
        try:
            self.owner.close()
        except BaseException as error:
            if first is None:
                first = error
        if first is not None:
            raise first


def owned_authority(contract, pool, root, commit, names, read_regular):
    class Authority(contract.GitAuthority):
        def git(self, *args):
            command = ["git", "--no-replace-objects", "-C", str(self.root), *args]
            env = dict(os.environ)
            env.update(LC_ALL="C", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_SYSTEM="/dev/null",
                       GIT_CONFIG_GLOBAL="/dev/null", GIT_NO_LAZY_FETCH="1")
            raw = pool.command("git-" + str(sum(row["name"].startswith("git-") for row in pool.rows)),
                               command, env=env)
            require(len(raw) <= MAX_API_BYTES, "bounded complete admitted Git result required")
            return raw
    return Authority(root, commit, names, pool.deadline, read_regular)


def api(pool, contract, name, endpoint):
    command = ["gh", "api", "repos/" + contract.REPOSITORY + "/" + endpoint]
    raw = pool.command(name, command)
    return contract.strict_json(raw), pool.readers.pin(raw)


def complete_streams(pool):
    """Full raw stream pins, including every complete original ZIP."""
    result = {}
    for row in pool.rows:
        for suffix in ("stdout", "stderr"):
            name = row["name"] + "." + suffix
            fd, expected = pool.descriptors[(row["name"], suffix)]
            before = os.fstat(fd)
            require(base_identity(before) == expected, "retained child stream was replaced")
            os.lseek(fd, 0, os.SEEK_SET)
            digest, size = hashlib.sha256(), 0
            while True:
                require(time.monotonic() < pool.deadline, "job expired during complete stream readback")
                raw = os.read(fd, 1 << 20)
                if not raw:
                    break
                size += len(raw);digest.update(raw)
            require(size == before.st_size and physical(before) == physical(os.fstat(fd))
                    == physical(os.stat(name, dir_fd=pool.stage.fd, follow_symlinks=False)),
                    "retained complete child stream changed during readback")
            result[name] = {"bytes": size, "sha256": digest.hexdigest(), "stat": list(physical(before))}
    return result


def declared_extent(path, item, allowance, pool):
    """Bound all decoded bytes before creating any member of the next payload."""
    pool.remaining()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as held:
        before = os.fstat(held.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size == item["bytes"], "bounded complete input ZIP required")
        with zipfile.ZipFile(held) as zipped:
            entries = zipped.infolist()
            require(0 < len(entries) <= 1000000, "bounded complete input directory required")
            logical = sum(row.file_size for row in entries)
            require(0 <= logical <= allowance, "combined decoded input bound would be exceeded")
        require(physical(before) == physical(os.fstat(held.fileno()))
                == physical(Path(path).lstat()), "input ZIP changed while bounding decoded bytes")
    pool.remaining()
    return logical


def run(contract, readers, transport, source_pair, stage, deadline, workspace, temporary,
        scope, environment, names, expected_implementation):
    """Run only original input transport/restoration; keep all later admissions serial."""
    started = time.monotonic()
    owner_path = workspace / "runtime" / OWNER_SOURCE
    owner_raw = readers.read_regular(owner_path, limit=2 << 20)
    module, owner_identity = source_pair.load_owner(owner_raw, owner_path)
    readers.original_owner(module.Owner, owner_raw, expected_owner=readers.pin(owner_raw))
    pool, authority, first = None, None, None
    input_directories = []
    report = {"profile": PROFILE, "status": "HOLD", "absolute_deadline_monotonic": deadline,
              "original_whole_job_seconds": 900, "cleanup_seconds": 3,
              "cleanup_reserved_within_job": True, "fresh_stage_budget_created": False,
              "original_owner": owner_identity, "source_control_or_native_execution_added": False,
              "artifacts": [], "restore": None, "error": None}
    def fail(error, boundary):
        nonlocal first
        import traceback
        row = {"boundary": boundary, "type": type(error).__name__, "message": str(error),
               "traceback": "".join(traceback.format_exception(type(error), error, error.__traceback__))}
        if first is None:
            first = error;report["error"] = row
        else:
            report.setdefault("additional_errors", []).append(row)
    try:
        pool = Pool(module, stage, workspace, deadline, readers)
        authority = owned_authority(contract, pool, workspace / "runtime", scope["runtime"], names, readers.read_regular)
        require(authority.raws[OWNER_SOURCE] == owner_raw, "actual compiled Owner differs from current full Git source")
        require(all(authority.raws[name] == raw for name, raw in expected_implementation.items()),
                "compiled input implementation differs from full current Git source")
        before = {}
        for name in names:
            raw, identity = source_pair.read_regular(authority.root / name)
            before[name] = {"pin": readers.pin(raw), "stat": list(identity)}
        report.update(runtime_tree=authority.tree, implementation_before=before)
        context = contract.context(environment)
        run_value, run_pin = api(pool, contract, "run-api",
            "actions/runs/" + str(context["run_id"]) + "/attempts/" + str(context["attempt"]))
        listing, listing_pin = api(pool, contract, "artifacts-api",
            "actions/runs/" + str(context["run_id"]) + "/artifacts?per_page=100")
        planned = artifact_plan(scope, temporary)
        admitted = bind_artifacts(run_value, listing, scope, context, planned)
        report.update(run_api=run_pin, artifact_list_api=listing_pin, admitted_artifacts=admitted)
        # These two parent directories are exactly the old merge-multiple:false
        # destinations. Each selected artifact creates its distinct child root.
        for name in ("hia-native-shards", "hia-native-partition-owners"):
            parent = readers.Directory(temporary)
            input_directories.append(parent)
            os.mkdir(name, 0o755, dir_fd=parent.fd)
            parent.verify()
            created = readers.Directory(temporary / name)
            input_directories.append(created)
            require(stat.S_IMODE(os.fstat(created.fd).st_mode) == 0o755,
                    "original download destination directory mode differs")
        queue, active, complete = list(admitted), {}, {}
        restore_row = None
        decoded = 0
        def fill_downloads():
            running = sum(pool.launched["download-" + key].returncode is None for key in active)
            while queue and running < MAX_DOWNLOADS:
                item = queue.pop(0)
                row = pool.launch("download-" + item["key"],
                    ["gh", "api", "repos/" + contract.REPOSITORY + "/actions/artifacts/" + str(item["id"]) + "/zip"],
                    stdout_limit=item["bytes"])
                active[item["key"]] = item
                row["artifact"] = {k: item[k] for k in ("id", "name", "bytes", "sha256", "output")}
                running += 1
        while queue or active or restore_row is None or pool.launched[restore_row["name"]].returncode is None:
            pool.check()
            fill_downloads()
            for key in tuple(active):
                item = active[key];name = "download-" + key
                if pool.launched[name].returncode is None:
                    continue
                pool.wait(name)
                archive = stage.path / (name + ".stdout")
                # Refill only network slots; completed archives remain separate
                # full inputs until their serial held-FD decoder finishes.
                fill_downloads()
                logical = declared_extent(archive, item, MAX_DECODED_BYTES - decoded, pool)
                # The exact original held-FD transport decoder independently
                # hashes the entire ZIP twice, all CRCs and all actual payload
                # files. The only transport successor is root mode 0755.
                inventory, readback = transport.extract_payload(archive, item, Path(item["output"]), pool)
                require(readback["bytes"] == logical, "actual full decoded extent differs from its bound")
                decoded += readback["bytes"]
                require(decoded <= MAX_DECODED_BYTES, "complete combined decoded input bound exceeded")
                record = {"artifact": item, "inventory": inventory, "readback": readback,
                          "completed_at_ns": time.monotonic_ns(), "directory_mode": 0o755}
                report["artifacts"].append(record)
                complete[key] = record;del active[key]
                if key == "prepared-source":
                    command = restore_arguments(workspace, temporary, scope, environment)
                    restore_row = pool.launch("restore-prepared-source", command)
                    report["restore"] = restore_row
            if queue or active or restore_row is None or pool.launched[restore_row["name"]].returncode is None:
                time.sleep(.01)
        require(set(complete) == {r["key"] for r in admitted} and restore_row is not None,
                "all sixteen original payloads and exact source restore must finish")
        pool.wait(restore_row["name"])
        require(pool.owner.observed_echild, "input children or descendants remain before original admissions")
        authority.verify()
        after = {}
        for name in names:
            raw, identity = source_pair.read_regular(authority.root / name)
            after[name] = {"pin": readers.pin(raw), "stat": list(identity)}
        require(before == after, "current implementation bytes or nine physical fields changed")
        report.update(implementation_after=after, decoded_bytes=decoded, output_paths=planned)
    except BaseException as error:
        fail(error, "input_transport_restore_or_source_admission")
    finally:
        if pool is not None:
            try:
                report["registered_processes"] = [{"pid": pid, "command": child.args,
                    "direct_pidfd_registered": pid in pool.owner.direct_pidfds}
                    for pid, child in pool.owner.processes.items()]
                report["cleanup"] = pool.cleanup()
            except BaseException as error:
                fail(error, "single_original_input_owner_cleanup")
            finally:
                report["cleanup"] = pool.cleanup_result
            try:
                report["children"] = pool.rows
                report["owner_events"] = pool.owner.events
                report["interrupted_signal"] = pool.owner.interrupted
                for row in pool.rows:
                    child = pool.launched.get(row["name"])
                    if child is not None:
                        row["returncode"] = child.returncode
                report["streams"] = complete_streams(pool)
            except BaseException as error:
                fail(error, "complete_raw_input_stream_retention")
            finally:
                try:pool.close()
                except BaseException as error:fail(error, "owned_input_descriptor_close")
        for directory in reversed(input_directories):
            try:directory.close()
            except BaseException as error:fail(error, "owned_input_directory_close")
    report["elapsed_seconds"] = time.monotonic() - started
    if first is None:
        require(time.monotonic() < deadline, "input stage closed after the original job deadline")
        report["status"] = "COMPLETE_CURRENT_INPUTS"
    # The gate persists this full result before it can publish inputs success.
    return (0 if first is None else 1), report
