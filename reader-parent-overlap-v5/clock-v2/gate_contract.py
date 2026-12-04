"""Bind the explicit original-reader profile to its admitted Git source and job.

Copyright (c) 2026 Muvon Un Limited.
This module supplies no fresh stage budget. A missing or ambiguous Actions
clock is a refusal. Git authority comes from the already admitted workflow
input, so no generated Owner pin is embedded in its own source relation.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import time
import urllib.request

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
JOB_ID = "native_collect"
JOB_NAME = ("Original Runtime native and eight full original groups / "
            "Admit every native partition and seal original inputs")
JOB_SECONDS = 900
REQUEST_SECONDS = 15
MAX_API_BYTES = 2 << 20
OWNER_PATH = ".github/scripts/hia_native_prepare.py"
OWNER_METHODS = ("__init__", "on_signal", "launch", "observe", "reap", "tick", "cleanup", "close")
OWNER_SEGMENTS = {
    "Owner": {"bytes": 6623, "sha256": "d5a688c6a48b9fb20ce7119917834dcb0e37792f6222d25986ab3b958f67a947"},
    "proc_table": {"bytes": 427, "sha256": "c8263fbca518b69990d251cca7ec700b1220dc7744bda140a6d8cf770ed2cfe3"},
    "require": {"bytes": 86, "sha256": "3fdec831bc6a8b34347d709354ae8fde3c062ad2c902f070ba93171e01685951"},
}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate clock JSON field")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite clock JSON value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{40}", value) is not None and set(value) != {"0"}


def timestamp(value):
    require(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value),
            "Actions job start must be an explicit UTC second")
    return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def context(environment):
    require(environment.get("GITHUB_REPOSITORY") == REPOSITORY
            and environment.get("GITHUB_JOB") == JOB_ID,
            "reader clock is restricted to the original collector job")
    values = {}
    for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        raw = environment.get(name)
        require(type(raw) is str and re.fullmatch("[1-9][0-9]*", raw), "exact run and attempt are required")
        values[name] = int(raw)
    head = environment.get("GITHUB_SHA")
    runner = environment.get("RUNNER_NAME")
    require(sha(head) and type(runner) is str and runner and "\n" not in runner,
            "exact current run head and runner are required")
    return {"repository": REPOSITORY, "job_id": JOB_ID, "job_name": JOB_NAME,
            "run_id": values["GITHUB_RUN_ID"], "attempt": values["GITHUB_RUN_ATTEMPT"],
            "head_sha": head, "runner_name": runner}


def derive_clock(raw, http_date, age, expected, sent, received):
    """Use the request origin and a conservative server second, never local UTC.

    A response Date is the server's integer-second floor. Debiting Date + 1
    from started_at is conservative even if the network response is delayed:
    the resulting deadline is anchored at the earlier request-start monotonic
    instant. Neither transfer time nor the earlier job steps is a new budget.
    """
    require(type(sent) in (int, float) and type(received) in (int, float)
            and math.isfinite(sent) and math.isfinite(received)
            and 0 <= received - sent <= REQUEST_SECONDS,
            "clock transfer exceeded its single bounded request")
    require(type(raw) is bytes and 0 < len(raw) <= MAX_API_BYTES, "complete bounded jobs response required")
    require(age in (None, "0"), "a cached Actions clock cannot create a fresh allowance")
    require(type(http_date) is str and http_date, "Actions clock lacks its HTTP Date")
    date = parsedate_to_datetime(http_date)
    require(date.tzinfo is not None and date.utcoffset().total_seconds() == 0
            and date.microsecond == 0, "Actions HTTP Date must have UTC second precision")
    server_second = int(date.timestamp())
    value = strict_json(raw)
    require(type(value) is dict and type(value.get("total_count")) is int
            and type(value.get("jobs")) is list
            and 1 <= value["total_count"] <= 100 and len(value["jobs"]) == value["total_count"],
            "the complete current attempt job list is required without pagination")
    require(all(type(row) is dict and type(row.get("id")) is int for row in value["jobs"])
            and len({row["id"] for row in value["jobs"]}) == len(value["jobs"]),
            "Actions job IDs must be unique")
    matches = [row for row in value["jobs"] if row.get("name") == expected["job_name"]]
    require(len(matches) == 1, "the exact collector job is missing or ambiguous")
    job = matches[0]
    require(job.get("run_id") == expected["run_id"] and job.get("run_attempt") == expected["attempt"]
            and job.get("head_sha") == expected["head_sha"]
            and job.get("runner_name") == expected["runner_name"]
            and type(job.get("runner_id")) is int and job["runner_id"] > 0
            and job.get("status") == "in_progress" and job.get("conclusion") is None
            and job.get("completed_at") is None and job.get("labels") == ["ubuntu-24.04"]
            and job.get("run_url") == ("https://api.github.com/repos/" + REPOSITORY
                + "/actions/runs/" + str(expected["run_id"])),
            "actual job run, attempt, source, runner or active state differs")
    started = timestamp(job.get("started_at"))
    require(server_second >= started, "HTTP Date precedes the actual job start")
    elapsed_upper = server_second + 1 - started
    deadline = sent + JOB_SECONDS - elapsed_upper
    require(0 < elapsed_upper <= JOB_SECONDS and received < deadline,
            "the original whole-job deadline is already exhausted")
    return {"schema": "hepta.runtime.original-collector-job-clock.v1", "context": expected,
            "actual_job": job, "complete_jobs_response": pin(raw), "http_date": http_date,
            "http_age": age, "request_sent_monotonic": sent,
            "response_received_monotonic": received, "request_seconds": received - sent,
            "job_seconds": JOB_SECONDS, "server_elapsed_seconds_upper": elapsed_upper,
            "http_date_conservative_seconds": 1, "absolute_deadline_monotonic": deadline,
            "local_utc_used": False, "fresh_stage_budget_created": False}


class ExactActionsResponse(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise ValueError("the authenticated Actions clock must not redirect")


class RequestDeadlineExpired(BaseException):
    """A wall deadline must not be caught as a retryable network OSError."""


@contextmanager
def request_walltime(sent):
    """Cover open, every response chunk and close with one absolute deadline.

    This bootstrap is called before the reader's Owner is installed. An
    existing caller watchdog is refused without touching its handler or timer;
    it is never replaced, lengthened or repurposed as a new request allowance.
    """
    require(threading.current_thread() is threading.main_thread(),
            "the clock request watchdog requires the caller's main thread")
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
            "an active caller watchdog must remain untouched")
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    require(signal.SIGALRM not in blocked and signal.SIGALRM not in signal.sigpending(),
            "a blocked or pending caller alarm cannot be replaced")
    deadline = sent + REQUEST_SECONDS
    require(time.monotonic() < deadline, "request deadline was already exhausted before open")
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise RequestDeadlineExpired("the complete Actions request exhausted its single absolute deadline")
    signal.signal(signal.SIGALRM, expired)
    try:
        left = deadline - time.monotonic()
        require(left > 0, "request deadline was exhausted while installing its watchdog")
        signal.setitimer(signal.ITIMER_REAL, left)
        yield
        require(time.monotonic() < deadline, "the complete Actions request returned after its absolute deadline")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def capture_job_clock(environment):
    expected = context(environment)
    token = environment.get("GITHUB_TOKEN")
    require(type(token) is str and token and "\n" not in token, "read-only Actions authorization is required")
    url = ("https://api.github.com/repos/" + REPOSITORY + "/actions/runs/"
           + str(expected["run_id"]) + "/attempts/" + str(expected["attempt"])
           + "/jobs?per_page=100")
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "Cache-Control": "no-cache", "Pragma": "no-cache"})
    sent = time.monotonic()
    # There is one request and no retry/fallback clock. Errors contain no token.
    with request_walltime(sent):
        opener = urllib.request.build_opener(ExactActionsResponse())
        with opener.open(request, timeout=REQUEST_SECONDS) as response:
            require(response.status == 200 and response.geturl() == url,
                    "only the exact authenticated Actions response is admitted")
            raw = response.read(MAX_API_BYTES + 1)
            require(len(response.headers.get_all("Date", [])) == 1
                    and len(response.headers.get_all("Age", [])) <= 1,
                    "the Actions clock requires one unambiguous server Date")
            date, age = response.headers.get("Date"), response.headers.get("Age")
    received = time.monotonic()
    record = derive_clock(raw, date, age, expected, sent, received)
    return record, raw


def owner_segments(raw):
    """Bind all eight method bodies, docstrings/comments, proc_table and require."""
    text = raw.decode("utf-8")
    tree = ast.parse(text)
    nodes = {name: [node for node in tree.body if getattr(node, "name", None) == name]
             for name in OWNER_SEGMENTS}
    require(all(len(found) == 1 for found in nodes.values()), "unique complete original Owner definitions required")
    owner = nodes["Owner"][0]
    require(isinstance(owner, ast.ClassDef)
            and tuple(node.name for node in owner.body if isinstance(node, ast.FunctionDef)) == OWNER_METHODS,
            "the complete eight-method Owner class must remain original")
    actual = {}
    for name, found in nodes.items():
        segment = ast.get_source_segment(text, found[0]).encode()
        actual[name] = {"bytes": len(segment), "sha256": hashlib.sha256(segment).hexdigest()}
        require(actual[name] == OWNER_SEGMENTS[name], "original Owner source body differs: " + name)
    return actual


class GitAuthority:
    """Independently compare current held file bytes to one admitted Git commit.

    The caller supplies the exact workflow input already accepted by the full
    source gate. Only the fixed explicit implementation closure may be read;
    no arbitrary Git code is executed. Every file is reopened again on verify.
    """
    def __init__(self, root, expected_commit, names, deadline, read_regular):
        self.root = Path(root).absolute()
        self.commit, self.deadline, self.read_regular = expected_commit, deadline, read_regular
        require(sha(expected_commit) and self.root.resolve(strict=True) == self.root,
                "ordinary admitted Runtime source root and full commit are required")
        require(type(names) is tuple and names and len(set(names)) == len(names)
                and all(type(name) is str and not name.startswith("/")
                        and all(part not in ("", ".", "..") for part in name.split("/")) for name in names),
                "fixed ordinary implementation closure required")
        self.names = names
        self.raws, self.rows = {}, {}
        require(self.git("rev-parse", "--show-toplevel").decode().strip() == str(self.root)
                and self.git("rev-parse", "HEAD").decode().strip() == expected_commit,
                "actual checkout does not match the already admitted Runtime commit")
        self.tree = self.git("rev-parse", expected_commit + "^{tree}").decode().strip()
        require(sha(self.tree), "complete admitted Runtime tree identity is required")
        for name in self.names:
            self.rows[name], self.raws[name] = self.read(name)

    def git(self, *args):
        left = self.deadline - time.monotonic()
        require(left > 0, "whole-job budget exhausted before Git binding")
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(self.root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=min(REQUEST_SECONDS, left),
            env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null",
                 "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_LAZY_FETCH": "1"})
        require(result.returncode == 0 and len(result.stdout) <= 2 << 20
                and time.monotonic() < self.deadline, "admitted Git object binding failed or was late")
        return result.stdout

    def read(self, name):
        require(name in self.names, "source read is outside the frozen implementation closure")
        rows = self.git("ls-tree", "-z", self.commit, "--", name).split(b"\0")
        require(len(rows) == 2 and rows[1] == b"", "exact one Git implementation leaf required")
        meta, recorded = rows[0].split(b"\t", 1)
        mode, kind, blob = meta.decode().split()
        require(recorded.decode("utf-8") == name and mode == "100644"
                and kind == "blob" and sha(blob), "ordinary exact Git implementation leaf required")
        expected = self.git("cat-file", "blob", blob)
        require(pin(expected)["git_blob"] == blob, "full Git object bytes differ from their object ID")
        actual = self.read_regular(self.root / name, limit=2 << 20)
        require(actual == expected, "actual held implementation bytes differ from admitted Git: " + name)
        return {**pin(actual), "git_mode": mode}, actual

    def verify(self):
        require(self.git("rev-parse", "HEAD").decode().strip() == self.commit
                and self.git("rev-parse", self.commit + "^{tree}").decode().strip() == self.tree,
                "admitted checkout identity changed during original readers")
        for name in self.names:
            row, raw = self.read(name)
            require(row == self.rows[name] and raw == self.raws[name],
                    "full admitted implementation changed during original readers")
        require(time.monotonic() < self.deadline, "whole-job deadline expired after complete source binding")

