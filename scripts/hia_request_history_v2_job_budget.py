#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Capture the existing 150-minute job deadline without restarting its clock.

This new read-only preparation makes one unauthenticated GET of public GitHub
job metadata. It never runs a product, changes permissions, or accepts a token.
The original workflow job remains the authoritative outer timeout.
"""
from pathlib import Path
import argparse
import datetime
import email.utils
import hashlib
import json
import math
import os
import re
import signal
import time
import urllib.request

REPOSITORY = 'TrillionniumFoundation/hepta-runtime'
JOB_NAME = 'HIA full-string pending native Rust validation'
JOB_SECONDS = 150 * 60
METADATA_SECONDS = 20
MAX_METADATA_BYTES = 4 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate official JSON field')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)


def select_job(document, *, run_id, attempt, runner_name, event_head):
    require(type(document) is dict and type(document.get('jobs')) is list, 'complete official job list required')
    jobs = document['jobs']
    require(type(document.get('total_count')) is int and document['total_count'] == len(jobs) <= 100,
            'job list was paginated, truncated, or malformed')
    matches = [job for job in jobs if type(job) is dict and job.get('runner_name') == runner_name
               and job.get('status') == 'in_progress'
               and (job.get('name') == JOB_NAME or str(job.get('name', '')).endswith(' / ' + JOB_NAME))]
    require(len(matches) == 1, 'one actual running job for this hosted runner is required')
    job = matches[0]
    require(job['run_id'] == run_id and job.get('run_attempt') == attempt, 'actual job run/attempt differs')
    require(job['head_sha'] == event_head, 'official event head differs from the reviewed workflow input')
    require(type(job['id']) is int and job['id'] > 0 and type(job['runner_id']) is int and job['runner_id'] > 0,
            'actual assigned job and runner required')
    require(type(job.get('started_at')) is str and job['started_at'].endswith('Z'), 'actual job start required')
    started = datetime.datetime.fromisoformat(job['started_at'].replace('Z', '+00:00')).timestamp()
    require(math.isfinite(started), 'nonfinite job start')
    return job, started


def deadline_from_http(*, job_started, date_header, age_header, request_started, request_finished):
    """Conservatively translate the official UTC budget to this boot's clock."""
    date = email.utils.parsedate_to_datetime(date_header)
    require(date is not None and date.tzinfo is not None, 'official HTTP Date required')
    server_time = date.timestamp()
    age = 0 if age_header is None else int(age_header)
    require(0 <= age <= JOB_SECONDS, 'invalid HTTP cache age')
    rtt = request_finished - request_started
    require(math.isfinite(rtt) and 0 <= rtt <= METADATA_SECONDS, 'metadata request exceeded its total limit')
    # Date is second-granularity. Subtract full observed round-trip and two
    # extra seconds, including the possible rounding interval, not runner UTC.
    latest_server_now = server_time + age + rtt + 2
    require(job_started <= latest_server_now, 'job begins after the observed server clock')
    remaining = job_started + JOB_SECONDS - latest_server_now
    require(3 < remaining <= JOB_SECONDS, 'the original job has no remaining owned budget')
    return {'job_started_epoch': job_started, 'http_date_epoch': server_time, 'http_age_seconds': age,
            'request_started_monotonic': request_started, 'request_finished_monotonic': request_finished,
            'round_trip_seconds': rtt, 'clock_margin_seconds': 2,
            'remaining_seconds_at_capture': remaining,
            'job_deadline_monotonic': request_finished + remaining}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('job metadata redirects are refused')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--expected-head', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r'[0-9a-f]{40}', args.expected_head), 'exact original event head required')
    require(os.environ.get('GITHUB_REPOSITORY') == REPOSITORY and os.environ.get('GITHUB_JOB') == 'pending-native',
            'only the original pending-native job is admitted')
    require(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and os.environ.get('RUNNER_OS') == 'Linux'
            and os.environ.get('RUNNER_ARCH') == 'X64', 'the existing hosted Linux x64 lane is required')
    run_id = int(os.environ['GITHUB_RUN_ID'])
    attempt = int(os.environ['GITHUB_RUN_ATTEMPT'])
    require(run_id > 0 and attempt > 0 and os.environ.get('RUNNER_NAME'), 'actual runner identity required')
    out = args.out.absolute()
    expected = Path(os.environ['RUNNER_TEMP']).resolve(strict=True) / 'runtime-history-v2-job-budget'
    require(out == expected and not out.exists(), 'one fixed fresh budget directory required')
    out.mkdir(mode=0o700)
    report = {'passed': False, 'original_job_seconds': JOB_SECONDS, 'metadata_seconds': METADATA_SECONDS,
              'product_calls': 0, 'token_used': False}
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise TimeoutError('fixed metadata deadline expired')
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, METADATA_SECONDS)
    try:
        url = (f'https://api.github.com/repos/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}'
               '/jobs?per_page=100&page=1')
        request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2026-03-10', 'Cache-Control': 'no-cache',
            'User-Agent': 'hepta-runtime-scoped-history-build-budget'})
        start = time.monotonic()
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=METADATA_SECONDS) as response:
            require(response.status == 200 and response.geturl() == url, 'exact public metadata response required')
            raw = response.read(MAX_METADATA_BYTES + 1)
            date, age = response.headers.get('Date'), response.headers.get('Age')
        finish = time.monotonic()
        require(len(raw) <= MAX_METADATA_BYTES, 'metadata exceeds the fixed complete-response limit')
        with (out / 'official-jobs.json').open('xb') as stream:
            stream.write(raw)
        (out / 'official-jobs.json').chmod(0o600)
        document = decode(raw)
        job, started = select_job(document, run_id=run_id, attempt=attempt,
            runner_name=os.environ['RUNNER_NAME'], event_head=args.expected_head)
        clock = deadline_from_http(job_started=started, date_header=date, age_header=age,
            request_started=start, request_finished=finish)
        ledger = {'schema': 'runtime.request-history-v2.original-job-budget.v1',
                  'repository': REPOSITORY, 'run_id': run_id, 'attempt': attempt,
                  'job_id': job['id'], 'runner_id': job['runner_id'], 'runner_name': job['runner_name'],
                  'event_head': args.expected_head, 'job_started_at': job['started_at'],
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'original_job_seconds': JOB_SECONDS, 'cleanup_seconds': 3,
                  'official_url': url, 'official_jobs': pin(raw), 'http_date': date, 'http_age': age, **clock}
        save(out / 'BUDGET.json', ledger)
        report.update(passed=True, budget=pin((out / 'BUDGET.json').read_bytes()),
                      job_id=job['id'], job_deadline_monotonic=clock['job_deadline_monotonic'])
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        save(out / 'TERMINAL.json', report)
    print(json.dumps(report))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
