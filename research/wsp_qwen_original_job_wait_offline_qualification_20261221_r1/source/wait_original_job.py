"""Observe one already-submitted job. This module cannot submit or run a job."""
import time

from formal_cli import response
from stream_sink import canonical, need, write_once
from terminal_collection import TERMINAL, verify_terminal

ACTIVE = {'queued', 'dispatched', 'running', 'cancel_requested', 'unknown'}
IDENTITY = ('job_id', 'payload_sha256', 'code_sha256', 'endpoint',
            'kernel_id', 'session_id', 'remote_dir')
MAX_OBSERVATIONS = 256
MAX_READS = 256
MAX_STATUSES = 128


def initial_state():
    return {'observations': 0, 'reads': 0, 'statuses': 0,
            'stream_disabled': False, 'transient_missing': 0,
            'claim_seen': False, 'run_return_recorded': False,
            'last_provider_state': None, 'terminal': None}


def check_local_transport(raw, scope, *, known_content_read_failure=False):
    need(type(raw) is dict, scope + '_LOCAL_OBJECT')
    error = raw.get('local_error') or {}
    need(type(error) is dict, scope + '_LOCAL_ERROR_OBJECT')
    need(not any(x in str(error.get('kind', '')) for x in ('LOG_CAP', 'NOT_REAPED')),
         scope + '_LOCAL_RESOURCE_FAILURE')
    need(raw.get('local_child_reaped') is True, scope + '_LOCAL_CHILD_NOT_REAPED')
    for key in ('stdout_bytes', 'stderr_bytes'):
        size = raw.get(key)
        need(size is None or (type(size) is int and size >= 0), scope + '_LOCAL_LOG_SIZE')
        need(size is None or size <= 524288, scope + '_LOCAL_LOG_CAP')
    parsed = raw.get('response')
    if isinstance(parsed, dict):
        need(known_content_read_failure or parsed.get('error') not in ('IntegrityError', 'Conflict'),
             scope + '_OFFICIAL_INTEGRITY_FAILURE')


def check_job_identity(job, submitted, scope):
    need(type(job) is dict, scope + '_OBJECT')
    for key in IDENTITY:
        need(job.get(key) == submitted[key], scope + '_IDENTITY_' + key)
    need(job.get('refresh_error') not in ('IntegrityError', 'Conflict') and
         job.get('error_code') not in ('IntegrityError', 'Conflict'),
         scope + '_PROVIDER_REPORTED_IDENTITY_OR_INTEGRITY_FAILURE')


def validate_observation(job, submitted, state):
    check_job_identity(job, submitted, 'OBSERVATION')
    current = job.get('state')
    need(current in ACTIVE | TERMINAL, 'UNRECOGNIZED_PROVIDER_STATE')
    attempts = job.get('submit_attempts')
    need(type(attempts) is int and attempts in (0, 1), 'OBSERVATION_DISPATCH_COUNT')
    if current == 'queued':
        need(attempts == 0 and not state['claim_seen'], 'QUEUED_DISPATCH_REGRESSION')
        need(not state['run_return_recorded'], 'RUN_ENDED_BEFORE_DISPATCH')
    else:
        need(attempts == 1, 'OBSERVATION_REQUIRES_ONE_DISPATCH')
        state['claim_seen'] = True
    state['last_provider_state'] = current
    if current in TERMINAL:
        verify_terminal(job, submitted)
        state['terminal'] = job
        return True
    return False


def wait_original_job(cli, cell, submitted, runner, sink, root, deadline,
                      stop_event, host_guard, state, *, clock=time):
    """No new dispatch; absolute deadline and existing collection reserve persist."""
    control_deadline = deadline - 120
    next_observation = clock.monotonic() + 30
    next_guard = clock.monotonic() + 15
    force_status = False

    def remaining(maximum):
        value = control_deadline - clock.monotonic()
        need(value > 1, 'OBSERVATION_DEADLINE_EXHAUSTED')
        return min(maximum, value)

    def record_run_return(result):
        if not state['run_return_recorded']:
            write_once(root / 'RUN_RETURN.json', canonical(result) + b'\n')
            state['run_return_recorded'] = True
            state['local_return_at_monotonic'] = clock.monotonic()
        check_local_transport(result, 'RUN')
        parsed = result.get('response')
        if isinstance(parsed, dict) and any(k in parsed for k in (*IDENTITY, 'state', 'submit_attempts')):
            check_job_identity(parsed, submitted, 'RUN')
            need(parsed.get('state') in ACTIVE | TERMINAL, 'RUN_UNRECOGNIZED_PROVIDER_STATE')
            need(type(parsed.get('submit_attempts')) is int and
                 parsed['submit_attempts'] in (0, 1), 'RUN_DISPATCH_COUNT')
            need(parsed['submit_attempts'] == (0 if parsed['state'] == 'queued' else 1),
                 'RUN_STATE_DISPATCH_COUNT_MISMATCH')
        # A stale running reply cannot overwrite a newer authoritative terminal.

    def call_observation(verb, args, maximum=60):
        counter, cap = ('reads', MAX_READS) if verb == 'read' else ('statuses', MAX_STATUSES)
        need(state['observations'] < MAX_OBSERVATIONS and state[counter] < cap,
             'OBSERVATION_ATTEMPT_CAP_INCLUDING_FAILURES')
        budget = remaining(maximum)
        state['observations'] += 1
        state[counter] += 1
        return cli.call('observe_%02d_%03d_%s' %
                        (cell['ordinal'], state['observations'], verb),
                        'run', [verb, '--job-id', submitted['job_id'], *args],
                        budget, False)

    def parse_or_unknown(raw, verb):
        parsed = raw.get('response')
        known_content_read_failure = (
            verb == 'read' and raw.get('exit_code') == 2 and
            raw.get('local_error') is None and raw.get('parse_error') is None and
            type(parsed) is dict and set(parsed) == {'error', 'code'} and
            parsed['error'] == 'IntegrityError' and
            parsed['code'] == 'contents_non_success_response')
        check_local_transport(raw, 'OBSERVATION',
                              known_content_read_failure=known_content_read_failure)
        try:
            return response(raw)
        except ValueError:
            write_once(root / ('OBSERVATION_UNKNOWN_%03d.json' % state['observations']),
                       canonical({'operation': verb, 'attempt': state['observations'],
                                  'same_job_id': submitted['job_id'],
                                  'raw_evidence_directory': raw.get('raw_evidence_directory'),
                                  'no_new_dispatch': True}) + b'\n')
            return None

    while state['terminal'] is None:
        if stop_event.is_set():
            raise RuntimeError('HOST_COORDINATOR_STOP_REQUEST')
        now = clock.monotonic()
        need(now < control_deadline, 'OBSERVATION_DEADLINE_EXHAUSTED')
        if now >= next_guard:
            host_guard()
            next_guard = clock.monotonic() + 15
        result = runner.poll()
        if result is not None and not state['run_return_recorded']:
            record_run_return(result)
            force_status = True
            next_observation = min(next_observation, clock.monotonic())
        if clock.monotonic() >= next_observation:
            if force_status or state['stream_disabled']:
                raw = call_observation('status', [])
                job = parse_or_unknown(raw, 'status')
                if job is not None:
                    validate_observation(job, submitted, state)
                force_status = False
            else:
                raw = call_observation('read', ['--stream', 'stdout',
                        '--offset', str(sink.offset), '--limit', '65536'])
                item = parse_or_unknown(raw, 'read')
                if item is None:
                    parsed = raw.get('response') or {}
                    if (isinstance(parsed, dict) and parsed.get('error') == 'FileNotFoundError'
                            and state['transient_missing'] < 3):
                        state['transient_missing'] += 1
                    else:
                        state['stream_disabled'] = True
                else:
                    sink.accept(item, submitted['job_id'])
                    if item['verified']:
                        raw_status = call_observation('status', ['--local'], 30)
                        job = parse_or_unknown(raw_status, 'status')
                        if job is not None:
                            validate_observation(job, submitted, state)
                        if state['terminal'] is None:
                            state['stream_disabled'] = True
            need(clock.monotonic() <= control_deadline, 'OBSERVATION_RETURNED_AFTER_DEADLINE')
            next_observation = clock.monotonic() + 30
        if state['terminal'] is None:
            clock.sleep(min(.2, max(0, control_deadline - clock.monotonic())))

    # Cloud stop is already verified. Local WebSocket cleanup is not its proof.
    end_wait = min(clock.monotonic() + 20, deadline - 100)
    while runner.poll() is None and clock.monotonic() < end_wait:
        clock.sleep(.1)
    if runner.poll() is None:
        runner.stop_local()
    record_run_return(runner.result or runner.finish())
    need(clock.monotonic() <= deadline - 100, 'LOCAL_CLI_REAP_RESERVE_EXHAUSTED')
    return state['terminal']
