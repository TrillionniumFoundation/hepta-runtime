"""Closed generation routing; only an already-owned trusted binding can execute.

This module adds no process owner, store, model loader, HIA emitter or quality
authority. Its binding constructor is an in-process embedding interface, never
a JSON field. The default worker has no binding and cannot use this domain.
"""
from copy import deepcopy
import re

from .errors import WeightError, canonical, checksum, digest, identifier, integer, need

DOMAIN = 'pocket_six_f32_v1'
MAX_WORD = (1 << 60) - 1
READ_ONLY = frozenset(('inspect', 'observe'))
FIELDS = {'inspect': set(), 'observe': {'transaction_id'},
          'prepare': {'transaction_id', 'expected'},
          'load': {'transaction_id', 'expected'},
          'validate': {'transaction_id', 'expected'},
          'publish': {'transaction_id', 'expected'},
          'fence': {'expected', 'reason'},
          'recover_parent': {'transaction_id', 'expected'}}


class GenerationPending(WeightError):
    """The original generation operation lacks an authoritative completion."""
    def __init__(self, stage):
        identifier(stage, 'pending generation stage')
        super().__init__('UNKNOWN_OPERATION_STATE',
            'The original generation effect is unresolved; do not dispatch it again',
            {'stage': stage, 'automatic_retry': False, 'native_calls_may_have_occurred': True})


class GenerationPrecondition(WeightError):
    """A closed adapter check refused before the executor was entered."""


class GenerationRejected(WeightError):
    """An admitted executor established a completed, non-publication refusal.

    This does not mean zero work: a released native predicate or an isolated
    discarded load may already have run. Its retained receipts own those counts.
    """
    def __init__(self, stage):
        identifier(stage, 'rejected generation stage')
        super().__init__('GENERATION_REJECTED', 'The original bound generation command was refused',
                         {'stage':stage,'publication_performed':False,'zero_work_claimed':False})


def parse_params(params):
    need(type(params) is dict and set(params) in (
        {'domain','binding_sha256','command'}, {'domain','binding_sha256','command','timeout_ms'}),
        'INVALID_ARGUMENT', 'Closed generation params required')
    need(params['domain'] == DOMAIN, 'GENERATION_DOMAIN', 'Unsupported generation domain')
    checksum(params['binding_sha256'], 'binding_sha256')
    if 'timeout_ms' in params:
        integer(params['timeout_ms'], 'timeout_ms', 1000, 600000)
    command = params['command']
    need(type(command) is dict and type(command.get('kind')) is str and command['kind'] in FIELDS,
         'INVALID_ARGUMENT', 'Unknown generation command')
    kind = command['kind']
    need(set(command) == FIELDS[kind] | {'kind'}, 'INVALID_ARGUMENT', 'Unknown generation command fields')
    if 'transaction_id' in command:
        identifier(command['transaction_id'], 'transaction_id')
        need(len(command['transaction_id']) <= 96,
             'INVALID_ARGUMENT', 'Original generation journal keys are limited to 96 ASCII bytes')
    if 'expected' in command:
        e = command['expected']
        need(type(e) is dict and set(e) == {'head_sha256','control_word'},
             'INVALID_ARGUMENT', 'Complete expected-current descriptor required')
        checksum(e['head_sha256'], 'head_sha256')
        s = e['control_word']
        need(type(s) is str and re.fullmatch(r'0|[1-9][0-9]{0,18}', s) is not None,
             'INVALID_ARGUMENT', 'Control word must be canonical unsigned decimal text')
        value = int(s)
        need(value <= MAX_WORD and value & 15 <= 5,
             'INVALID_ARGUMENT', 'Control word is outside the bounded phase/counter domain')
    if 'reason' in command:
        reason = command['reason']
        need(type(reason) is str and 0 < len(reason.encode('utf-8')) <= 256
             and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in reason),
             'INVALID_ARGUMENT', 'Bounded fence reason without control characters required')
    return deepcopy(params)


def read_only_request(params):
    try:
        return parse_params(params)['command']['kind'] in READ_ONLY
    except (WeightError, TypeError, ValueError, UnicodeError):
        return False


class GenerationBinding:
    """Process-local trusted embedding. Digests describe; they do not authorize.

    The admitted executor supplies its complete immutable identity, validates
    the already-owned receiver, and owns all durable generation effects. It
    must not accept executable choices, raw callbacks or quality flags on wire.
    """
    def __init__(self, *, session_id, model_id, backend_id, identity, executor):
        self.session_id = identifier(session_id, 'session_id')
        self.model_id, self.backend_id = model_id, backend_id
        need(type(model_id) is str and type(backend_id) is str,
             'GENERATION_BINDING', 'Exact admitted provider identities required')
        need(type(identity) is dict and set(identity) == {'domain','owner_sha256',
            'implementation_sha256','load_profile_sha256','quality_authority_sha256',
            'native_reducer_sha256','production_authority'},
            'GENERATION_BINDING', 'Complete trusted generation binding identity required')
        need(identity['domain'] == DOMAIN and identity['production_authority'] is False,
             'GENERATION_BINDING', 'Only isolated generation authority is admitted')
        for key in identity:
            if key.endswith('_sha256'): checksum(identity[key], key)
        need(all(callable(getattr(executor, name, None)) for name in ('check_session','execute','observe_closed','detach')),
             'GENERATION_BINDING', 'Trusted in-process generation executor required')
        self._executor = executor
        self.identity = deepcopy(identity)
        self.binding_sha256 = digest({'session_id':self.session_id,'model_id':model_id,
            'backend_id':backend_id,'identity':identity})
        self._session = None
        self._detached = False
        self._closing = False
        self._owner_close_receipt = None

    def attach(self, session):
        need(self._session is None and not self._detached and not self._closing,
             'GENERATION_BINDING', 'A generation binding attaches once to its original process')
        self._check(session)
        self._executor.check_session(session)
        self._session = session

    def _check(self, session, *, closing_observation=False):
        need(not self._detached and session.session_id == self.session_id
             and session.provider is not None
             and (not session.closed or (closing_observation and self._closing))
             and session.provider.model_id == self.model_id
             and session.provider.backend_id == self.backend_id,
             'GENERATION_BINDING', 'Current session/provider identity differs')
        need(self.binding_sha256 == digest({'session_id':self.session_id,
            'model_id':self.model_id,'backend_id':self.backend_id,'identity':self.identity}),
            'GENERATION_BINDING', 'Trusted generation identity changed')

    def dispatch(self, session, params, request_id):
        try:
            parsed = parse_params(params)
            identifier(request_id, 'original request_id')
            closing_observation = self._closing and parsed['command']['kind'] in READ_ONLY
            need(not self._closing or closing_observation,
                 'GENERATION_CLOSING', 'Closing owner permits original historical observation only')
            self._check(session, closing_observation=closing_observation)
            need(self._session is session and parsed['binding_sha256'] == self.binding_sha256,
                 'GENERATION_BINDING', 'Another binding cannot borrow this original session')
            if not closing_observation:
                self._executor.check_session(session)
        except WeightError as exc:
            raise GenerationPrecondition(exc.code, exc.message, exc.details) from exc
        command = parsed['command']
        try:
            request_sha256=digest({'session_id':session.session_id,'id':request_id,
                                  'op':'generation','params':parsed})
            if closing_observation:
                result = self._executor.observe_closed(command, session=session,
                    request_id=request_id, request_sha256=request_sha256)
            else:
                result = self._executor.execute(command, request_id=request_id,
                                               request_sha256=request_sha256)
        except (GenerationPending, GenerationRejected):
            raise
        except Exception as exc:
            # The outer worker cannot infer absence from an exception after an
            # executor was entered, even when its final JSON was not produced.
            raise GenerationPending('executor_unreturned') from exc
        try:
            self._check(session, closing_observation=closing_observation)
            need(type(result) is dict and result.get('execution_permit') is False
                 and result.get('production_authority') is False
                 and len(canonical(result)) <= 128*1024,
                 'GENERATION_RESULT', 'Bounded retained generation result without execution authority required')
        except Exception as exc:
            raise GenerationPending('post_effect_identity_or_result') from exc
        return {'schema':'hepta.weight.generation-result.v1','domain':DOMAIN,
                'binding_sha256':self.binding_sha256,'command':command['kind'],
                'result':deepcopy(result),'execution_permit':False,'production_authority':False}

    def detach(self, session):
        need(self._session is session, 'GENERATION_BINDING', 'Only the bound session may detach')
        # Fence new work before cleanup, but do not discard the original owner
        # or call this a confirmed detach while cleanup remains unresolved.
        self._closing = True
        if self._owner_close_receipt is not None:
            # A later explicit cleanup request observes the same confirmed
            # owner close; it must not call that owner a second time.
            return deepcopy(self._owner_close_receipt)
        try:
            result = self._executor.detach(session)
            need(type(result) is dict and result.get('closed') is True
                 and result.get('execution_permit') is False
                 and result.get('production_authority') is False
                 and len(canonical(result)) <= 128*1024,
                 'GENERATION_CLOSE', 'Original owner cleanup is not completely confirmed')
        except GenerationPending:
            raise
        except Exception as exc:
            raise GenerationPending('original_generation_detach_unresolved') from exc
        self._owner_close_receipt = deepcopy(result)
        return deepcopy(result)

    def finish_detach(self, session):
        need(self._session is session and self._closing
             and self._owner_close_receipt is not None,
             'GENERATION_BINDING', 'Original owner cleanup must be confirmed before final detach')
        self._detached = True
        self._closing = False
        self._session = None
