# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expected-current CAS inside the existing six-tensor journal transaction.

This descriptor covers retained control state. It is not a resident-memory
attestation. Complete model/profile/quality checks remain in the original owner.
No additional database, process supervisor, lock deletion or retry is introduced.
"""
from copy import deepcopy
from dataclasses import dataclass

from generation_contract import COUNTER_MAX, decode, state
from owned_patch_bridge import canonical, digest
from snapshot_contract import need

PREFIX = 'wsp_pocket_six_f32_'
PHASE = {'patched': 1, 'loaded': 2, 'qualified': 3,
         'patching': 5, 'loading': 5, 'recovery_loading': 5}


def retained_control(journal):
    """Call under the original store lock/transaction; perform SELECTs only."""
    row = journal.store.db.execute(
        'SELECT binding,head,next_generation,next_epoch FROM ' + PREFIX + 'owners WHERE owner=?',
        (journal.owner,)).fetchone()
    need(row is not None and row['binding'] == canonical(journal.binding),
         'original generation binding differs')
    head = journal._head()
    generation, epoch = row['next_generation'] - 1, row['next_epoch'] - 1
    need(type(row['next_generation']) is int and type(row['next_epoch']) is int
         and 0 <= generation <= COUNTER_MAX and 0 <= epoch <= COUNTER_MAX,
         'original counters exceed this bounded native profile')
    need(head['generation'] <= generation and head['epoch'] <= epoch,
         'published head exceeds the original reservation counters')
    version_row = journal.store.db.execute(
        'SELECT body FROM ' + PREFIX + 'versions WHERE owner=? AND generation=?',
        (journal.owner, head['generation'])).fetchone()
    need(version_row is not None, 'published generation metadata is missing')
    version = journal._decode(version_row['body'])
    need(version['generation'] == head['generation'], 'published metadata generation differs')
    operation = journal._operation(head['pending']) if head['pending'] is not None else None
    need(head['pending'] is None or operation is not None, 'pending generation record is missing')
    if head['fenced']:
        phase = 4
    elif operation is None:
        phase = 0
    else:
        need(operation['phase'] in PHASE, 'pending operation has an incompatible phase')
        phase = PHASE[operation['phase']]
    word = state(phase, generation, epoch)
    body = {'schema': 'hepta.pocket-six-f32-retained-control.v1',
            'owner_binding_sha256': digest(journal.binding),
            'head': deepcopy(head), 'last_reserved_generation': generation,
            'last_reserved_epoch': epoch, 'published_record': deepcopy(version),
            'pending_record': deepcopy(operation), 'control_word': str(word)}
    return {'body': body, 'expected': {'head_sha256': digest(body), 'control_word': str(word)},
            'word': word, 'head': head, 'version': version, 'operation': operation}


@dataclass(frozen=True)
class NativeAdmission:
    """Trusted process-local handoff after a complete original native receipt.

    It is never deserialized from MCP. A digest alone does not authorize one;
    the admitted endpoint checks the original service and receipt before create.
    """
    owner: str
    command: str
    request_sha256: str
    expected_sha256: str
    before_word: int
    after_word: int
    native_receipt_sha256: str


def check_admission(journal, admission, command):
    need(type(admission) is NativeAdmission and admission.owner == journal.owner
         and admission.command == command, 'original typed native admission required')
    need(journal.store.db.in_transaction, 'admission must be checked inside original publication transaction')
    for value in (admission.request_sha256, admission.expected_sha256, admission.native_receipt_sha256):
        need(type(value) is str and len(value) == 64 and set(value) <= set('0123456789abcdef'),
             'complete native request and receipt identities required')
    current = retained_control(journal)
    need(current['expected']['head_sha256'] == admission.expected_sha256
         and current['word'] == admission.before_word,
         'expected complete control state changed before original effect intent')
    need(decode(admission.after_word)['code'] == 0,
         'a rejected native proposal cannot admit a generation effect')
    return current
