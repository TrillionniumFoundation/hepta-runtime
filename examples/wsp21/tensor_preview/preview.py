"""Read the pinned safetensors snapshot; preview permitted F32 edits privately.

The original file is never written. This is an in-process integrity preview,
not deployment admission, a durable journal, or a cross-process atomic update.
"""

from contextlib import contextmanager
import json
import math
from pathlib import Path
import struct
import threading

import numpy as np

from .native import Native, NativeRejected, PAGE, check, digest

ROOT = Path(__file__).resolve().parent
SOURCE_SHA = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PROFILE_SHA = '0af025e69780a9ea50f2d25ee89379b365d92d20c8c02f974c1c43cf6f43eec8'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate safetensors header key')
        result[key] = value
    return result


def profile():
    body = (ROOT / 'PROFILE.json').read_bytes()
    require(digest(body) == PROFILE_SHA, 'actual-source profile identity differs')
    value = json.loads(body)
    require(value['source_sha256'] == SOURCE_SHA and value['parameters'] == 2379,
            'actual-source profile differs')
    return value


def parse(body, spec):
    require(isinstance(body, bytes) and len(body) == spec['source_bytes'], 'checkpoint byte extent differs')
    header_size = struct.unpack('<Q', body[:8])[0]
    require(0 < header_size <= 65536 and 8 + header_size < len(body), 'invalid safetensors header extent')
    require(header_size == spec['header_bytes'], 'checkpoint header extent differs')
    prefix = body[:8 + header_size]
    require(digest(prefix) == spec['header_prefix_sha256'], 'checkpoint header bytes changed')
    header = json.loads(body[8:8 + header_size], object_pairs_hook=unique_object)
    require(header == spec['tensors'] and len(header) == 6, 'tensor profile differs')
    payload = body[8 + header_size:]
    require(len(payload) == spec['payload_bytes'] and 0 < len(payload) <= PAGE and len(payload) % 4 == 0,
            'invalid F32 payload extent')
    cursor = 0
    for name, row in sorted(header.items(), key=lambda item: item[1]['data_offsets'][0]):
        require(set(row) == {'dtype', 'shape', 'data_offsets'} and row['dtype'] == 'F32', 'non-F32 tensor')
        shape, offsets = row['shape'], row['data_offsets']
        require(isinstance(shape, list) and all(type(n) is int and n > 0 for n in shape), 'tensor shape')
        require(isinstance(offsets, list) and len(offsets) == 2
                and all(type(n) is int for n in offsets), 'tensor offsets')
        begin, end = offsets
        require(begin == cursor and begin % 4 == end % 4 == 0
                and end - begin == 4 * math.prod(shape) and end <= len(payload), 'tensor coverage')
        cursor = end
    require(cursor == len(payload) == 4 * spec['parameters'], 'incomplete tensor payload coverage')
    return prefix, np.frombuffer(payload, dtype='<u4').copy()


def permissions(selection, spec):
    require(isinstance(selection, dict), 'permissions require explicit tensor names and flat indices')
    mask = np.zeros(spec['parameters'], dtype='u1')
    normalized = {}
    for name, indices in sorted(selection.items()):
        require(name in spec['tensors'], 'unknown tensor permission')
        require(isinstance(indices, (list, tuple)), 'permissions must explicitly enumerate indices')
        row = spec['tensors'][name]
        count, offset = math.prod(row['shape']), row['data_offsets'][0] // 4
        checked = []
        for index in indices:
            require(type(index) is int and 0 <= index < count, 'permission index outside tensor')
            require(not mask[offset + index], 'duplicate permission index')
            mask[offset + index] = 1
            checked.append(index)
        normalized[name] = sorted(checked)
    mask.setflags(write=False)
    return mask, normalized


class Preview:
    """Own the only mutable image; expose immutable byte snapshots to callers."""

    def __init__(self, source_path, native=None):
        self.spec = profile()
        self.source_path = Path(source_path).resolve(strict=True)
        self.native = native or Native()
        source = self._source_snapshot()
        self._prefix, self._expected = parse(source, self.spec)
        self._expected.setflags(write=False)
        self._current = self._expected.copy()
        self._gate = threading.RLock()
        self.active = False
        self.invalid = False
        self.applied = self.restored = 0
        self.events, self.rejections = [], []
        # A no-op goes through HIA so source finiteness is never a Python-only claim.
        check(self.native.swap(self._expected, self._expected.copy(),
                               np.zeros(self._expected.size, dtype='u1'), self._current))
        require(self.digest() == SOURCE_SHA, 'initial image differs from source')

    def _source_snapshot(self):
        with self.source_path.open('rb') as source:
            body = source.read(self.spec['source_bytes'] + 1)
        require(len(body) == self.spec['source_bytes'] and digest(body) == SOURCE_SHA,
                'source checkpoint identity changed')
        return body

    def snapshot(self):
        with self._gate:
            return self._prefix + self._current.tobytes()

    def digest(self):
        return digest(self.snapshot())

    @contextmanager
    def apply(self, candidate_bytes, *, candidate_sha256, selection):
        """Preview one explicitly authorized candidate, then reverse the exact swap.

        No mutable buffer is exposed. A body exception still takes the recovery
        path. Process termination and callers violating private buffer ownership
        are outside this in-process contract; a failed recovery invalidates the
        instance instead of overwriting an unexpected state.
        """
        if not self._gate.acquire(blocking=False):
            raise RuntimeError('private preview is already in use')
        applied = False
        event = None
        try:
            require(not self.active and not self.invalid, 'private preview is active or invalid')
            self._source_snapshot()
            require(self.digest() == SOURCE_SHA, 'private image is not the pinned source')
            prefix, candidate = parse(candidate_bytes, self.spec)
            require(prefix == self._prefix, 'candidate header differs')
            candidate_digest = digest(candidate_bytes)
            require(candidate_digest == candidate_sha256, 'candidate hash differs from its explicit identity')
            candidate.setflags(write=False)
            mask, normalized = permissions(selection, self.spec)
            event = {'source_sha256': SOURCE_SHA, 'candidate_sha256': candidate_digest,
                     'mask_sha256': digest(mask.tobytes()), 'selection': normalized,
                     'allowed_words': int(np.count_nonzero(mask)),
                     'bit_changed_words': int(np.count_nonzero(candidate != self._expected)),
                     'native': self.native.identity, 'private_preview_only': True,
                     'production_admission_checked': False, 'restored': False}
            # Publish intent before the FFI boundary. Cancellation can occur after
            # native writes but before Python receives its return value.
            self.events.append(event)
            status = None
            try:
                self.active = True
                status = self.native.swap(self._expected, candidate, mask, self._current)
                event['forward_status_u64'] = status
                if status:
                    require(self.digest() == SOURCE_SHA, 'native rejection partially changed the image')
                    check(status)
                applied = True
                self.applied += 1
                require(self.digest() == candidate_digest, 'native candidate readback differs')
                yield self
            except BaseException as error:
                event['body_exception'] = type(error).__name__
                raise
            finally:
                self.active = False
                try:
                    observed = self.digest()
                    event['private_before_recovery_sha256'] = observed
                    if observed == candidate_digest and (observed != SOURCE_SHA or status == 0):
                        if not applied:
                            # The exact candidate proves the forward write occurred
                            # even when an exception hid its native return value.
                            applied = True
                            self.applied += 1
                            event['recovered_after_interrupted_forward'] = True
                        reverse_status = self.native.swap(candidate, self._expected, mask, self._current)
                        event['reverse_status_u64'] = reverse_status
                        check(reverse_status)
                        event['recovery_action'] = 'reverse_native_swap'
                    elif observed == SOURCE_SHA:
                        event['recovery_action'] = 'already_pinned_source'
                    else:
                        event['recovery_action'] = 'refused_unknown_state'
                        raise RuntimeError('private image is neither exact source nor exact candidate')
                    require(self.digest() == SOURCE_SHA, 'private recovery digest differs')
                    self._source_snapshot()
                    event['source_after_sha256'] = SOURCE_SHA
                    event['restored'] = True
                    if applied:
                        self.restored += 1
                except BaseException as error:
                    self.invalid = True
                    event['recovery_exception'] = type(error).__name__
                    event['private_after_sha256'] = self.digest()
                    raise RuntimeError('private preview recovery failed; instance invalidated') from error
        except BaseException as error:
            if not applied:
                self.rejections.append({'exception': type(error).__name__,
                                        'native_status_u64': getattr(error, 'status', None),
                                        'private_sha256': self.digest(),
                                        'candidate_sha256': event['candidate_sha256'] if event else None})
            raise
        finally:
            self._gate.release()
