"""A fixture of in-memory messages, with fixed replies and no OS actions."""
from hashlib import sha256
from struct import pack, pack_into
import json

IDS = (649, 656)
SUPPORT = (647, 648, 650, 652, 653, 654, 655)
ALL = tuple(sorted(SUPPORT + IDS))
ABI = {'f0': ['readbuf', 'mutbuf', 'mutbuf', 'u32']}
OUT, BAD = 9216, 0xffffffff
WORK = {647: 1024, 648: 65536, 649: 1056768, 650: 300000, 652: 2048,
        653: 16384, 654: 1024, 655: 65536, 656: 1056768}
STREAM = (649, 650, 656)
EMPTY = (('empty', b''),)
TWO_EMPTY = (('乙', b''), ('甲', b''))
LATIN = (('item', b'alpha'),)
MIXED = (('数字', '青\n🙂'.encode()), ('sample', b'a"\t\\\0b'))
BROKEN = (('bad', b'A\xff'),)
TOO_LONG = (('long', b'abcdef'),)


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def q(*values):
    return pack('<'+'Q'*len(values), *values)


def request(tag, values, body=b''):
    return tag + q(*values) + bytes(8*(10-len(values))) + q(len(body)) + body


def initial(items, limit):
    body = b''
    for title, _ in items:
        path = b'/'+title.encode()
        body += q(1, len(path)) + b'/' + path
    return request(b'HMRDQ001', (1, 0, 3, len(items), limit, 2048), body)


def parent_request(title):
    path = b'/'+title.encode()
    return request(b'HPRDQ001', (1, 0, 1, 1, len(path)), b'/'+path)


def parent_result(mode, seq, op=0, value=0, data=b''):
    return b'HBRDS001'+q(mode, seq, op, value, 0, 0, len(data))+data


def result(mode, seq, op=0, value=0, cap=0, data=b''):
    return b'HMRDS001'+q(mode, seq, op, value, cap, 0, len(data))+data


def sample_metadata(j, n):
    # Opaque synthetic numbers. The ABI uses a 144-byte little endian record.
    a = bytearray(144)
    pack_into('<QQQI', a, 0, 1, 2+j, 1, 32768)
    pack_into('<Q', a, 48, n)
    pack_into('<QQQQ', a, 88, 3+j, 4, 5, 6+j)
    return bytes(a)


def version(j, n):
    return f'1:{2+j}:{n}:{(3+j)*10**9+4}:{5*10**9+6+j}'.encode()


def json_result(items):
    files = [dict(path='/'+name, eof=True, size=len(body), text=body.decode(),
                  sha256=sha256(body).hexdigest(), version=version(j, len(body)).decode())
             for j, (name, body) in enumerate(items)]
    obj = dict(atomic_snapshot=False, encoding='utf-8', files=files,
               snapshot_scope='independent_file', truncated=False)
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def utf8_result(data):
    try:
        data.decode()
    except UnicodeDecodeError as exc:
        need(exc.reason == 'invalid start byte', 'fixture')
        msg = ('UnicodeDecodeError: '+str(exc)).encode()
        return b'HUTFD001'+q(3, exc.start, exc.end, 1, len(msg), len(data), len(msg))+msg
    return b'HUTFD001'+q(0, 0, 0, 0, 0, len(data), 0)


def oversized():
    data = b'file exceeds full-read byte ceiling; use binary_read'
    return b'HBRDS001'+q(3, 0, 1, 0, len(data), 0, len(data))+data


class Sequence:
    """All replies are predetermined by the fixture, never by external resources."""
    def __init__(self, check, i, name, items, limit, donor=None):
        self.check, self.i, self.name = check, i, f'{i}-{name}'
        self.items, self.limit, self.donor = items, limit, donor
        self.sequence = 0
        self.raw = initial(items, limit)
        self.packets = []
        self.pending = {}

    def emit(self, mode, key, arg=0, cap=0, data=b''):
        expected = result(mode, self.sequence + 1, key, arg, cap, data)
        packet = self.check(self.i, f'{self.name}-event-{self.sequence}', self.raw, expected,
                            'handoff', self.name, self.sequence == 0)
        self.sequence += 1
        return packet[64:]

    def answer(self, body=b'', number=None):
        n = len(body) if number is None else number
        self.raw = request(b'HMRDQ001', (2, self.sequence, n), body)

    def parent(self, j, title, phase):
        name = f'{self.name}-{j}-parent-{phase}'
        label = title.encode()
        token = 40+phase
        packet = self.emit(2, 3, phase, data=parent_request(title))
        self.check(650, name+'-0', packet, parent_result(1, 1, 1), 'dependency', name, True)
        value = self.check(650, name+'-1', request(b'HPRDQ001', (2, 1, token)),
                           parent_result(6, 1, token, len(label), label), 'dependency', name)
        self.answer(value)
        self.pending[phase] = name
        self.emit(1, 1, token, data=label+b'\0')
        self.answer(number=26+phase)

    def finish_parent(self, phase):
        self.emit(1, 3, 26+phase)
        self.answer()
        self.emit(2, 4, phase)
        name = self.pending.pop(phase)
        self.check(650, name+'-2', request(b'HPRDQ001', (3, 1)), parent_result(1, 2, 5, 40+phase),
                   'dependency', name)
        last = self.check(650, name+'-3', request(b'HPRDQ001', (2, 2, 0)),
                          parent_result(0, 2), 'dependency', name)
        self.answer(last)

    def terminal(self, data, role, mode=0):
        need(not self.pending, self.name)
        expected = result(mode, self.sequence, data=data)
        packet = self.check(self.i, self.name+'-final', self.raw, expected, role, self.name)
        return packet[64:]

    def run(self):
        for j, (title, data) in enumerate(self.items):
            name = f'{self.name}-{j}'
            n = len(data)
            metadata = sample_metadata(j, n)
            self.parent(j, title, 0)
            for _ in range(2):
                self.emit(1, 2, 26)
                self.answer(metadata, 0)
            if n > self.limit:
                self.finish_parent(0)
                error = self.terminal(oversized(), 'reject', 3)
                self.check(653, name+'-format', error, b'ValueError: '+oversized()[64:], 'dependency')
                return None

            packet = self.emit(2, 2, data=b'HSTVER01'+q(1, 1, 2+j, n, 3+j, 4, 5, 6+j))
            self.answer(self.check(652, name+'-version', packet, version(j, n), 'dependency'))
            cursor = 0
            for chunk in (data[:1], data[1:], b''):
                if not chunk and cursor != n:
                    continue
                self.emit(1, 5, 26, self.limit + 1 - cursor)
                self.answer(chunk)
                cursor += len(chunk)
                if not chunk:
                    break
            self.emit(1, 2, 26)
            self.answer(metadata, 0)

            packet = self.emit(2, 5, data=b'HUTFQ001'+q(n)+data)
            expected = utf8_result(data)
            dep = 654 if self.i == 649 else 647
            answer = self.check(dep, name+'-utf8', packet, expected,
                                'reject' if len(expected) > 64 else 'dependency')
            self.answer(answer)
            if len(expected) > 64:
                self.finish_parent(0)
                self.terminal(expected, 'reject', 3)
                return None
            self.parent(j, title, 1)
            for _ in range(2):
                self.emit(1, 2, 27)
                self.answer(metadata, 0)
            self.finish_parent(1)

            reserved = n if self.i == 656 else 0
            packet = self.emit(2, 1, data=b'HRCODEC1'+q(2, reserved)+data)
            if reserved:
                # Both frozen codec copies reject the old nonzero reserved word.
                for k in (648, 655):
                    self.check(k, name+'-legacy', packet, BAD, 'reject')
                if self.donor is None:
                    # Empty result body models a failed dependency. End the trace.
                    self.answer()
                    self.check(self.i, self.name+'-unavailable', self.raw, BAD, 'reject', self.name)
                    return None
                # A separate, explicitly marked comparison with an actual 649 frame.
                # Do not rewrite bytes 16..23 or credit this as a strict success.
                current = self.donor[j]
                need(current[:16] == packet[:16] and current[24:] == packet[24:] and
                     current[16:24] == bytes(8), ('corresponding packet', j))
                packet = current
            self.packets.append(packet)
            digest = sha256(data).hexdigest().encode()
            dep = 648 if self.i == 649 else 655
            self.answer(self.check(dep, name+'-digest', packet, digest, 'dependency'))
            self.finish_parent(0)
        return self.terminal(json_result(self.items), 'positive' if self.donor is None else 'control')


def exercise(check):
    for name, items in (('latin', LATIN), ('mixed', MIXED), ('empty', EMPTY), ('pair', TWO_EMPTY)):
        current = Sequence(check, 649, name, items, 64)
        body = current.run()
        prev = Sequence(check, 656, name, items, 64)
        strict = prev.run()
        if any(data for _, data in items):
            need(strict is None, ('reserved mismatch expected', name))
            prev = Sequence(check, 656, name+'-paired', items, 64, current.packets)
            need(prev.run() == body, ('paired', name))
        else:
            need(strict == body, ('strict', name))
    for i in IDS:
        Sequence(check, i, 'ceiling', TOO_LONG, 4).run()
        Sequence(check, i, 'invalid', BROKEN, 8).run()
        check(i, 'short', initial(LATIN, 32)[:-1], BAD, 'reject', 'short', True)
