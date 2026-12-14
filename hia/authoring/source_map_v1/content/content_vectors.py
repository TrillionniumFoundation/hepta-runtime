# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independent UTF-16 reference representation and deterministic test vectors."""
import random
import struct


def q(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def wire(raw, used=0, line=0, column=0, enabled=1):
    return b'HSMC0001' + q(1, len(raw), used, line, column, enabled, 0) + raw


def table(text):
    raw = text.encode('utf-16-le')
    units = struct.unpack('<' + 'H' * (len(raw) // 2), raw)
    rows, start, at = [], 0, 0
    while at < len(units):
        if units[at] in (10, 13, 8232, 8233):
            rows.append((start, at - start))
            at += 2 if units[at] == 13 and at + 1 < len(units) and units[at + 1] == 10 else 1
            start = at
        else:
            at += 1
    rows.append((start, at - start))
    return rows, len(units)


def vectors():
    cases, requests = [], []
    def add(label, text, used=0, position=(0, 0), enabled=1, vm=True):
        rows, units = table(text)
        positions = [list(position)]
        positions += [[i, c] for i, (_, n) in enumerate(rows) for c in sorted({0, n, n + 1})]
        requests.append(dict(op='content', text=text, used=used, positions=positions))
        cases.append(dict(label=label, input=wire(text.encode(), used, *position, enabled),
            reference_index=len(requests)-1, reference_positions=positions, rows=rows,
            units=units, used=used, enabled=enabled, capacity=96+16*len(rows), workspace=80, vm=vm))
    texts = ['', 'abc', 'a🔥b', '🔥', 'a\r\nb\rc\nd\u2028e\u2029', '\r\n', '\r\r\n',
             '\n\r\n', '\r', '\n', '\u2028\u2029', 'a\u0085b', '\0x\0', '\ufeffa',
             '\x7f\u0080\u07ff\u0800\ud7ff\ue000\uffff', '\U00010000\U0010ffff', '火星🦉\r\n\t尾']
    for i, text in enumerate(texts):
        rows, _ = table(text)
        positions = [(0, 0), (0, 1), (0, rows[0][1]), (0, rows[0][1]+1),
                     (len(rows)-1, rows[-1][1]), (len(rows), 0), (4294967295, 4294967295)]
        for j, position in enumerate(dict.fromkeys(positions)):
            add('fixed-%02d-query-%02d' % (i, j), text, position=position)
        for j, used in enumerate((1000000-len(rows), 1000001-len(rows), 1000001, 18446744073709551615)):
            add('fixed-%02d-budget-%d' % (i, j), text, used=used)
        add('fixed-%02d-query-disabled' % i, text, enabled=0)
    rng = random.Random(0xCF09)
    alphabet = ['a', 'é', '中', '🔥', '\r', '\n', '\r\n', '\u2028', '\u2029',
                '\0', '\u0085', '\ud7ff', '\ue000', '\uffff', '\U0010ffff']
    for i in range(80):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(65)))
        rows, _ = table(text)
        add('random-%03d' % i, text, used=1000000-len(rows) if i % 3 == 0 else 0,
            position=(rng.randrange(len(rows)+2), rng.randrange(6)))
    add('maximum-text-byte-boundary', 'a'*8388608, position=(0,8388608), vm=False)
    def private(label, data, expected, capacity=256, workspace=80):
        cases.append(dict(label=label, input=data, code=expected, capacity=capacity,
                          workspace=workspace, vm=True, reference_index=None))
    malformed = (b'\x80', b'\xc0\x80', b'\xc1\xbf', b'\xc2', b'\xe0\x80\x80',
                 b'\xed\xa0\x80', b'\xf0\x80\x80\x80', b'\xf4\x90\x80\x80',
                 b'\xf5\x80\x80\x80', b'\xff', b'a\xe2\x82', b'\xf0\x9f\x94a')
    for i, raw in enumerate(malformed):
        private('invalid-utf8-%02d' % i, wire(raw), 18)
    good = wire(b'a\r\nb', 0, 1, 1)
    for length in (0,7,63):
        private('short-frame-%d' % length, good[:length], 225)
    for index, value in ((0,0),(8,2),(16,5),(32,4294967296),(40,4294967296),(48,2),(56,1)):
        altered = bytearray(good)
        struct.pack_into('<Q', altered, index, value)
        private('invalid-frame-word-%d' % index, bytes(altered), 225)
    private('short-output-header', good, 224, 63)
    private('short-workspace', good, 224, 256, 63)
    private('short-output-rows', good, 224, 95)
    private('empty-output', good, 224, 0)
    private('oversize-text', wire(b'a'*8388609), 225)
    return cases, requests
