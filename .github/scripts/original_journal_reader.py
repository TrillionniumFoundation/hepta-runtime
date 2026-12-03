"""Independent streaming journal decoder: retained full validator plus RUN custody."""
from collections import Counter, deque
import hashlib, struct

def decode(frame):
    magic, raw_size, payload_size, mode = struct.unpack_from('<8s3Q', frame)
    assert magic in (b'HIAQAZ01', b'HIAQAZ02')
    assert 0 < raw_size <= 65504 and payload_size == len(frame) - 32
    assert mode <= (1 if magic == b'HIAQAZ01' else 2)
    if mode == 0:
        assert raw_size == payload_size
        return frame[32:]
    out = bytearray()
    pos = 32
    while pos < len(frame):
        if mode == 1:
            assert len(frame) - pos >= 8
            token, = struct.unpack_from('<Q', frame, pos)
            pos += 8
            amount = token >> 1
            assert amount > 0
            if token & 1:
                assert len(frame) - pos >= 8 and amount * 8 <= raw_size - len(out)
                out.extend(frame[pos:pos + 8] * amount)
                pos += 8
            else:
                assert amount <= min(len(frame) - pos, raw_size - len(out))
                out.extend(frame[pos:pos + amount])
                pos += amount
        else:
            assert len(frame) - pos >= 3
            token, amount = struct.unpack_from('<BH', frame, pos)
            pos += 3
            assert 0 < amount <= raw_size - len(out)
            if token == 0:
                assert amount <= len(frame) - pos
                out.extend(frame[pos:pos + amount])
                pos += amount
            else:
                assert token == 1 and amount >= 8 and (len(frame) - pos >= 2)
                distance, = struct.unpack_from('<H', frame, pos)
                pos += 2
                assert 0 < distance <= len(out)
                pattern = out[-distance:]
                out.extend(pattern * (amount // distance) + pattern[:amount % distance])
    assert pos == len(frame) and len(out) == raw_size
    return bytes(out)

class Journal:

    def __init__(self, plan):
        assert plan[:8] == b'HIAQPL01'
        self.plan, self.plan_at = (plan, 32)
        self.plan_nodes = struct.unpack_from('<Q', plan, 8)[0]
        self.complete = self.started = self.logical = self.result_remaining = 0
        self.header = bytearray()
        self.prefix = b''
        self.prefix_at = 0
        self.current = None
        self.counts, self.result_bytes = (Counter(), Counter())
        self.failures = []
        self.tail = deque(maxlen=12)
        self.digest = hashlib.sha256()
        self.runs = []
        self.driver_pid = None
        self.deadline_ns = None

    def consume(self, raw):
        self.digest.update(raw)
        self.logical += len(raw)
        at = 0
        while at < len(raw):
            if self.current is None:
                take = min(64 - len(self.header), len(raw) - at)
                self.header += raw[at:at + take]
                at += take
                if len(self.header) != 64:
                    continue
                h = struct.unpack('<8Q', self.header)
                assert h[0] == int.from_bytes(b'HIAQJL01', 'little')
                assert h[1] == self.complete and self.complete < self.plan_nodes, h
                op, ident, nargs, payload = struct.unpack_from('<4Q', self.plan, self.plan_at)
                assert tuple(h[2:6]) == (op, ident, nargs, payload), (self.complete, h)
                end = self.plan_at + 32 + nargs * 8 + payload
                assert end <= len(self.plan)
                self.prefix = self.plan[self.plan_at + 32:end]
                self.prefix_at = 0
                self.plan_at = end
                self.result_remaining = h[6]
                self.current = dict(index=h[1], op=op, ident=ident, failure=h[7], args=list(struct.unpack_from('<' + 'Q' * nargs, self.prefix)), payload_bytes=payload, result_bytes=h[6], result_prefix=bytearray(), request=bytearray())
                data = self.prefix[nargs * 8:]
                self.current['payload_prefix_hex'] = data[:80].hex()
                if data and len(data) <= 120 and all((32 <= x < 127 for x in data)):
                    self.current['payload_text'] = data.decode('ascii')
                self.started += 1
                self.header.clear()
            if self.prefix_at < len(self.prefix):
                take = min(len(self.prefix) - self.prefix_at, len(raw) - at)
                assert raw[at:at + take] == self.prefix[self.prefix_at:self.prefix_at + take]
                self.prefix_at += take
                at += take
            if self.prefix_at == len(self.prefix) and self.result_remaining:
                take = min(self.result_remaining, len(raw) - at)
                needed = max(0, 192 - len(self.current['result_prefix']))
                self.current['result_prefix'] += raw[at:at + min(take, needed)]
                prefix = self.current['result_prefix']
                if self.current['op'] == 5 and len(prefix) >= 64:
                    h = struct.unpack_from('<8Q', prefix)
                    assert h[0] == int.from_bytes(b'HIAQRR01', 'little') and h[3] == 128 and h[5] == h[7] == 0
                    assert h[1] <= 16777216 and h[2] <= 16777216 and h[4] <= 1048576 and h[6] <= 65536
                    request_at = 64 + h[3] + h[1] + h[2] + h[4]
                    assert request_at + h[6] == self.current['result_bytes']
                    result_at = self.current['result_bytes'] - self.result_remaining
                    low = max(result_at, request_at)
                    high = min(result_at + take, request_at + h[6])
                    if low < high:
                        self.current['request'] += raw[at + low - result_at:at + high - result_at]
                self.result_remaining -= take
                at += take
            if self.prefix_at == len(self.prefix) and self.result_remaining == 0:
                row = self.current
                prefix = bytes(row.pop('result_prefix'))
                row['result_prefix_hex'] = prefix.hex()
                request = bytes(row.pop('request'))
                if row['op'] == 5:
                    assert len(prefix) == 192 and row['failure'] == 0
                    h = struct.unpack_from('<8Q', prefix)
                    r = struct.unpack_from('<16Q', prefix, 64)
                    assert r[0] == int.from_bytes(b'HIASBR01', 'little') and r[2] == 0 and r[4] >= 2
                    assert r[5] == r[6] == h[1] and r[7] == r[8] == h[2]
                    assert r[9:12] == (0, 0, 0) and r[12] == r[13] == r[15] == 1
                    assert len(request) == h[6] and request[:8] == b'HIASUB01'
                    q = struct.unpack_from('<16Q', request)
                    assert q[1] == self.driver_pid and 0 < q[2] <= self.deadline_ns
                    assert q[11:16] == (16777216, 16777216, 3000000000, 0, 0)
                    assert row['args'][2] == 20 and row['args'][4] == 0
                    self.runs.append({'node':row['index'], 'result_header':list(h), 'receipt':list(r),
                                      'request':{'bytes':len(request),'sha256':hashlib.sha256(request).hexdigest()},
                                      'request_header':list(q)})
                    row['process_result_header_u64'] = list(h)
                else:
                    assert request == b''
                self.counts[row['op']] += 1
                self.result_bytes[row['op']] += row['result_bytes']
                self.tail.append(row)
                if row['failure']:
                    self.failures.append(row)
                self.complete += 1
                self.current = None

    def finish(self):
        current = None
        if self.current is not None:
            current = {k: bytes(v).hex() if isinstance(v, bytearray) else v for k, v in self.current.items()}
            current.update(prefix_remaining=len(self.prefix) - self.prefix_at, result_remaining=self.result_remaining)
        return dict(plan_nodes=self.plan_nodes, complete_records=self.complete, started_records=self.started, plan_prefix_bytes=self.plan_at, full_plan_consumed=self.plan_at == len(self.plan), all_plan_records_complete=self.complete == self.plan_nodes and (not self.header) and (current is None) and (not self.failures), logical_bytes=self.logical, logical_sha256=self.digest.hexdigest(), complete_operations=dict(self.counts), result_bytes_by_operation=dict(self.result_bytes), trailing_header_bytes=len(self.header), incomplete_record=current, failed_records=self.failures, last_complete_records=list(self.tail))

def journal_progress(raw, plan, driver_pid, deadline_ns):
    parser = Journal(plan)
    parser.driver_pid = driver_pid
    parser.deadline_ns = deadline_ns
    at = 0
    boundaries = {}
    chunks, modes = (Counter(), Counter())
    incomplete = None
    while at < len(raw):
        if len(raw) - at < 32:
            incomplete = dict(offset=at, available=len(raw) - at, reason='partial physical header')
            break
        magic, size, payload, mode = struct.unpack_from('<8s3Q', raw, at)
        assert 0 < size <= 65504
        end = at + 32 + payload
        if end > len(raw):
            incomplete = dict(offset=at, available=len(raw) - at, expected=32 + payload, reason='partial physical frame')
            break
        if magic == b'HIAQAZ03':
            assert payload == 8 and mode == 3
            prior, = struct.unpack_from('<Q', raw, at + 32)
            assert prior in boundaries and at - prior >= 64
            length, original_size = boundaries[prior]
            assert length <= at - prior and original_size == size and (length >= 64)
            decoded = decode(raw[prior:prior + length])
        else:
            assert magic in (b'HIAQAZ01', b'HIAQAZ02')
            decoded = decode(raw[at:end])
            boundaries[at] = (end - at, size)
        assert len(decoded) == size
        chunks[magic.decode()] += 1
        modes[mode] += 1
        parser.consume(decoded)
        at = end
    return dict(encoded_bytes=len(raw), encoded_sha256=hashlib.sha256(raw).hexdigest(), complete_physical_bytes=at, incomplete_physical_frame=incomplete, chunks=dict(chunks), modes=dict(modes), run_custody=parser.runs, **parser.finish())
