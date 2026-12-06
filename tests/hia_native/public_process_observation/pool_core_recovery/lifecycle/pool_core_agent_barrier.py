#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Test-only actual Unix agent with independently held real connections.

All requests use the original five-byte SSH identities request and the actual
framed identities reply. Barriers only delay delivery on an owned test socket;
no native/Rust result, credential, clock, or private capability is fabricated.
Each accepted connection records its real SO_PEERCRED and byte exchange.
"""
import os
import socket
import struct
import threading
import time
import traceback


class AgentServer:
    def __init__(self, path, body):
        self.path, self.body = path, body
        self.frame = struct.pack('>I', len(body)) + body
        self.rows, self.errors, self.workers, self.gates = [], [], [], []
        self.stop = threading.Event()
        self.condition = threading.Condition()
        self.generation, self.hold_count, self.seen = 0, 0, {}
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        os.chmod(path, 0o775)
        self.listener.listen(16)
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.run, name='core-owned-agent-accept')
        self.thread.start()

    def arm(self, hold_count=1):
        assert 1 <= hold_count <= 32
        with self.condition:
            self.generation += 1
            self.hold_count = hold_count
            self.seen = {}
            return self.generation

    def blocked(self, pids):
        with self.condition:
            self.check()
            return all(any(row['peer'][0] == pid and row['generation'] == self.generation
                           and row['held'] and not row['released'] for row in self.rows) for pid in pids)

    def release_all(self):
        with self.condition:
            for gate in self.gates:
                gate.set()
            self.condition.notify_all()

    def sent_to(self, pids):
        with self.condition:
            self.check()
            return all(any(row['peer'][0] == pid and row['generation'] == self.generation
                           and row['sent'] == len(self.frame) for row in self.rows) for pid in pids)

    def check(self):
        assert not self.errors, self.errors

    def run(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError as error:
                if not self.stop.is_set():
                    self.errors.append(repr(error))
                break
            worker = threading.Thread(target=self.serve, args=(connection,), name='core-owned-agent-peer')
            self.workers.append(worker)
            worker.start()

    def serve(self, connection):
        row = None
        try:
            connection.settimeout(5)
            credentials = list(struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)))
            request = bytearray()
            while len(request) < 5:
                part = connection.recv(5 - len(request))
                if not part:
                    break
                request.extend(part)
            if request:
                assert bytes(request) == b'\0\0\0\x01\x0b', bytes(request).hex()
            gate = threading.Event()
            with self.condition:
                ordinal = self.seen.get(credentials[0], 0) + 1
                self.seen[credentials[0]] = ordinal
                held = self.generation != 0 and ordinal <= self.hold_count
                row = dict(peer=credentials, request=bytes(request).hex(), generation=self.generation,
                           ordinal=ordinal, held=held, released=False, sent=0, chunks=[],
                           entered_monotonic_ns=time.monotonic_ns())
                self.rows.append(row)
                self.gates.append(gate)
                if not held:
                    gate.set()
                self.condition.notify_all()
            while not gate.wait(0.05):
                if self.stop.is_set():
                    break
            with self.condition:
                row['released'] = True
                row['released_monotonic_ns'] = time.monotonic_ns()
            if not self.stop.is_set() and request:
                frame = bytes(self.frame)
                connection.sendall(frame)
                with self.condition:
                    row['sent'] = len(frame)
                    row['reply_hex'] = frame.hex()
                    row['chunks'] = [len(frame)]
                    self.condition.notify_all()
        except (BrokenPipeError, ConnectionResetError, socket.timeout) as error:
            if row is not None:
                row['transport_end'] = type(error).__name__
        except BaseException:
            self.errors.append(traceback.format_exc())
        finally:
            connection.close()

    def close(self):
        self.stop.set()
        self.release_all()
        self.listener.close()
        self.thread.join(timeout=30)
        assert not self.thread.is_alive()
        end = time.monotonic() + 30
        for worker in self.workers:
            worker.join(max(0, end - time.monotonic()))
            assert not worker.is_alive()
        self.check()

