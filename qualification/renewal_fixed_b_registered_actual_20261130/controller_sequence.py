# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep real controller shutdown receipts before another owner takes its state."""


def clean_shutdown(record):
    return (record.get("owner_reaped") is True
            and record.get("reader_threads_joined") is True
            and not record.get("reader_errors") and record.get("exit_code") == 0)


class ControllerSequence:
    def __init__(self):
        self.clients = []
        self.closed = {}

    def append(self, client):
        if any(client is previous for previous in self.clients):
            raise ValueError("controller already tracked")
        self.clients.append(client)

    def was_closed(self, client):
        return id(client) in self.closed

    def close(self, client):
        if not any(client is previous for previous in self.clients):
            raise ValueError("only the original tracked controller may close")
        key = id(client)
        if key not in self.closed:
            try:
                record = client.close()
            except BaseException as error:
                record = dict(owner_reaped=False, cleanup_certain=False,
                              error_type=type(error).__name__)
            self.closed[key] = record
        return self.closed[key]

    def close_before_next(self, client):
        record = self.close(client)
        if not clean_shutdown(record):
            raise RuntimeError("original controller shutdown uncertain; no next owner")
        return record

    def close_all(self):
        return [self.close(client) for client in self.clients]
