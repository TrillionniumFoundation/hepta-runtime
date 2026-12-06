#!/usr/bin/python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test-only local MUX peer; no host authentication or remote execution claim.

The production direct owner performs a real Unix-socket readiness exchange
before it can enter the original application command. Keep that boundary in
the application fixtures, including the no-reconnect slave requirement.
"""

import json
import os
import socket
import struct
import sys


def _hepta_test_trace(kind, **fields):
    path = os.environ["HEPTA_TEST_SSH_TRANSPORT_TRACE"]
    line = json.dumps({"kind": kind, "pid": os.getpid(), **fields}) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        data = line.encode()
        if os.write(fd, data) != len(data):
            raise RuntimeError("incomplete test transport trace")
    finally:
        os.close(fd)


def _hepta_test_receive(stream, length):
    result = bytearray()
    while len(result) != length:
        part = stream.recv(length - len(result))
        if not part:
            raise EOFError("test MUX peer closed its original connection")
        result.extend(part)
    return bytes(result)


def _hepta_test_packet(stream):
    length = struct.unpack("!I", _hepta_test_receive(stream, 4))[0]
    if length not in (8, 12):
        raise RuntimeError("unexpected test MUX packet length")
    return struct.unpack("!" + "I" * (length // 4), _hepta_test_receive(stream, length))


def _hepta_test_send(stream, *values):
    stream.sendall(struct.pack("!" + "I" * (len(values) + 1), 4 * len(values), *values))


def _hepta_test_transport():
    args = sys.argv[1:]
    if args.count("-S") != 1:
        raise RuntimeError("application fixture requires the original owned control socket")
    path = args[args.index("-S") + 1]
    required = {"BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no",
                "ControlPersist=no", "ForkAfterAuthentication=no",
                "ClearAllForwardings=yes", "PermitLocalCommand=no", "RemoteCommand=none"}
    if not required.issubset(args):
        raise RuntimeError("application fixture transport policy changed")
    if "ControlMaster=yes" in args:
        if "ControlMaster=no" in args or "-N" not in args or "-n" not in args:
            raise RuntimeError("test master must remain a non-effectful connection")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            os.chmod(path, 0o600)
            listener.listen(8)
            _hepta_test_trace("master_published", socket=path)
            while True:
                connection, _ = listener.accept()
                with connection:
                    try:
                        _hepta_test_send(connection, 1, 4)
                        if _hepta_test_packet(connection) != (1, 4):
                            raise RuntimeError("test MUX client hello differs")
                        request = _hepta_test_packet(connection)
                        if len(request) != 2 or request[0] != 0x10000004:
                            raise RuntimeError("test MUX request was not ALIVE_CHECK")
                        _hepta_test_trace("master_readiness", socket=path)
                        _hepta_test_send(connection, 0x80000005, request[1], os.getpid())
                    except (EOFError, ConnectionError):
                        # The owner may cancel readiness; its original master
                        # remains alive and owned until the production cleanup.
                        continue
    elif "ControlMaster=no" in args:
        if "ProxyCommand=/usr/bin/false" not in args or "-N" in args or "-n" in args:
            raise RuntimeError("test slave cannot reconnect or become a master")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.connect(path)
            if _hepta_test_packet(connection) != (1, 4):
                raise RuntimeError("original test master hello differs")
            _hepta_test_send(connection, 1, 4)
            _hepta_test_send(connection, 0x10000004, 1)
            alive = _hepta_test_packet(connection)
            if len(alive) != 3 or alive[:2] != (0x80000005, 1):
                raise RuntimeError("original test master did not acknowledge readiness")
            if sys.platform.startswith("linux"):
                pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if (pid, uid) != (alive[2], os.geteuid()):
                    raise RuntimeError("original test master peer identity differs")
            _hepta_test_trace("slave_ready", socket=path, master_pid=alive[2])
    else:
        raise RuntimeError("application fixture must use the reviewed owned transport")


_hepta_test_transport()
