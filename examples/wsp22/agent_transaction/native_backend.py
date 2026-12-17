"""Transport adapter for the existing native artifact tools, not a patch engine.

An operator supplies the executable/arguments/environment and their commitment.
Artifact readback runs on the same controller account as the native MCP server.
No remote shell, model activation, or alternate artifact owner is introduced.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import time


def digest(data):
    return sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_regular(path, maximum):
    """No symlink components; stable descriptor metadata and a bounded read."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'absolute normalized file required')
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size <= maximum, 'unsafe file or extent')
            body = bytearray()
            while len(body) <= maximum:
                block = os.read(fd, min(65536, maximum + 1 - len(body)))
                if not block:
                    break
                body.extend(block)
            after = os.fstat(fd)
            require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    and len(body) == before.st_size, 'file changed during read')
            return bytes(body)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def worker_environment():
    """Declared execution pins, not a claim to attest every OS/shared dependency."""
    import numpy as np
    from numpy._core import _multiarray_umath
    executable = Path(sys.executable).resolve(strict=True)
    extension = Path(_multiarray_umath.__file__).resolve(strict=True)
    return {'python': sys.version, 'python_executable_sha256': digest(read_regular(executable, 64 << 20)),
            'numpy': np.__version__, 'numpy_core_sha256': digest(read_regular(extension, 64 << 20))}


class NativeArtifactBackend:
    """Connect an operator-owned MCP call function and local immutable readback.

    The callable, filesystem account and native binary are trusted. Tool text is
    not sufficient evidence: the complete returned artifact is independently read
    and hashed by the coordinator. Runtime's native manifest remains its owner.
    """

    def __init__(self, call_tool, *, identity, artifact_root):
        self.call_tool = call_tool
        self._identity = json.loads(canonical(identity))
        self.artifact_root = Path(artifact_root)
        require(self.artifact_root.is_absolute(), 'absolute native artifact root required')

    def identity(self):
        return {'transport': json.loads(canonical(self._identity)), 'artifact_root': str(self.artifact_root)}

    def patch(self, params):
        return self.call_tool('weight_artifact_patch', params)

    def restore(self, artifact_id):
        return self.call_tool('weight_artifact_restore', {'artifact_id': artifact_id})

    def source(self, path, maximum):
        return read_regular(path, maximum)

    def artifact(self, receipt, maximum):
        ident = receipt.get('artifact_id', '')
        require(len(ident) == 68 and ident.startswith('wa1_')
                and all(c in '0123456789abcdef' for c in ident[4:]), 'native artifact ID')
        path = self.artifact_root / ident / 'model.safetensors'
        require(str(path) == receipt.get('artifact_path'), 'artifact path differs from pinned owner')
        require(str(path.parent / 'manifest.json') == receipt.get('manifest_path'), 'manifest owner differs')
        return read_regular(path, maximum)


class StdioTransport:
    """One bounded MCP session per tool call against an operator-pinned binary.

    This is a controller-local adapter. A transport timeout is an unknown effect,
    never a reason to create a fresh candidate identity. The transaction records
    that uncertainty and reconciles the identical native operation on recovery.
    """

    def __init__(self, command, executable_sha256, *, environment, cwd, timeout=330):
        require(isinstance(command, list) and command and all(isinstance(x, str) for x in command), 'command')
        require(Path(command[0]).is_absolute() and Path(cwd).is_absolute(), 'absolute executable/cwd')
        require(type(timeout) is int and 1 <= timeout <= 600, 'transport deadline')
        self.command, self.executable_sha256 = command, executable_sha256
        self.environment, self.cwd, self.timeout = dict(environment), cwd, timeout

    def identity(self):
        return {'kind': 'hepta-native-mcp-stdio', 'command': self.command,
                'executable_sha256': self.executable_sha256,
                'environment_sha256': digest(canonical(self.environment)),
                'cwd': self.cwd, 'timeout_seconds': self.timeout}

    def __call__(self, name, arguments):
        # Execute the same open inode that was hashed, not a subsequently replaced path.
        body = read_regular(self.command[0], 512 << 20)
        require(digest(body) == self.executable_sha256, 'native executable identity changed')
        fd = os.open(self.command[0], os.O_RDONLY | os.O_NOFOLLOW)
        try:
            with os.fdopen(os.dup(fd), 'rb') as inp:
                require(digest(inp.read()) == self.executable_sha256, 'native executable changed before launch')
            process = subprocess.Popen(self.command, executable=f'/proc/self/fd/{fd}',
                                       pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, env=self.environment, cwd=self.cwd,
                                       start_new_session=True)
            try:
                deadline = time.monotonic() + self.timeout
                selector = selectors.DefaultSelector()
                selector.register(process.stdout, selectors.EVENT_READ)
                write_selector = selectors.DefaultSelector()
                os.set_blocking(process.stdin.fileno(), False)
                write_selector.register(process.stdin, selectors.EVENT_WRITE)
                pending = bytearray()

                def send(value):
                    # A bounded request can still exceed the pipe capacity. A
                    # peer that initializes and then stops reading must not
                    # bypass the same operation deadline while this lock lives.
                    pending_write = memoryview(canonical(value) + b'\n')
                    while pending_write:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not write_selector.select(remaining):
                            raise TimeoutError('native MCP write deadline; effect may be unknown')
                        try:
                            written = os.write(process.stdin.fileno(), pending_write)
                        except BlockingIOError:
                            continue
                        require(written > 0, 'native MCP stopped reading; effect may be unknown')
                        pending_write = pending_write[written:]

                def receive(expected):
                    while True:
                        while b'\n' in pending:
                            line, _, rest = pending.partition(b'\n')
                            pending[:] = rest
                            item = json.loads(line)
                            if item.get('id') == expected:
                                require('error' not in item, 'native MCP request failed; effect may be unknown')
                                return item['result']
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise TimeoutError('native MCP response deadline; reconcile identical request only')
                        block = os.read(process.stdout.fileno(), 65536)
                        require(bool(block), 'native MCP closed before receipt; effect may be unknown')
                        pending.extend(block)
                        require(len(pending) <= 8 << 20, 'native MCP response extent exceeded')

                send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
                    'protocolVersion': '2024-11-05', 'capabilities': {},
                    'clientInfo': {'name': 'hepta-wsp22-transaction', 'version': '1'}}})
                receive(1)
                send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
                send({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                      'params': {'name': name, 'arguments': arguments}})
                result = receive(2)
                require(not result.get('isError'), 'native tool rejected request; inspect same identity')
                if isinstance(result.get('structuredContent'), dict):
                    return result['structuredContent']
                texts = [item['text'] for item in result['content'] if item.get('type') == 'text']
                require(len(texts) == 1, 'ambiguous native receipt')
                return json.loads(texts[0])
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                if 'selector' in locals():
                    selector.close()
                if 'write_selector' in locals():
                    write_selector.close()
        finally:
            os.close(fd)
