"""Owned-memory adapter to the actual HIA F32 replacement kernel.

This adapter returns candidate bytes. The caller owns whole-artifact publication,
checkpoint/evaluator binding and rollback. It never invokes an installed MCP tool.
"""
import ctypes
import hashlib
from pathlib import Path
import time

from runtime_identity import MANIFEST_SHA256, load_qualified_runtime

ENTRY = 'wsp_f32_replace_chunk_v1'
PARAMS = ['readbuf', 'readbuf', 'readbuf', 'mutbuf', 'usize', 'usize']
MAX_CHUNK_BYTES = 65536
MAX_TENSOR_BYTES = 16 * 1024 * 1024
ELF_SHA256 = 'dac003e48fabbb9baadf8b779c57036a0f430ba6870e5f8712c98867e016f435'
ROOT = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeRefusal(ValueError):
    def __init__(self, receipt):
        self.receipt = receipt
        super().__init__('HIA chunk refused: ABI=%d Core=%d' % (receipt['abi_status'], receipt['core_status']))


class NativeF32Chunks:
    """One sealed ELF context, at most 16,384 binary32 words in each native call."""

    def __init__(self, compiler_root='/workspace/scratch/131612d1dcfb/language', elf_path=None):
        self.compiler_root = Path(compiler_root)
        self.elf_path = Path(elf_path) if elf_path is not None else ROOT / 'build_f32_v2' / (ENTRY + '.so')
        self._loader = None
        self._function = None
        self.receipts = []
        self.runtime_identity = None

    def __enter__(self):
        if self._loader is not None:
            raise RuntimeError('native context is already open')
        elf = self.elf_path.read_bytes()
        if sha(elf) != ELF_SHA256:
            raise ValueError('ELF differs from qualified identity')
        hia_agent_runner, runtime_identity = load_qualified_runtime(self.compiler_root)
        signatures = {ENTRY: {'abi': hia_agent_runner.BUFFER_PROFILE, 'params': PARAMS, 'returns': ['u32']}}
        self._loader = hia_agent_runner._sealed_native_functions(elf, signatures)
        try:
            self._function = self._loader.__enter__()[ENTRY]
        except BaseException:
            self._loader = None
            raise
        self.runtime_identity = runtime_identity
        return self

    def __exit__(self, kind, value, traceback):
        try:
            return self._loader.__exit__(kind, value, traceback)
        finally:
            self._function = None
            self._loader = None

    def replace_chunk(self, source, expected, replacement, *, start_word, total_words):
        if self._function is None:
            raise RuntimeError('native context is not open')
        if any(type(x) is not bytes for x in (source, expected, replacement)):
            raise TypeError('all three inputs must be immutable bytes')
        if any(len(x) > MAX_CHUNK_BYTES for x in (source, expected, replacement)):
            raise ValueError('chunk exceeds the existing 64 KiB loan bound')
        if any(type(x) is not int or not 0 <= x < 1 << 64 for x in (start_word, total_words)):
            raise ValueError('logical indices must be unsigned 64-bit integers')
        raw = [source, expected, replacement, b'\xd3' * len(source)]
        before = [b'\xa7' * 32 + value + b'\x5e' * 32 for value in raw]
        owners = [(ctypes.c_ubyte * len(value)).from_buffer_copy(value) for value in before]
        args = []
        for owner, value in zip(owners, raw):
            args += [ctypes.addressof(owner) + 32, len(value)]
        started, cpu = time.monotonic(), time.process_time()
        returned = int(self._function(*args, start_word, total_words))
        wall, cpu_elapsed = time.monotonic() - started, time.process_time() - cpu
        after = [bytes(owner) for owner in owners]
        receipt = {'schema': 'hepta.wsp.chunk-receipt.v2', 'native_call': True,
                   'runtime_dependency_manifest_sha256': MANIFEST_SHA256,
                   'start_word': start_word, 'word_count': len(source) // 4, 'total_words': total_words,
                   'abi_status': returned >> 32, 'core_status': returned & 0xffffffff,
                   'source_sha256': sha(source), 'expected_sha256': sha(expected),
                   'replacement_sha256': sha(replacement), 'elf_sha256': ELF_SHA256,
                   'wall_seconds': wall, 'cpu_seconds': cpu_elapsed}
        self.receipts.append(receipt)
        if after[:3] != before[:3]:
            raise RuntimeError('native call changed a read-only complete owner')
        if returned != 1:
            if after[3] != before[3]:
                raise RuntimeError('refused native call changed its complete destination owner')
            raise NativeRefusal(receipt)
        if after[3] != before[3][:32] + replacement + before[3][-32:]:
            raise RuntimeError('native candidate or destination canary differs')
        receipt['full_owner_checks_passed'] = True
        return after[3][32:32 + len(source)]

    def replace_tensor(self, source, expected, replacement):
        """Return a complete unpersisted tensor only after every chunk succeeds."""
        if self._function is None:
            raise RuntimeError('native context is not open')
        if any(type(x) is not bytes for x in (source, expected, replacement)):
            raise TypeError('all tensor inputs must be immutable bytes')
        if len(source) != len(expected) or len(source) != len(replacement) or len(source) % 4:
            raise ValueError('tensor byte lengths must be equal and whole binary32 words')
        if len(source) > MAX_TENSOR_BYTES:
            raise ValueError('tensor exceeds the declared 16 MiB host memory budget')
        if not source:
            return self.replace_chunk(source, expected, replacement, start_word=0, total_words=0)
        candidate = []
        for offset in range(0, len(source), MAX_CHUNK_BYTES):
            end = min(offset + MAX_CHUNK_BYTES, len(source))
            candidate.append(self.replace_chunk(source[offset:end], expected[offset:end], replacement[offset:end],
                                                start_word=offset // 4, total_words=len(source) // 4))
        result = b''.join(candidate)
        if sha(result) != sha(replacement):
            raise RuntimeError('complete materialized tensor identity differs')
        return result
