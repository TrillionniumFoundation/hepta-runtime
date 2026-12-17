"""Strict Python boundary for the new, isolated HIA arithmetic kernel.

This wrapper authenticates only the chosen local ELF bytes. It is not an
authenticated episode stream, alpha ledger, checkpoint policy or deployment.
"""
import ctypes
import hashlib
from pathlib import Path

from eprocess_reference import DomainError, INVALID, layout


class NativeKernel:
    def __init__(self, artifact, expected_sha256):
        self.artifact = Path(artifact).resolve(strict=True)
        raw = self.artifact.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if not isinstance(expected_sha256, str) or actual != expected_sha256:
            raise DomainError("NATIVE_ARTIFACT_SHA_MISMATCH")
        self.artifact_sha256 = actual
        self.library = ctypes.CDLL(str(self.artifact))
        self.raw_initial = self.library.ndu_eprocess_initial
        self.raw_initial.argtypes = [ctypes.c_uint64] * 4
        self.raw_initial.restype = ctypes.c_uint64
        self.raw_step = self.library.ndu_eprocess_step
        self.raw_step.argtypes = [ctypes.c_uint64] * 6
        self.raw_step.restype = ctypes.c_uint64
        self.raw_status = self.library.ndu_eprocess_status
        self.raw_status.argtypes = [ctypes.c_uint64] * 5
        self.raw_status.restype = ctypes.c_uint64

    def initial(self, config):
        layout(*config.arguments)
        capital = int(self.raw_initial(*config.arguments))
        if capital == INVALID:
            raise DomainError("NATIVE_REJECTED_VALID_CONFIGURATION")
        return capital

    def step(self, capital, q, config):
        _, _, cap = layout(*config.arguments)
        if type(capital) is not int or not 0 <= capital <= cap:
            raise DomainError("CAPITAL_DOMAIN")
        if type(q) is not int or not -config.bound <= q <= config.bound:
            raise DomainError("OBSERVATION_OUT_OF_BOUND")
        answer = int(self.raw_step(capital, config.bound + q, *config.arguments))
        if answer == INVALID or answer > cap:
            raise DomainError("NATIVE_INVALID_RESULT")
        return answer

    def status(self, capital, config):
        _, _, cap = layout(*config.arguments)
        if type(capital) is not int or not 0 <= capital <= cap:
            raise DomainError("CAPITAL_DOMAIN")
        code = int(self.raw_status(capital, *config.arguments))
        if code not in (0, 1):
            raise DomainError("NATIVE_INVALID_STATUS")
        return code

