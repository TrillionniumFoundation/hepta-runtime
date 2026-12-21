#!/usr/bin/env python3
"""Dedicated configured native HCSN paired worker; no default metric."""
import os
import sys

thread_keys = ("OPENBLAS_NUM_THREADS", "GOTO_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")
caps = [int(os.environ[k]) for k in thread_keys
        if os.environ.get(k, "").isdigit() and 1 <= int(os.environ[k]) <= 8]
thread_cap = min(caps) if caps else 2
for key in thread_keys:
    os.environ[key] = str(thread_cap)
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

from weight_runtime.hcsn_configuration import CONFIGURED_PRODUCER
from weight_runtime.hcsn_paired import HcsnPairedSession
from weight_runtime.transport import main


def configured_session(session_id):
    return HcsnPairedSession(session_id, CONFIGURED_PRODUCER)


if __name__ == "__main__":
    sys.exit(main(__file__, session_factory=configured_session))
