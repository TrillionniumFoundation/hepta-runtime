"""Run only fixture tests; reject accidental parent-process networking."""
import socket
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path.cwd()))
def denied(*args,**kwargs):
    raise AssertionError("Offline release qualification forbids networking")
socket.socket.connect=denied
socket.create_connection=denied
unittest.main(module=None)
