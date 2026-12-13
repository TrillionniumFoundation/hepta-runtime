"""Exercise the full native fit, forward, inverse and scoring with synthetic data."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'wsp17'))
from smoke import example


def fixture():
    source = bytearray.fromhex(example()['source'])
    source[-4:] = struct.pack('<f', 1.0)
    weights = [-1.0, 1.0] + [0.0]*767
    pack = bytearray(b'W17GEN01') + source + struct.pack('<769f', *weights)
    days = [i//32 for i in range(935)]
    labels = [0 if i%5 else 1 for i in range(935)]
    pack.extend(struct.pack('<1870q', *days, *labels))
    h = bytearray(7*768*4)
    for k in range(7):
        struct.pack_into('<f', h, 4*(768*k+k), 1.0)
    pack.extend(h*935)
    return pack, bytes(source)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("normal Python assertions required")
    binary = ROOT/'target'/'debug'/'wsp17-generate'
    packet, source = fixture()
    result = json.loads(subprocess.check_output([binary], input=packet))
    assert hashlib.sha256(source).hexdigest() == result['restored'] == result['source']
    assert result['changed'] > 0 and result['selected'] != result['source']
    assert result['f']['candidate']['nll'] < result['f']['baseline']['nll']
    assert not result["f"]["offline_accept"]  # No within-day variation.
    assert 'private_oracle' not in result
    for changes in (packet[:-1], packet+b'!', packet[:8]+bytes(9988)+packet[9996:]):
        p = subprocess.run([binary], input=changes, capture_output=True)
        assert p.returncode != 0 and not p.stdout
    print("Native generator and inverse verified with the synthetic packet.")
