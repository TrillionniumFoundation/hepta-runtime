"""Bounded real-thread counterexample at the original builtin SHA boundary."""
import argparse
import hashlib
import inspect
import json
from pathlib import Path
import sys
import tempfile
import threading
import types


def load(path):
    module = types.ModuleType('_physical_capacity_race')
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def run(module, *, maximum_bytes=4096, maximum_records=1):
    retain, complete = module._physical_byte_pin_issuer(
        maximum_bytes=maximum_bytes, maximum_records=maximum_records)
    module._retain_physical_byte_pin, module._complete_physical_byte_pin = retain, complete
    entered, release = threading.Event(), threading.Event()
    owners, errors, events = {}, [], []
    target, retain_code = hashlib.sha256, retain.__code__
    with tempfile.TemporaryDirectory(prefix='actual-physical-capacity-') as temporary:
        path = Path(temporary) / 'source.bin'
        path.write_bytes(bytes(range(256)) * 16)
        def worker(name):
            def profile(frame, event, arg):
                if event == 'c_call' and arg is target and frame.f_code is retain_code:
                    events.append(name + ':private-sha-entered')
                    if name == 'first':
                        entered.set()
                        if not release.wait(5):
                            raise TimeoutError('bounded first-hash release missing')
            sys.setprofile(profile)
            try:
                owners[name] = module.PhysicalFile(path, Path.read_bytes)
                events.append(name + ':constructor-completed')
            except BaseException as error:
                errors.append((name, type(error).__qualname__, str(error)))
            finally:
                sys.setprofile(None)
        first = threading.Thread(target=worker, args=('first',), daemon=True)
        second = threading.Thread(target=worker, args=('second',), daemon=True)
        first.start()
        try:
            if not entered.wait(5):
                raise TimeoutError('first constructor did not enter actual private SHA')
            second.start()
            second.join(5)
            if second.is_alive():
                raise TimeoutError('second constructor did not finish in bounded control')
        finally:
            release.set()
            first.join(5)
            if second.ident is not None:
                second.join(5)
        if first.is_alive() or second.is_alive():
            raise TimeoutError('thread control did not cleanly terminate')
        if errors or set(owners) != {'first', 'second'}:
            raise AssertionError(('constructors did not both complete', errors, list(owners)))
        state = inspect.getclosurevars(retain).nonlocals
        issued = state['issued']
        held = state.get('held_bytes', sum(row[2] for row in issued.values()))
        result = {
            'scope': 'real threads and original builtin SHA; no native compilation',
            'maximum_bytes': maximum_bytes, 'maximum_records': maximum_records,
            'issued_records': len(issued), 'held_bytes': held,
            'sum_record_bytes': sum(row[2] for row in issued.values()),
            'constructor_count': len(owners), 'body_bytes': path.stat().st_size,
            'events': events, 'errors': errors,
            'threads_alive': [first.is_alive(), second.is_alive()],
        }
        assert result['held_bytes'] == result['sum_record_bytes']
        for owner in owners.values():
            owner.recheck()
        return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    raw = args.candidate.read_bytes()
    result = run(load(args.candidate))
    result.update(python=sys.version, candidate={
        'path': str(args.candidate), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
    result['capacity_bound_preserved'] = (result['held_bytes'] <= result['maximum_bytes']
        and result['issued_records'] <= result['maximum_records'])
    args.report.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['capacity_bound_preserved'] else 1)
