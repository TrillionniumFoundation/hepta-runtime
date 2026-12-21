"""Local, pure stdlib control-flow fixtures. No socket or official-byte reads.

Compile the exact nested task/bounded_read AST from the prepared source, with
fake HTTP objects and temporary files. This is not a cache or install event.
"""
import ast
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import types

SOURCE = Path(__file__).parent / 'source/cache_exact_wheels_recovery_once.py'


def run():
    source = SOURCE.read_bytes()
    tree = ast.parse(source)
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
    ns = {'__name__': 'fixture_exact_source', '__file__': str(SOURCE)}
    definitions = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom, ast.ClassDef, ast.FunctionDef))
                   and not (isinstance(n, ast.FunctionDef) and n.name == 'main')]
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(SOURCE), 'exec'), ns)
    # bounded_read's only nonlocal is supplied by this exact wrapper cell.
    selected = [n for n in main.body if isinstance(n, ast.FunctionDef) and n.name in ('task', 'bounded_read')]
    wrapper = ast.parse('def factory():\n    reserved_body_bytes = 0\n    return None\n').body[0]
    wrapper.body = wrapper.body[:1] + selected + ast.parse('return task, bounded_read').body
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[])), str(SOURCE), 'exec'), ns)
    class Stop:
        def wait(self, ignored): return False
        def set(self): pass
    class Sock:
        closed = False
        def settimeout(self, value):
            if self.closed: raise OSError(9, 'closed socket fixture')
    class Response:
        def __init__(self, connection, data, wrong_range=False):
            self.connection, self.data, self.offset, self.status = connection, data, 0, 206
            self.headers = {'Content-Length': str(len(data)), 'Content-Range':
                ('bytes 1-5/5' if wrong_range else 'bytes 0-4/5')}
        def read1(self, n):
            value = self.data[self.offset:self.offset+n]
            self.offset += len(value)
            if self.offset == len(self.data): self.connection.sock.closed = True
            return value
        def read(self, n): return b''
        def close(self): pass
    sequence = []
    class Connection:
        def __init__(self, *args, **kwargs):
            self.mode = sequence.pop(0)
            self.sock = Sock()
        def connect(self):
            if self.mode == 'timeout': raise TimeoutError('fixed fake transport timeout')
            if self.mode == 'cert': raise ssl.SSLCertVerificationError('fixed fake cert failure')
        def request(self, *args, **kwargs): pass
        def getresponse(self): return Response(self, b'abcde', self.mode == 'bad-range')
        def close(self): pass
    fake_client = types.SimpleNamespace(HTTPSConnection=Connection,
        HTTPException=http.client.HTTPException, IncompleteRead=http.client.IncompleteRead)
    ns.update(http=types.SimpleNamespace(client=fake_client), context=None, mutex=threading.Lock(),
        stop=Stop(), limits={'transport_attempts_per_segment':3, 'http_requests_maximum':1550,
        'wall_seconds':7200, 'attempt_wall_seconds':180, 'socket_seconds':30, 'network_body_bytes':100},
        started=time.monotonic(), chunk_bytes=4194304, check=lambda:None)
    results = []
    def reset(root):
        for name in ('attempts','segments','logs'): (root/name).mkdir()
        ns.update(root=root, counts=dict(requests_started=0, requests_returned=0, http_get_attempted=0,
            failed_attempts=0, network_body_bytes=0, completed_new_segments=0, exhausted_transport_segments=0),
            exhausted=[], successful={})
        return ns['factory']()
    rec = lambda name: {'name':name, 'url':'https://files.pythonhosted.org/packages/fixed.whl', 'bytes':5}
    with tempfile.TemporaryDirectory(prefix='qwen-cache-control-') as temporary:
        r=Path(temporary)
        (r/'continue').mkdir();task,bounded_read=reset(r/'continue')
        sequence[:]=['timeout']*3+['success']
        first=task(rec('exhausted'),0,4); second=task(rec('later'),0,4)
        assert first['status']=='TRANSPORT_EXHAUSTED' and second['status']=='COMPLETE'
        assert ns['counts']['requests_started']==ns['counts']['requests_returned']==4
        assert ns['counts']['failed_attempts']==3 and ns['counts']['network_body_bytes']==5
        assert len(ns['exhausted'])==1 and not sequence
        outcomes=list((r/'continue/logs').glob('*.outcome.json'))
        assert len(outcomes)==4 and all(p.stat().st_size for p in outcomes)
        results.append({'name':'three_transport_failures_do_not_cancel_next_segment','passed':True})
        results.append({'name':'exact_content_length_closed_socket_EOF_has_no_settimeout','passed':True})
        for label, mode in [('range_failure_fatal_without_retry','bad-range'), ('TLS_certificate_fatal_without_retry','cert')]:
            (r/label).mkdir();task,bounded_read=reset(r/label);sequence[:]=[mode]
            try: task(rec(label),0,4)
            except (ns['ContractError'],ssl.SSLCertVerificationError): pass
            else: raise AssertionError(label)
            assert ns['counts']['requests_started']==ns['counts']['requests_returned']==1
            assert ns['counts']['completed_new_segments']==0 and not ns['exhausted']
            results.append({'name':label,'passed':True})
        (r/'cap').mkdir();task,bounded_read=reset(r/'cap');sequence[:]=[]
        ns['counts']['requests_started']=1550
        try:task(rec('cap'),0,4)
        except ns['ContractError'] as e:assert str(e)=='REQUEST_CAP'
        else:raise AssertionError('cap')
        assert ns['counts']['requests_returned']==0 and not list((r/'cap/logs').iterdir())
        results.append({'name':'global_request_cap_rejects_before_network_admission','passed':True})
        # Two actual Python threads contend for reservations before fake body IO.
        ns['counts']['network_body_bytes']=94
        entered, release=threading.Event(),threading.Event()
        class Blocking:
            def read1(self,n):entered.set();assert release.wait(2);return b'x'*n
        answer=[]
        thread=threading.Thread(target=lambda:answer.append(bounded_read(Blocking(),6,True)))
        thread.start();assert entered.wait(2)
        try:bounded_read(Blocking(),1,True)
        except ns['ContractError'] as e:assert str(e)=='NETWORK_BYTE_CAP_BEFORE_READ'
        else:raise AssertionError('reservation overcap')
        release.set();thread.join(2);assert not thread.is_alive() and answer==[b'xxxxxx']
        assert ns['counts']['network_body_bytes']==100
        results.append({'name':'concurrent_body_reservation_cannot_overshoot_bound','passed':True})
    return {'passed':all(x['passed'] for x in results), 'fixtures':results,
        'source_sha256':hashlib.sha256(source).hexdigest(),
        'source_AST_task_and_bounded_read_used':True,'network_calls':0,
        'official_payload_reads':0,'package_installs':0,'model_calls':0}


if __name__=='__main__':
    print(json.dumps(run(),indent=2,sort_keys=True))
