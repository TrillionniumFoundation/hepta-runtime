"""Out-of-process failure injection only on a fresh synthetic workspace."""
from pathlib import Path
from dataclasses import asdict
from collections import Counter
from tempfile import TemporaryDirectory
import json,subprocess,sys,signal,os
from edit import sha,require,Engine
from sandbox import Ticket,prepare,trial,recover,lease,Quarantine,Busy,LIVE,LOG

PHASES=('half','synced','verified','renamed','directory','readback')
FORWARD=('parent','native')+tuple(k+'-'+s for k in ('inverse','candidate') for s in PHASES)+('decision',)
REVERSE=('restore-load','restore-native')+tuple('restore-'+s for s in PHASES)
ALL=FORWARD+REVERSE+('complete',)


def child():
    incoming=json.loads(sys.stdin.buffer.read())
    ticket=Ticket(**incoming['ticket'])
    folder=Path(incoming['path'])
    engine=Engine(Path(incoming['lib']))
    mode,cut=incoming['mode'],incoming['cut']
    require(cut=='' or cut in ALL,'stage')
    def hook(name):
        if name==cut:
            os.kill(os.getpid(),signal.SIGKILL)
    try:
        if mode=='recover':
            # This path receives only the directory, ticket and library version.
            state=recover(folder,engine,ticket,_hook=hook)
        else:
            from fixtures import small
            x,y,spans=small()
            require(sha(x)==ticket.parent and sha(y)==ticket.candidate,'synthetic only')
            def approve(value):
                require(value==y,'candidate readback')
                if mode=='error':
                    raise ArithmeticError('observer failed')
                return mode=='approve'
            state=trial(folder,engine,ticket,spans,review=approve,_hook=hook)
    except Busy:
        state='busy'
    except Quarantine:
        state='quarantine'
    except ArithmeticError:
        if mode!='error':
            raise
        state='observer_error'
    print(state)


def exercise(folder):
    from fixtures import small
    from edit import Span
    x,y,spans=small()
    lib=Path(folder).resolve()
    e=Engine(lib)
    counts=Counter()
    def spawn(path,seal,mode='recover',cut=''):
        data=dict(path=str(path),ticket=asdict(seal),mode=mode,cut=cut,lib=str(lib))
        z=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve())],
                    input=json.dumps(data).encode(),stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,timeout=30,close_fds=True)
        counts['processes']+=1
        if cut:
            require(z.returncode==-signal.SIGKILL and not z.stdout,(cut,z.returncode,z.stderr[:500]))
            counts['kill']+=1
            return 'killed'
        require(z.returncode==0 and not z.stderr,(mode,z.returncode,z.stderr[:500]))
        recorded=z.stdout.decode().strip()
        counts[recorded]+=1
        return recorded
    def fresh(name):
        root=base/name
        seal=prepare(root,e,x,spans,expected=sha(x),target=sha(y))
        return root,seal
    def proof(path):
        require((path/LIVE).read_bytes()==x,'different parent')
    def restored(path,seal):
        previous=(path/LIVE).read_bytes()
        require(previous in (x,y),'unknown data')
        expected='parent' if previous==x else 'restored'
        require(spawn(path,seal)==expected,'bad outcome')
        proof(path)
        require(spawn(path,seal)=='parent','not idempotent')
        proof(path)
        return expected
    first={}
    second={}
    with TemporaryDirectory(dir=Path(__file__).resolve().parent,prefix='isolated-') as d:
        base=Path(d)
        for name in ALL:
            path,t=fresh('once-'+name)
            spawn(path,t,'approve',name)
            result=restored(path,t)
            published=ALL.index('candidate-renamed')<=ALL.index(name)<ALL.index('restore-renamed')
            require((result=='restored')==published,'rename boundary')
            first[name]=result
        for name in REVERSE:
            path,t=fresh('twice-'+name)
            spawn(path,t,'approve','candidate-renamed')
            require((path/LIVE).read_bytes()==y,'intermediate absent')
            spawn(path,t,'recover',name)
            second[name]=restored(path,t)
            require((second[name]=='restored')==(REVERSE.index(name)<REVERSE.index('restore-renamed')),
                    'second boundary')
        for mode,expected in [('approve','approved_then_restored'),('decline','denied_then_restored'),
                              ('error','observer_error')]:
            root,t=fresh(mode)
            require(spawn(root,t,mode)==expected,'review')
            proof(root)
        # Neither the input nor the journal may be reconstructed from a corrupted value.
        for tag in ('corrupt-log','missing-log','cut-log','corrupt-object','cut-object','ticket'):
            path,t=fresh(tag)
            spawn(path,t,'approve','decision')
            obj=path/LIVE
            log=path/LOG
            if tag=='ticket':
                t=Ticket(**dict(asdict(t),inverse='0'*64))
            elif tag=='missing-log':
                log.rename(path/'detached-log')
            else:
                target=log if tag.endswith('log') else obj
                data=target.read_bytes()
                target.write_bytes(data[:-1] if tag.startswith('cut') else data[:-1]+bytes([data[-1]^1]))
            before=obj.read_bytes()
            require(spawn(path,t)=='quarantine' and obj.read_bytes()==before,'unknown overwritten')
        path,t=fresh('busy')
        with lease(path,t):
            require(spawn(path,t)=='busy' and spawn(path,t,'approve')=='busy','writer overlap')
        proof(path)
        path,t=fresh('stale')
        spawn(path,t,'approve','candidate-directory')
        require(spawn(path,t,'approve')=='quarantine','unresolved publication')
        restored(path,t)
        stub=base/'unchanged'
        t=prepare(stub,e,x,(),expected=sha(x),target=sha(x))
        require(trial(stub,e,t,(),review=lambda _:False)=='no_change' and not (stub/LOG).exists(),'no-op')
        proof(stub)
    return dict(first=first,second=second,results=dict(counts),no_change=1)


if __name__=='__main__':
    child()
