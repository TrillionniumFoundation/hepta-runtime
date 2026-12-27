"""Typed, single-use transactions over temporary REA artifacts. No activation operation."""
from contextlib import contextmanager
from pathlib import Path
from dataclasses import replace
from collections import Counter
import os,shutil,tempfile
from shared import (HERE,ROOT,PIN,TOOLS,RUNTIME,wire,decode,digest,sha,load,require,trial,
                    server,repair,struct,labels)
from operations import Engine,resolve,validate
from cards import parse,card,observe,instances
from grading import measure,gate


class Veto(ValueError):
    pass


class Lifecycle:
    def __init__(self,engine):
        self.engine=engine
        self.state=0
        self.trace=[]

    def move(self,event):
        target=self.engine.ask('transition',self.state,event)
        require(target>=0,'illegal_transition')
        self.trace.append([event,target])
        self.state=target


def persist(path,record):
    raw=wire(record)
    stage=path.with_suffix('.tmp')
    with stage.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(stage,path)
    fd=os.open(str(path.parent),os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Sandbox:
    def __init__(self,folder,runtime,counters):
        self.folder,self.runtime,self.counts=folder,runtime,counters
        self.work=folder/'work'
        self.work.mkdir(mode=0o700)
        self.config=trial.runtime_config(folder,self.work)
        self.ticket=folder/'undo.json'
        self.pending=None
        self.confirmed=False

    @contextmanager
    def process(self):
        if not self.runtime:
            yield repair.Sandbox(None,self.work,self.counts)
            return
        self.counts['processes']+=1
        with server(self.runtime,self.work,self.config) as call:
            yield repair.Sandbox(call,self.work,self.counts)

    def patch(self,io,src,raw,target,edits,binding):
        if io.call:
            rec=io.call('weight_artifact_patch',**src,tensor_name=target.role,edits=edits)
            self.counts['patches']+=1
            self.counts['words']+=len(edits)
        else:
            rec=dict(artifact_id='simulation',source_sha256=sha(raw),content=target.raw)
        # Retain the live handle before attempting any readback or file operation.
        self.pending=dict(handle=rec['artifact_id'],parent=sha(raw),child=sha(target.raw),binding=binding)
        return rec

    def save(self):
        persist(self.ticket,self.pending)

    def recover(self,engine,life,raw,record,fault):
        require(self.pending is not None,'missing_handle')
        for attempt in range(2):
            with self.process() as io:
                if self.ticket.exists():
                    ticket=decode(self.ticket.read_bytes())
                else:
                    ticket=self.pending.copy()
                    record['live_handle_only']=True
                if fault=='retry' and attempt==0:
                    ticket=dict(ticket,parent='0'*64)
                if ticket!=self.pending or engine.pin(sha(raw),ticket['parent'])!=1:
                    if attempt==0:
                        record.update(retry=True,admitted=False,reason='recovery_retry')
                        if life.state!=7:
                            life.move(8)
                        continue
                    raise ValueError('recovery_binding')
                restored=io.restore(ticket['handle'],raw)
                reopened,_,_=io.read('restored',restored)
                require(reopened==restored==raw and engine.pin(sha(restored),ticket['parent']),'restore_bytes')
                if self.runtime:
                    require((self.work/'before.safetensors').read_bytes()==raw,'parent_modified')
                require(labels(trial.parse(restored),record.pop('_guard'))==record.pop('_prior'),'replay')
                life.move(9)
                record.update(restored=True,recovery=sha(restored))
                persist(self.folder/'done.json',dict(ticket=digest(ticket),recovery=sha(restored)))
                life.move(10)
                self.confirmed=True
                return
        raise ValueError('unresolved')


def checked_type(engine,proposal,obs,e,raw):
    name=parse(proposal,obs)
    tag=engine.ask('type',1,name,int(e.reference is not None),engine.pin(obs['parent'],sha(raw)),
                   engine.pin(obs['observation'],digest({k:v for k,v in obs.items() if k!='observation'})),
                   obs['features']['max_words'])
    require(tag>=0,'capability')
    return tag


def execute_one(engine,bus,e,item,data,baseline,fault=None):
    life=Lifecycle(engine)
    obs=card(e,e.before)
    rec=dict(id=obs['id'],op='invalid',admitted=False,reason='unresolved',words=0,restored=None,
             parent=obs['parent'],before=baseline.report(),after=None,trajectory=life.trace)
    if fault:
        rec.update(fault=fault)
    try:
        with bus.process() as io:
            raw,src,again=io.read('before',e.before)
            require(card(e,raw)==obs and baseline.bound==sha(raw),'parent_snapshot')
            life.move(1)
            try:
                if fault=='binding':
                    obs=dict(obs,contract='0'*64)
                rec["op"]=TOOLS[parse(item,obs)]
                tag=checked_type(engine,item,obs,e,raw)
            except (TypeError,ValueError) as ex:
                raise Veto(str(ex))
            tool=tag>>8
            rec['op']=TOOLS[tool]
            life.move(2)
            if tag==0:
                life.move(3)
                rec['reason']='keep'
                return rec
            left=None
            if tag==257:
                left,_,_=io.read('reference',e.reference)
            candidate,refusal=resolve(engine,tag,e,raw,left)
            if candidate is None:
                raise Veto(refusal)
            if fault in ('stale_word','protected','extra'):
                words=candidate.words
                i,old,new=words[0]
                if fault=='stale_word':
                    candidate=replace(candidate,words=((i,old^1,new),)+words[1:])
                elif fault=='protected':
                    candidate=replace(candidate,words=((0,old,new),)+words[1:])
                else:
                    candidate=replace(candidate,words=words+words)
            try:
                edits=validate(engine,tag,raw,candidate)
            except ValueError as ex:
                raise Veto(str(ex))
            bond=digest([obs['observation'],item,sha(raw),candidate.role,edits,sha(candidate.raw),candidate.evidence])
            rec.update(candidate=sha(candidate.raw),bound=bond,tensor=candidate.role,
                       evidence=candidate.evidence,edit_digest=digest(edits))
            life.move(4)
            require(again()==raw,'stale_parent')
            rec['_guard']=data['guard']
            rec['_prior']=labels(trial.parse(raw),data['guard'])
            record=bus.patch(io,src,raw,candidate,edits,bond)
            rec.update(words=len(edits),restored=False)
            life.move(5)
            bus.save()
            if fault=='interrupted':
                raise InterruptedError('after_stage')
            received=io.reload(record)
            if fault=='wrong_word':
                received=received[:-1]+bytes([received[-1]^1])
            if not (received==candidate.raw and engine.pin(sha(received),rec['candidate']) and
                    engine.pin(sha(raw),record['source_sha256'])):
                raise Veto('artifact_identity')
            after,_,_=io.read('candidate',received)
            require(again()==raw and after==received,'artifact_verification')
            life.move(6)
            if fault=='missing_edge':
                # Withhold an entire root from one law; there is no safe fallback path.
                data=dict(data,graphs=[dict(data['graphs'][0],rows={}),*data['graphs'][1:]])
            if fault=='missing_holdout':
                data=dict(data,guard=data['guard'][:-1])
            if fault=='wrong_score':
                truth=[([*scores],y) for scores,y in data['labels']]
                truth[0][0][0]+=1
                data=dict(data,labels=truth)
            try:
                result=measure(after,data)
            except ValueError as ex:
                raise Veto(str(ex))
            if fault=='evidence_swap':
                result=baseline
            paired=True
            if tool==1:
                pair,_=repair.locate(engine.align,left,after)
                paired=pair is not None and pair[-1] is None
            code,gains=gate(engine,raw,after,baseline,result,paired)
            rec.update(after=result.report(),mask=code,gains_q36=gains)
            if code:
                raise Veto('gate')
            life.move(7)
            rec.update(reason='verified',admitted=True)
            if fault=='after_admit':
                raise InterruptedError('post_verdict')
    except (Veto,InterruptedError) as ex:
        rec.update(reason=str(ex),admitted=False)
        life.move(8 if bus.pending else 11)
    finally:
        if bus.pending is not None:
            try:
                if life.state in (4,5):
                    life.move(8)
                bus.recover(engine,life,e.before,rec,fault)
            except BaseException:
                rec['admitted']=False
                if life.state in (4,5,6,7,8):
                    life.move(12)
                raise
        elif life.state not in (10,11):
            life.move(11)
    require(life.state in (9,10,11) and (not rec['words'] or rec['restored']),'incomplete')
    return rec


class Session:
    def __init__(self,tape,engine,native):
        self.engine=engine
        self.runtime=None
        self.counts=Counter()
        if native:
            self.runtime=Path(os.environ['RUNTIME']).resolve(strict=True)
            require(engine.backend and sha(self.runtime.read_bytes())==RUNTIME,'runtime_digest')
        self.data=load(tape)
        self.evidence=list(instances(self.data))
        self.cards=[card(e,e.before) for e in self.evidence]
        self.baseline=[measure(e.before,self.data) for e in self.evidence]

    def case(self,idx,item,fault=None):
        folder=Path(tempfile.mkdtemp(prefix='plan-e6-'))
        bus=Sandbox(folder,self.runtime,self.counts)
        try:
            return execute_one(self.engine,bus,self.evidence[idx],item,self.data,self.baseline[idx],fault)
        finally:
            if bus.pending is None or bus.confirmed:
                shutil.rmtree(folder)
            else:
                print('Recovery evidence retained in',folder,flush=True)

    def run(self,proposals):
        require(type(proposals) is list and len(proposals)==len(self.evidence),'batch_length')
        return dict(proposals=digest(proposals),
                    rows=[self.case(j,v) for j,v in enumerate(proposals)])


def execute(tape,proposals,native=True):
    if not __debug__:
        raise RuntimeError('enable assertions')
    # Snapshot proposals before loading the evaluator. Only data cross this boundary.
    sequence=decode(proposals) if type(proposals) in (bytes,str) else decode(wire(proposals))
    with tempfile.TemporaryDirectory() as folder:
        eng=Engine(folder if native else None)
        run=Session(tape,eng,native)
        result=run.run(sequence)
        result.update(backend=eng.backend,rea=dict(run.counts),activation=False)
        return result
