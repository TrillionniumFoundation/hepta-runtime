"""Durable bounded fan-out across independently available account slots.

Plan is local-only. Each task is pinned to one account and original request ID.
Resume observes those same children; failures never cause account rotation.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import json, stat
import hepta_compute_base as base

SCHEMA = 'hepta-compute-batch-v1'

class Batch:
    def __init__(self, router):
        self.router = router
        self.root = base.private_dir(router.store.root / 'batches')

    def path(self, request_id):
        if not isinstance(request_id, str) or not base.SAFE_ID.fullmatch(request_id):
            raise base.RouterError('INVALID_BATCH_ID')
        return self.root / (base.digest(request_id.encode()) + '.json')

    def lock(self, request_id):
        self.path(request_id)
        return base.locked(self.root / (base.digest(request_id.encode()) + '.lock'), timeout=1)

    def load(self, request_id):
        p = self.path(request_id)
        if p.is_symlink(): raise base.RouterError('BATCH_STATE_UNSAFE')
        try: d = json.loads(p.read_bytes())
        except FileNotFoundError: raise base.RouterError('BATCH_NOT_FOUND') from None
        if d.get('schema') != SCHEMA or d.get('request_id') != request_id:
            raise base.RouterError('BATCH_STATE_INVALID')
        if base.digest(base.canonical(d['intent'])) != d['digest']:
            raise base.RouterError('BATCH_INTENT_CHANGED')
        for child, task in zip(d['children'], d['intent']['tasks'], strict=True):
            expected = 'hb-' + base.digest((request_id + ':' + task['id']).encode())[:40]
            if child['request_id'] != expected or (child['provider'],child['account']) != tuple(task['binding']):
                raise base.RouterError('BATCH_BINDING_CHANGED')
            p = Path(child['source'])
            if p.is_symlink() or base.digest(p.read_bytes()) != task['source_sha256']:
                raise base.RouterError('BATCH_SOURCE_CHANGED')
        return d

    def save(self, d):
        d['updated_at'] = base.now()
        base.atomic_write(self.path(d['request_id']), base.canonical(d))

    def validate_child(self, d, child, record):
        task = next(t for t in d['intent']['tasks'] if t['id'] == child['task_id'])
        intent = record['intent']
        if (record['request_id'] != child['request_id'] or
            (record['provider'], record['account']) != tuple(task['binding']) or
            intent['source_sha256'] != task['source_sha256'] or intent['timeout'] != task['timeout'] or
            intent['accelerator'] != d['intent']['accelerator'] or intent['artifacts'] != task['artifacts']):
            raise base.RouterError('BATCH_CHILD_INTENT_CONFLICT')

    def plan(self, request_id, manifest):
        self.path(request_id)
        raw = Path(manifest).read_bytes()
        if len(raw) > 1048576: raise base.RouterError('BATCH_MANIFEST_TOO_LARGE')
        value = json.loads(raw)
        tasks = value.get('tasks'); cap = value.get('max_concurrency', 6)
        accelerator = value.get('accelerator', 'T4')
        if (value.get('schema') != 'hepta-compute-batch-input-v1' or value.get('independent_tasks') is not True or
            type(cap) is not int or not 1 <= cap <= 6 or not isinstance(tasks,list) or
            not 2 <= len(tasks) <= cap or accelerator not in ('T4','cpu')):
            raise base.RouterError('BATCH_MANIFEST_INVALID')
        normalized=[]; payloads=[]; ids=set()
        for t in tasks:
            if not isinstance(t,dict) or not base.SAFE_ID.fullmatch(t.get('id','')) or t['id'] in ids:
                raise base.RouterError('BATCH_TASK_ID_INVALID')
            ids.add(t['id']); p=Path(t.get('source','')); timeout=t.get('timeout',120)
            if not p.is_absolute() or p.is_symlink() or not stat.S_ISREG(p.stat().st_mode):
                raise base.RouterError('SOURCE_MUST_BE_ABSOLUTE_REGULAR_FILE')
            payload=p.read_bytes()
            if not payload or len(payload)>base.MAX_SOURCE or type(timeout) is not int or not 1<=timeout<=43200:
                raise base.RouterError('BATCH_TASK_INVALID')
            artifacts=sorted(set(base.artifact_name(n) for n in t.get('artifacts',[])))
            normalized.append({'id':t['id'],'source_sha256':base.digest(payload),'timeout':timeout,'artifacts':artifacts})
            payloads.append(payload)
        input_intent={'tasks':normalized,'max_concurrency':cap,'accelerator':accelerator,'independent_tasks':True}
        input_digest=base.digest(base.canonical(input_intent))
        with self.lock(request_id):
            try:d=self.load(request_id)
            except base.RouterError as e:
                if e.code!='BATCH_NOT_FOUND':raise
                evaluation=self.router.evaluate(accelerator=accelerator,wall_seconds=max(t['timeout']for t in normalized))
                groups={p:[] for p in base.PROVIDERS}
                for c in evaluation['candidates']:
                    if c.get('ready') and not c.get('route'):
                        groups[c['provider']].append(c)
                candidates=[]
                while any(groups.values()):
                    for provider in base.PROVIDERS:
                        if groups[provider]:candidates.append(groups[provider].pop(0))
                if len(candidates)<len(tasks):
                    raise base.RouterError('INSUFFICIENT_INDEPENDENT_ACCOUNT_SLOTS',{'required':len(tasks),'available':len(candidates),'evaluation':evaluation})
                directory=base.private_dir(self.root/base.digest(request_id.encode()))
                children=[]
                for i,(task,payload,c)in enumerate(zip(normalized,payloads,candidates)):
                    base.validate_provider_intent(c['provider'],dict(task,accelerator=accelerator),payload)
                    task['binding']=[c['provider'],c['account']]
                    frozen=directory/(str(i)+'.py');base.atomic_write(frozen,payload)
                    children.append({'task_id':task['id'],'request_id':'hb-'+base.digest((request_id+':'+task['id']).encode())[:40],
                        'provider':c['provider'],'account':c['account'],'source':str(frozen)})
                d={'schema':SCHEMA,'request_id':request_id,'input_digest':input_digest,'intent':input_intent,
                    'digest':base.digest(base.canonical(input_intent)),'state':'PLANNING','children':children,
                    'created_at':base.now(),'evaluation':evaluation,'automatic_account_rotation':False}
                self.save(d) # Freeze all bindings before creating the child plans.
            else:
                if d['input_digest']!=input_digest:raise base.RouterError('BATCH_INPUT_CONFLICT')
            errors=[]
            for child,task in zip(d['children'],d['intent']['tasks']):
                try:
                    r=self.router.plan(child['request_id'],child['source'],provider=child['provider'],account=child['account'],
                        accelerator=accelerator,wall_seconds=task['timeout'],artifacts=task['artifacts'])
                    self.validate_child(d,child,r);child['state']=r['state']
                except base.RouterError as e:errors.append({'task_id':child['task_id'],'code':e.code})
            d['errors']=errors
            if d['state']in('PLANNING','PLANNED'):d['state']='PLANNING'if errors else 'PLANNED'
            self.save(d);return d

    def operate(self, request_id, operation, *, max_bytes=67108864):
        if operation not in ('execute','inspect','collect'):raise base.RouterError('INVALID_BATCH_OPERATION')
        with self.lock(request_id):
            d=self.load(request_id)
            if d['state']=='PLANNING':raise base.RouterError('BATCH_PLAN_INCOMPLETE')
            # Validate every frozen binding before dispatching any cloud effect.
            for child in d['children']:self.validate_child(d,child,self.router.store.get(child['request_id']))
            d['state']='DISPATCHING'if operation=='execute' else 'OBSERVING';self.save(d)
            errors=[]
            def work(child):
                r=getattr(self.router,operation)(child['request_id'],**({'max_bytes':max_bytes}if operation=='collect'else{}))
                self.validate_child(d,child,r)
                return r
            with ThreadPoolExecutor(max_workers=d['intent']['max_concurrency'])as pool:
                pending={pool.submit(work,c):c for c in d['children']}
                for f in as_completed(pending):
                    c=pending[f]
                    try:
                        r=f.result();c['state']=r['state'];c['outcome']=r.get('outcome',{});c['outputs']=r.get('outputs',{})
                        if 'reservation_retirement' in r:
                            c['reservation_retirement'] = r['reservation_retirement']
                        c.pop('error',None)
                    except base.RouterError as e:
                        c['error']=e.code;errors.append({'task_id':c['task_id'],'code':e.code})
                    except Exception as e:
                        c['error']='BATCH_CHILD_LOCAL_FAILURE';errors.append({'task_id':c['task_id'],'code':c['error'],'type':type(e).__name__})
                    self.save(d)
            d['errors']=errors
            def has_verified_outputs(child):
                return child['state'] == 'COLLECTED' or (
                    child['state'] == base.RETIRED_REMOTE_ABSENT
                    and child.get('reservation_retirement', {}).get('evidence', {}).get('execution_history')
                    == 'previously_terminal_outputs_retained'
                )
            if all(has_verified_outputs(c) for c in d['children']):
                d['state']='COMPLETE'if all(c.get('outcome',{}).get('compute_succeeded') is True for c in d['children'])else 'FAILED'
            elif any(c['state'] in base.TERMINAL and not has_verified_outputs(c) for c in d['children']):
                d['state'] = 'FAILED'
            else:d['state']='RECONCILIATION_REQUIRED'if errors else 'ACTIVE'
            self.save(d);return d


def add_parsers(commands):
    p=commands.add_parser('batch-plan',help='Freeze independent task sources and spread across ready account slots; no cloud dispatch')
    p.add_argument('--request-id',required=True);p.add_argument('--manifest',type=Path,required=True,
        help='JSON schema hepta-compute-batch-input-v1: independent_tasks=true, accelerator=T4|cpu, max_concurrency=2..6, tasks=[{id,source:absolute_path,timeout:seconds,artifacts:[relative paths]}]')
    for name in ('batch-execute','batch-inspect','batch-collect'):
        p=commands.add_parser(name,help='Parallel '+name[6:]+' of the same frozen independent children; no account rotation')
        p.add_argument('--request-id',required=True)
        if name=='batch-collect':p.add_argument('--max-bytes',type=int,default=67108864)


def dispatch(router,args):
    b=Batch(router)
    if args.command=='batch-plan':return b.plan(args.request_id,args.manifest)
    return b.operate(args.request_id,args.command[6:],max_bytes=getattr(args,'max_bytes',67108864))
