# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Isolated complete-policy publication, one root draw, and fenced recovery.

This host persistence boundary is intentionally distinct from the old Q147
callback. HIA performs the one-word transform, quality arithmetic and complete
policy selection. No production or statistical-generalization authority exists.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
import uuid
from bundle_contract import SCOPE, POLICIES, MODEL_SHA, WORLD_SHA, canonical, digest, pin
from selector_contract import parameter, decode_parameter, pack, reference, decode, N
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'owner'))
import word_patch


class Refusal(RuntimeError):
    pass


class RootLotteryOwner:
    def __init__(self,root,bundle,quality,native,implementation,save,*,create=False,fault=None):
        from quality import QualityAuthority
        from native_bridge import NativeBridge
        if type(quality)is not QualityAuthority or type(native)is not NativeBridge or quality.bundle is not bundle or quality.native is not native:
            raise Refusal('this domain requires its typed complete-evidence authority and formal native bridge')
        self.root=Path(root).absolute()
        if create:
            self.root.mkdir(mode=0o700,parents=True,exist_ok=False)
            (self.root/'objects').mkdir()
            (self.root/'owner.lock').touch(exist_ok=False)
        self.root=self.root.resolve(strict=True)
        self.bundle,self.quality,self.native,self.save=bundle,quality,native,save
        self.implementation=implementation
        self.fault=fault or (lambda phase:None)
        self.db=sqlite3.connect(self.root/'owner.sqlite',isolation_level=None,timeout=2)
        self.db.row_factory=sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA foreign_keys=ON')
        if create:
            self.db.executescript('''
                CREATE TABLE metadata(key TEXT PRIMARY KEY,value BLOB NOT NULL);
                CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,epoch INTEGER NOT NULL,fenced INTEGER NOT NULL);
                CREATE TABLE counters(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,epoch INTEGER NOT NULL);
                CREATE TABLE generations(generation INTEGER PRIMARY KEY,body BLOB NOT NULL,state TEXT NOT NULL);
                CREATE TABLE operations(key TEXT PRIMARY KEY,request BLOB NOT NULL,state TEXT NOT NULL,response BLOB);
                CREATE TABLE episodes(key TEXT PRIMARY KEY,request BLOB NOT NULL,state TEXT NOT NULL,body BLOB NOT NULL);
                CREATE TABLE tickets(key TEXT PRIMARY KEY,episode TEXT NOT NULL,body BLOB NOT NULL,state TEXT NOT NULL,response BLOB);
                INSERT INTO head VALUES(1,0,0,0);
                INSERT INTO counters VALUES(1,1,1);
            ''')
            st,dbst=self.root.stat(),(self.root/'owner.sqlite').stat()
            identity={'schema':'hepta-root-lottery-physical-owner-v1','uuid':str(uuid.uuid4()),
                'path':str(self.root),'device':st.st_dev,'inode':st.st_ino,
                'db_device':dbst.st_dev,'db_inode':dbst.st_ino,'bundle':bundle.sha256,
                'implementation':implementation,'native_qualifications':native.qualifications,'scope':SCOPE}
            self.save(self.root/'OWNER.json',identity)
            self.db.execute('INSERT INTO metadata VALUES(?,?)',('identity',canonical(identity)))
        self.identity=json.loads(self.db.execute('SELECT value FROM metadata WHERE key=?',('identity',)).fetchone()[0])
        self.owner_sha=digest(self.identity)
        try:self._identity()
        except BaseException:
            self.db.close()
            raise

    def _identity(self):
        st,dbst=self.root.stat(),(self.root/'owner.sqlite').stat()
        actual=(str(self.root),st.st_dev,st.st_ino,dbst.st_dev,dbst.st_ino)
        fields=('path','device','inode','db_device','db_inode')
        if tuple(self.identity[k]for k in fields)!=actual:
            raise Refusal('physical owner identity mismatch; copied databases are not owners')
        if json.loads((self.root/'OWNER.json').read_bytes())!=self.identity:
            raise Refusal('persistent owner identity was replaced')
        if self.identity['bundle']!=self.bundle.sha256 or self.identity['implementation']!=self.implementation:
            raise Refusal('complete domain or implementation identity mismatch')
        if self.identity['native_qualifications']!=self.native.qualifications:
            raise Refusal('formal native code ownership changed')
        if set(self.implementation)!={'sha256','files'} or digest(self.implementation['files'])!=self.implementation['sha256']:
            raise Refusal('closed source identity required')
        base=Path(__file__).resolve().parent.parent
        for name,identity in self.implementation['files'].items():
            path=(base/name).resolve(strict=True)
            if base not in path.parents or pin(path.read_bytes())!=identity:
                raise Refusal('owner source implementation changed')

    @contextmanager
    def _locked(self):
        with (self.root/'owner.lock').open('rb')as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise Refusal('another owner operation holds the original fence')
            try:
                self._identity()
                yield
            finally:fcntl.flock(lock,fcntl.LOCK_UN)

    @contextmanager
    def _transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def _head(self):
        v=dict(self.db.execute('SELECT generation,epoch,fenced FROM head WHERE id=1').fetchone())
        return v

    def _expect(self,expected,allow_fenced=False):
        if type(expected)is not dict or set(expected)!={'generation','epoch'} or any(type(v)is not int or v<0 for v in expected.values()):
            raise Refusal('closed expected-current generation and epoch required')
        h=self._head()
        if {k:h[k]for k in expected}!=expected or h['fenced']and not allow_fenced:
            raise Refusal('stale or fenced current head')
        return h

    def _key(self,key):
        if type(key)is not str or not re.fullmatch('[a-zA-Z0-9_.-]{1,96}',key):
            raise Refusal('stable bounded request key required')

    def _read(self,identity):
        path=self.root/'objects'/identity['sha256']
        if path.is_symlink():raise Refusal('object symlink rejected')
        raw=path.read_bytes()
        if pin(raw)!=identity:raise Refusal('object content does not match its immutable identity')
        return raw

    def _put(self,raw):
        identity=pin(raw);path=self.root/'objects'/identity['sha256']
        if path.exists():self._read(identity)
        else:self.save(path,raw)
        return identity

    def _version(self,generation,integrity=True):
        row=self.db.execute('SELECT body,state FROM generations WHERE generation=?',(generation,)).fetchone()
        if row is None:raise Refusal('unknown complete generation')
        body=json.loads(row['body'])
        if body['bundle']!=self.bundle.sha256 or body['owner']!=self.owner_sha:
            raise Refusal('generation owner or complete manifest differs')
        if integrity:
            self._read(body['parameter']);self._read(body['quality'])
        return body,row['state']

    def _replay(self,key,request):
        row=self.db.execute('SELECT * FROM operations WHERE key=?',(key,)).fetchone()
        if row is None:return None
        if row['request']!=canonical(request):raise Refusal('request key reused with different input')
        if row['state'] in ('validating','recovering','unknown'):
            raise Refusal('original request is unresolved; native or entropy operations are not replayed')
        value=json.loads(row['response'])
        # Historical receipt replay is not an assertion that it is still live.
        self.bundle.reload()
        if value['status']=='accepted':
            body,state=self._version(value['current']['generation'],integrity=False)
            self._read(body['quality'])
            if state=='approved':self._read(body['parameter'])
            value['accepted_generation_usable']=state=='approved'
        value['observed_current']=self._head()
        value['replay']=True
        value['receipt_only']=True
        return value

    def _reserve(self,key,request,recovery=False):
        if self.db.execute("SELECT 1 FROM operations WHERE state IN ('validating','recovering','unknown') LIMIT 1").fetchone():
            raise Refusal('an original owner operation is unresolved')
        with self._transaction():
            g,e=self.db.execute('SELECT generation,epoch FROM counters WHERE id=1').fetchone()
            self.db.execute('UPDATE counters SET generation=?,epoch=? WHERE id=1',(g+1,e+(2 if recovery else 1)))
            self.db.execute('INSERT INTO operations VALUES(?,?,?,NULL)',(key,canonical(request),'recovering'if recovery else'validating'))
        return g,e

    def _binding(self,key,generation,epoch,parent,candidate):
        return {'schema':'hepta-root-lottery-quality-binding-v1','owner':self.owner_sha,
            'bundle':self.bundle.sha256,'operation':key,'generation':generation,'epoch':epoch,
            'parent_generation':parent['generation']if parent else 0,
            'parent_parameter':parent['parameter']if parent else pin(parameter(0)),
            'candidate_parameter':pin(candidate),'scope':SCOPE,'implementation':self.implementation}

    def _finish(self,key,state,response):
        self.db.execute('UPDATE operations SET state=?,response=? WHERE key=?',(state,canonical(response),key))

    def _publish(self,key,expected,generation,epoch,parent,candidate,gate,kind):
        self.bundle.reload();self._identity();self._expect(expected,allow_fenced=(kind=='recovery'))
        pp,qp=self._put(candidate),self._put(canonical(gate))
        body={'owner':self.owner_sha,'bundle':self.bundle.sha256,'generation':generation,'epoch':epoch,
            'parent_generation':parent['generation']if parent else 0,'parameter':pp,'quality':qp,
            'scope':SCOPE,'implementation':self.implementation,'publication_kind':kind}
        response={'schema':'hepta-root-lottery-operation-v1','operation':key,'kind':kind,'status':'accepted',
            'current':{'generation':generation,'epoch':epoch},'parameter':pp,'bundle':self.bundle.sha256,
            'quality':qp,'owner':self.owner_sha,'production_adoption':False,'scope':SCOPE,
            'live_parameter_publications':1,'replay':False}
        self.fault('before_commit')
        self.bundle.reload();self._identity();self._expect(expected,allow_fenced=(kind=='recovery'))
        with self._transaction():
            self._expect(expected,allow_fenced=(kind=='recovery'))
            self.db.execute('INSERT INTO generations VALUES(?,?,?)',(generation,canonical(body),'approved'))
            self.db.execute('UPDATE head SET generation=?,epoch=?,fenced=0 WHERE id=1',(generation,epoch))
            self._finish(key,'complete',response)
        self.fault('after_commit')
        return response

    def edit(self,key,expected,candidate,*,initialize=False):
        self._key(key);decode_parameter(candidate)
        request={'kind':'initialize'if initialize else'edit','owner':self.owner_sha,'expected':expected,
            'candidate':pin(candidate),'bundle':self.bundle.sha256,'scope':SCOPE}
        with self._locked():
            replay=self._replay(key,request)
            if replay is not None:return replay
            self.bundle.reload();head=self._expect(expected)
            if initialize:
                if head['generation']!=0 or candidate!=parameter(0):raise Refusal('only the verified safe-k0 parent can initialize')
                parent=None;current=parameter(0)
            else:
                parent,state=self._version(head['generation'])
                if state!='approved':raise Refusal('parent generation is fenced')
                current=self._read(parent['parameter'])
            generation,epoch=self._reserve(key,request)
            try:
                self.fault('after_intent')
                if not initialize:
                    old,new=struct.unpack('<Q',current)[0],struct.unpack('<Q',candidate)[0]
                    raw=word_patch.pack([old],[old],[(0,old,new)])
                    rc,reference_bytes=word_patch.reference(raw,8)
                    if rc or reference_bytes!=candidate:raise Refusal('native staging contract mismatch')
                    candidate,_=self.native.call('patch',raw,reference_bytes,0)
                gate=self.quality.validate(self._binding(key,generation,epoch,parent,candidate),candidate)
                self.fault('after_gate')
                self.bundle.reload();self._expect(expected)
                if not gate['accepted']:
                    response={'status':'rejected','operation':key,'reason':'frozen-two-law-budget-gate',
                        'quality':self._put(canonical(gate)),'current':expected,'owner':self.owner_sha,
                        'candidate':pin(candidate),'parent_parameter':pin(current),
                        'live_parameter_publications':0,'scope':SCOPE,'replay':False}
                    self._finish(key,'rejected',response)
                    if parent is not None and self._read(parent['parameter'])!=current:
                        raise Refusal('parent changed during staged rejection')
                    return response
                return self._publish(key,expected,generation,epoch,parent,candidate,gate,request['kind'])
            except BaseException:
                # A process death leaves the durable intent. A caught failure may
                # never overwrite a completed atomic publication or auto-retry it.
                row=self.db.execute('SELECT state FROM operations WHERE key=?',(key,)).fetchone()
                if row['state']in('validating','recovering'):
                    self.db.execute("UPDATE operations SET state='unknown' WHERE key=?",(key,))
                raise

    def current(self):
        with self._locked():
            self.bundle.reload();head=self._head()
            if head['fenced']or head['generation']==0:raise Refusal('no usable complete generation')
            body,state=self._version(head['generation'])
            if state!='approved':raise Refusal('current generation is quarantined')
            raw=self._read(body['parameter'])
            return {'current':{k:head[k]for k in ('generation','epoch')},'parameter':pin(raw),
                'k':decode_parameter(raw),'bundle':body['bundle'],'owner':self.owner_sha}

    def recover_integrity_failure(self,key,expected):
        self._key(key)
        request={'kind':'recovery','owner':self.owner_sha,'expected':expected,'bundle':self.bundle.sha256}
        with self._locked():
            replay=self._replay(key,request)
            if replay is not None:return replay
            self.bundle.reload();head=self._expect(expected)
            failed,state=self._version(head['generation'],integrity=False)
            actual=(self.root/'objects'/failed['parameter']['sha256']).read_bytes()
            if pin(actual)==failed['parameter']:raise Refusal('no actual integrity-failure trigger exists')
            parent,pstate=self._version(failed['parent_generation'])
            if pstate!='approved':raise Refusal('original verified parent is unavailable')
            candidate=self._read(parent['parameter'])
            if decode_parameter(candidate)!=0:raise Refusal('this finite recovery contract restores safe-k0 only')
            generation,fence_epoch=self._reserve(key,request,recovery=True)
            trigger={'kind':'observed-parameter-content-mismatch','generation':head['generation'],
                'expected':failed['parameter'],'observed':pin(actual),'owner':self.owner_sha,
                'scope':'isolated qualification fault, not a scientific quality regression'}
            self._put(canonical(trigger))
            with self._transaction():
                self._expect(expected)
                self.db.execute("UPDATE generations SET state='fenced' WHERE generation=?",(head['generation'],))
                self.db.execute('UPDATE head SET epoch=?,fenced=1 WHERE id=1',(fence_epoch,))
                for table in ('episodes','tickets'):
                    for row in self.db.execute('SELECT key,body,state FROM '+table).fetchall():
                        if json.loads(row['body'])['generation']==head['generation'] and row['state']not in('done','complete'):
                            self.db.execute('UPDATE '+table+' SET state=? WHERE key=?',('fenced',row['key']))
            fenced={'generation':head['generation'],'epoch':fence_epoch}
            try:
                self.fault('after_fence')
                gate=self.quality.validate(self._binding(key,generation,fence_epoch+1,parent,candidate),candidate)
                if not gate['accepted']:raise Refusal('parent revalidation failed; failed head remains fenced')
                gate['recovery_trigger']=trigger
                return self._publish(key,fenced,generation,fence_epoch+1,parent,candidate,gate,'recovery')
            except BaseException:
                row=self.db.execute('SELECT state FROM operations WHERE key=?',(key,)).fetchone()
                if row['state']=='recovering':self.db.execute("UPDATE operations SET state='unknown' WHERE key=?",(key,))
                raise

    def begin_episode(self,key,expected,world_sha256):
        self._key(key)
        request={'owner':self.owner_sha,'expected':expected,'world':world_sha256,'bundle':self.bundle.sha256}
        with self._locked():
            row=self.db.execute('SELECT * FROM episodes WHERE key=?',(key,)).fetchone()
            if row is not None:
                if row['request']!=canonical(request):raise Refusal('episode key rebound')
                body=json.loads(row['body'])
                if row['state']not in('ready','done'):raise Refusal('original root draw/call unresolved; no redraw')
                version,state=self._version(body['generation'])
                if state!='approved':raise Refusal('episode generation fenced')
                return {**body,'replay':True}
            self.bundle.reload();head=self._expect(expected)
            if world_sha256!=WORLD_SHA:raise Refusal('root lottery has a different complete world identity')
            version,state=self._version(head['generation'])
            if state!='approved':raise Refusal('episode generation fenced')
            raw_parameter=self._read(version['parameter'])
            body={'generation':head['generation'],'epoch':head['epoch'],'k':decode_parameter(raw_parameter),
                'owner':self.owner_sha,'bundle':self.bundle.sha256,'cursor':0,'node':0,
                'entropy_draw_range':[0,1],'native_call_range':[0,1]}
            self.db.execute('INSERT INTO episodes VALUES(?,?,?,?)',(key,canonical(request),'entropy_intent',canonical(body)))
            self.fault('before_entropy')
            sample=os.urandom(6)
            if len(sample)!=6:raise Refusal('OS entropy returned the wrong extent')
            body.update(draw=int.from_bytes(sample,'little'),entropy_draw_range=[1,1])
            self.db.execute('UPDATE episodes SET state=?,body=? WHERE key=?',('draw_persisted',canonical(body),key))
            self.fault('after_draw')
            raw=pack(self.bundle.masks,self.bundle.policies['safe'],self.bundle.policies['global'],raw_parameter,
                body['draw'],body['generation'],body['epoch'],[self.owner_sha,self.bundle.sha256,
                POLICIES['safe'],POLICIES['global'],MODEL_SHA,WORLD_SHA])
            rc,ref=reference(raw)
            if rc:raise Refusal('root selector contract failed')
            output,native=self.native.call('selector',raw,ref,0)
            selected=decode(output)
            label='global'if selected['choice']else'safe'
            if selected['policy']!=self.bundle.policies[label] or selected['owner_sha256']!=self.owner_sha or selected['bundle_sha256']!=self.bundle.sha256:
                raise Refusal('whole selected policy or identity mismatch')
            body.update(policy_label=label,policy=self._put(selected['policy']),native=native,
                native_call_range=[1,1],replay=False)
            self.bundle.reload();self._version(head['generation'])
            self.db.execute('UPDATE episodes SET state=?,body=? WHERE key=?',('ready',canonical(body),key))
            self.fault('after_episode_commit')
            return body

    def action(self,episode,key,expected_cursor):
        self._key(key)
        with self._locked():
            row=self.db.execute('SELECT * FROM episodes WHERE key=?',(episode,)).fetchone()
            if row is None or row['state']!='ready':raise Refusal('episode not ready')
            body=json.loads(row['body']);self.bundle.reload()
            version,state=self._version(body['generation'])
            if state!='approved':raise Refusal('generation fenced before action delivery')
            if type(expected_cursor)is not int or body['cursor']!=expected_cursor:raise Refusal('stale trajectory cursor')
            policy=self._read(body['policy']);node=body['node'];action=policy[node]
            ticket={'schema':'hepta-root-lottery-action-ticket-v1','owner':self.owner_sha,'episode':episode,
                'generation':body['generation'],'epoch':body['epoch'],'cursor':expected_cursor,
                'node':node,'action':action,'policy':body['policy'],'bundle':self.bundle.sha256}
            prior=self.db.execute('SELECT body FROM tickets WHERE key=?',(key,)).fetchone()
            if prior is not None:
                if prior['body']!=canonical(ticket):raise Refusal('action key rebound')
                return ticket
            if self.db.execute("SELECT 1 FROM tickets WHERE episode=? AND state='issued'",(episode,)).fetchone():
                raise Refusal('prior one-use action ticket has not completed')
            self.db.execute('INSERT INTO tickets VALUES(?,?,?,?,NULL)',(key,episode,canonical(ticket),'issued'))
            return ticket

    def complete_action(self,key,child):
        with self._locked():
            row=self.db.execute('SELECT * FROM tickets WHERE key=?',(key,)).fetchone()
            if row is None:raise Refusal('unknown original action ticket')
            ticket=json.loads(row['body']);self.bundle.reload()
            version,state=self._version(ticket['generation'])
            if state!='approved':raise Refusal('generation fenced before action completion')
            if row['state']=='complete':
                response=json.loads(row['response'])
                if response['child']!=child:raise Refusal('completed ticket cannot change its observation')
                return {**response,'replay':True}
            erow=self.db.execute('SELECT * FROM episodes WHERE key=?',(row['episode'],)).fetchone()
            body=json.loads(erow['body'])
            if erow['state']!='ready' or (body['cursor'],body['node'],body['policy'])!=(ticket['cursor'],ticket['node'],ticket['policy']):
                raise Refusal('trajectory state changed')
            action=ticket['action']
            if action in(0,4,5):
                if child is not None:raise Refusal('terminal action must end the same trajectory')
                estate='done'
            else:
                if type(child)is not int or child not in [e['child']for e in self.bundle.nodes[body['node']]['branches'][str(action)]]:
                    raise Refusal('observation is not a legal continuation/reset edge')
                body['node']=child;body['cursor']+=1;estate='ready'
            response={'child':child,'episode':row['episode'],'cursor':body['cursor'],'state':estate,'replay':False}
            with self._transaction():
                self.db.execute('UPDATE episodes SET state=?,body=? WHERE key=?',(estate,canonical(body),row['episode']))
                self.db.execute('UPDATE tickets SET state=?,response=? WHERE key=?',('complete',canonical(response),key))
            return response

    def close(self):
        self.db.close()
