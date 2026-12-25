# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete immutable policy/model/evidence closure for the new lottery domain."""
import gzip
import hashlib
import json
from pathlib import Path
from selector_contract import N, Q, decode_parameter

SCHEMA = 'hepta-root-lottery-complete-bundle-v1'
SCOPE = 'old-first-development-world-both-known-laws-research-only'
MODEL_SHA = 'da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d'
MODEL_JSON_SHA = '8ce611d55876c97f12f97679decc610c7d2e1c0756fe081f6d3f6bb45101eb49'
WORLD_SHA = '9fb615df35aefefc6bee1c24ea99f0a823695eb2e123b5fd308f682c26e35260'
POLICIES = {'e6': '9e252639bb7b7e177b824edca01438c934dc39ceb4082a6a4253c7289fb8dc8b',
    'safe': 'b64cc00fa58b88afee9df7b6ac8b1c983b42640efed762c3ed928ebe7478f7c6',
    'global': 'a65e1f863949b3ec796abfa8790f86711b23b0e70d78d5bdfb50e68e78998b5b'}
LAWS = ('learned_exact', 'archived_independent')
REQUIRED = {'MODEL.e6.json.gz','world.json.gz','PROGRAM.private.json','PARAMETERS.q48le',
    'CLOSURE_LAYOUT.private.json','AUGMENTED_KEYS.private.json','PROVENANCE.json','SUPPORT_CANDIDATE.private.json',
    'POLICIES_SOURCE.private.json','SUPPORT_MANIFEST.json','SCIENCE_PROTOCOL.json','SCIENCE_RESULT.json',
    'SCIENCE_AUDIT.json','Q32_EVIDENCE.private.json','MIX_CANDIDATE.private.json','MIX_Q48.f64le'}
REQUIRED |= {f'{x}.policy' for x in POLICIES} | {f'CLOSURE_PART{i}.private.bin' for i in range(4)}
REQUIRED |= {f'{law}_{label}.pmf.bin' for law in LAWS for label in ('e6','safe','global')}
REQUIRED |= {f'{law}.{kind}.bin' for law in LAWS for kind in ('budget_input','budget_expected')}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


class Bundle:
    def __init__(self, root, manifest_sha256):
        self.root = Path(root).resolve(strict=True)
        raw = (self.root/'MANIFEST.json').read_bytes()
        if pin(raw)['sha256'] != manifest_sha256:
            raise ValueError('bundle manifest differs from the registered contract')
        self.manifest = json.loads(raw)
        if set(self.manifest) != {'schema','scope','files','origins','quality_reference','rollback_parent','grid','private_prices'}:
            raise ValueError('closed bundle manifest fields required')
        if (self.manifest['schema'],self.manifest['scope'],self.manifest['grid']) != (SCHEMA,SCOPE,Q):
            raise ValueError('wrong domain or probability grid')
        if self.manifest['quality_reference'] != 'e6' or self.manifest['rollback_parent'] != 'safe-k0':
            raise ValueError('quality baseline and transaction parent must remain distinct')
        if self.manifest['private_prices'] != 'unknown; fixed gamma=1/4,c=1/100 is a research preference; lottery overhead unpriced':
            raise ValueError('physical price scope changed')
        self.sha256 = manifest_sha256
        self.reload()

    def reload(self):
        if pin((self.root/'MANIFEST.json').read_bytes())['sha256'] != self.sha256:
            raise ValueError('manifest replaced during transaction')
        if set(self.manifest['files']) != REQUIRED or {p.name for p in self.root.iterdir()} != REQUIRED|{'MANIFEST.json'}:
            raise ValueError('missing, repeated, or additional closure artifact')
        data = {}
        for name, identity in self.manifest['files'].items():
            path = self.root/name
            if path.is_symlink() or not path.is_file():
                raise ValueError('artifact must be a regular immutable file')
            raw = path.read_bytes()
            if pin(raw) != identity:
                raise ValueError('complete artifact bytes changed: '+name)
            data[name] = raw
        if sum(map(len,data.values())) > 8*1024*1024:
            raise ValueError('bounded closure extent exceeded')
        if pin(data['MODEL.e6.json.gz'])['sha256'] != MODEL_SHA or pin(data['world.json.gz'])['sha256'] != WORLD_SHA:
            raise ValueError('full model/world identity mismatch')
        if pin(gzip.decompress(data['MODEL.e6.json.gz']))['sha256'] != MODEL_JSON_SHA:
            raise ValueError('model decoded byte identity mismatch')
        self.policies = {label:data[label+'.policy'] for label in POLICIES}
        for label, policy in self.policies.items():
            if len(policy) != N or pin(policy)['sha256'] != POLICIES[label]:
                raise ValueError('all complete policy words are required')
        self.program = json.loads(data['PROGRAM.private.json'])
        self.nodes = self.program['nodes']
        if len(self.nodes) != N or not self.program['completed'] or self.program['dimensions'] != 33:
            raise ValueError('wrong full control program')
        self.masks = [n['legal_mask'] for n in self.nodes]
        for index,node in enumerate(self.nodes):
            if node['legal_mask'] not in (49,51,55,59) or not 0 <= node['tick'] <= 6:
                raise ValueError('wrong legal action or time domain')
            if {int(a) for a in node['branches']} != {a for a in (1,2,3) if node['legal_mask'] & (1<<a)}:
                raise ValueError('continuation action closure is incomplete')
            for branches in node['branches'].values():
                if not branches:
                    raise ValueError('empty continuation branch')
                for edge in branches:
                    if not 0 <= edge['child'] < N or self.nodes[edge['child']]['tick'] != node['tick']+1:
                        raise ValueError('first-passage/reset control edge changed')
            if any(policy[index] >= 6 or not node['legal_mask'] & (1<<policy[index]) for policy in self.policies.values()):
                raise ValueError('policy is illegal at a complete control node')
        self.science = json.loads(data['SCIENCE_PROTOCOL.json'])
        if self.science['policy_hashes'] != POLICIES or self.science['world_sha256'] != WORLD_SHA:
            raise ValueError('science identity mismatch')
        if self.science['numeric_policy'] != {'call_price':[1,100],'calls_delta_ceiling':'0',
                'edit_cost_ceiling':'0','epsilon':'0','gamma':[1,4],'mean_delta_floor':'0',
                'required_flags':7,'risk_delta_ceiling':'0'}:
            raise ValueError('numeric budgets changed')
        for law in LAWS:
            for label in ('e6','safe','global'):
                if pin(data[f'{law}_{label}.pmf.bin']) != self.science['PMFS'][f'{law}_{label}.bin']:
                    raise ValueError('complete risk-distribution evidence mismatch')
        self.candidate = json.loads(data['MIX_CANDIDATE.private.json'])
        self.k = decode_parameter(data['MIX_Q48.f64le'])
        if self.k != self.candidate['integer_k'] or not 0 < self.k < Q:
            raise ValueError('frozen primary control parameter mismatch')
        self.data = data
        return self
