"""Original B177 bytes and saved groups. No analysis on import."""
import gzip
import json
import struct
from saved_bytes_io import (need, sha, pinned, npz, finite_words,
                            actions_from_bytes, fractions_old, fractions_hex)
from archive_inputs import Archive
from q147_linear import nonq_canonical
from witness_math import LAWS


class SavedB:
    def __init__(self, root, protocol, counts, budget):
        self.root, self.p, self.c, self.budget = root, protocol, counts, budget
        self.archive = Archive(protocol['B_archive'], counts)
        self.catalog = json.loads(pinned(root, protocol['catalog']))
        self.inputs = json.loads(pinned(root, protocol['input_manifest']))['files']
        need(len(self.inputs) == 548 and all(self.archive.leaves[v['path']] == v
             for v in self.inputs.values()), 'B548 original input mapping')
        self.previous = json.loads(pinned(root, protocol['prior_B_result']))
        need(self.archive.read('run/RESULT.json') == pinned(root, protocol['prior_B_result']), 'B result binding')
        owner_raw = pinned(root, protocol['prior_B_owner'])
        need(owner_raw == self.archive.read('owner/OWNER_RESULT.json'), 'original B owner binding')
        owner = json.loads(owner_raw)
        prior_raw = pinned(root, protocol['prior_B_result'])
        need(owner['passed'] is True and owner['worker_result'] ==
             {'bytes': len(prior_raw), 'sha256': sha(prior_raw)}, 'original complete outer B acceptance')
        p = self.previous
        need(p['status'] == 'COMPLETE' and p['baseline_Bellman_equalities_all_exact']
             and p['alias_saved_numerical_identity_qualified'] and p['non_Q147_artifact_values_identical']
             and p['counts']['states_assigned_to_alias'] == 76522
             and p['counts']['legal_advantage_checks'] == 573302
             and p['statistics']['groups'] == 47496
             and p['statistics']['groups_spanning_both_baselines'] == 0, 'previous complete B qualification')
        need(p['protocol_sha256'] == protocol['prior_B_protocol_sha256'], 'original B protocol identity')
        self.models = {}
        for name in ('r3', 'candidate_939b', 'f32_576'):
            raw = self.input('model/' + name)
            need(sha(raw) == p['baseline_model_sha256'][name], 'baseline model SHA')
            self.models[name] = json.loads(gzip.decompress(raw))
        self.nonq = nonq_canonical(self.models['r3'])
        need(all(nonq_canonical(m) == self.nonq for m in self.models.values())
             and sha(self.nonq) == p['fixed_non_Q_canonical_sha256'], 'fixed full non-Q artifact')
        self.hidden = {}
        for name, spec in self.catalog['hidden_sources'].items():
            wanted = {spec['H_member']: ((spec['rows'], 49), '<f8'), 'masks': ((spec['rows'], 6), '|b1')}
            if spec['world_offsets_count']:
                wanted['world_offsets'] = ((spec['world_offsets_count'],), '<i8')
            saved = npz(self.input(spec['role']), wanted, spec['members'])
            raw = saved[spec['H_member']]
            finite_words(raw, spec['rows'] * 49)
            need(all(raw[i * 392 + 384:(i + 1) * 392] == struct.pack('<d', 1.)
                     for i in range(spec['rows'])), 'H49 appended unit column')
            self.hidden[name] = {'H': raw, 'masks': saved['masks'],
                'offsets': None if not spec['world_offsets_count'] else
                    struct.unpack('<' + str(spec['world_offsets_count']) + 'q', saved['world_offsets'])}
        self.state_map = json.loads(gzip.decompress(self.input('mapping/old33_states')))
        need(len(self.state_map) == 13452, 'old33 mapping')
        self.items = self.catalog['worlds']
        need(len(self.items) == 177 and sum(w['states'] for w in self.items) == 76522, 'B177 extent')
        for wi, item in enumerate(self.items):
            need(item['world'] == wi and item['baseline'] == ('candidate_939b' if wi < 49 else 'f32_576'),
                 'old49/new128 baseline assignment')
        self.state_group = [[-1] * w['states'] for w in self.items]
        self.groups = []
        self.load_groups()
        self.world_artifacts = {x['world']: x['artifact'] for x in p['world_artifacts']}
        need(set(self.world_artifacts) == set(range(177)), 'complete saved advantage worlds')

    def input(self, role):
        need(role in self.inputs, 'registered B input role')
        return self.archive.read(self.inputs[role]['path'])

    def group_hidden(self, group):
        g = self.groups[group]
        offset = g['hidden_row'] * 392
        return self.hidden[g['hidden_source']]['H'][offset:offset + 392]

    def load_groups(self):
        for chunk in self.previous['groups_artifact']['chunks']:
            path = 'run/' + chunk['path']
            need({k: chunk[k] for k in ('bytes', 'sha256')} ==
                 {k: self.archive.leaves[path][k] for k in ('bytes', 'sha256')}, 'group chunk binding')
            rows = gzip.decompress(self.archive.read(path)).splitlines()
            need(len(rows) == chunk['records'], 'saved group chunk count')
            for line in rows:
                g = json.loads(line)
                gi = len(self.groups)
                need(g['group'] == gi and g['members'] and g['first_member'] == g['members'][0],
                     'ordered exact group identity')
                legal, safe, eligible = g['legal_actions'], g['common_safe_actions'], g['common_safe_fixed_B_actions']
                need(all(type(a) is int for a in legal + safe + eligible)
                     and legal == sorted(set(legal)) and safe == sorted(set(safe))
                     and eligible == sorted(set(eligible)) and set(eligible) <= set(safe) <= set(legal)
                     and eligible and all(0 <= a < 6 for a in legal), 'whole-group safe witness set')
                h = self.hidden[g['hidden_source']]
                offset = g['hidden_row'] * 392
                hraw = h['H'][offset:offset + 392]
                mask = bytes(a in legal for a in range(6))
                need(len(hraw) == 392 and sha(hraw) == g['H49_sha256']
                     and sha(hraw + mask) == g['decision_input_sha256'], 'exact H49/mask commitment')
                fixed = bytes.fromhex(g['fixed_logit_belief_q0_q4_q5_words_hex'])
                finite_words(fixed, 5)
                for wi, si in g['members']:
                    need(type(wi) is int and type(si) is int and 0 <= wi < 177
                         and 0 <= si < len(self.state_group[wi]) and self.state_group[wi][si] == -1,
                         'unique complete state membership')
                    self.state_group[wi][si] = gi
                self.groups.append({'legal': tuple(legal), 'safe': tuple(safe), 'eligible': tuple(eligible),
                    'hidden_source': g['hidden_source'], 'hidden_row': g['hidden_row'],
                    'fixed': fixed, 'first_member': tuple(g['first_member']),
                    'members': len(g['members']), 'minima': [None] * 6})
                self.c['saved_groups_read'] += 1
            self.budget()
        need(len(self.groups) == 47496 and all(all(g >= 0 for g in row) for row in self.state_group),
             'all 76522 states assigned to 47496 saved groups')

    def world(self, wi):
        item = self.items[wi]
        doc = json.loads(gzip.decompress(self.input(item['world_role'])))
        n, masks = item['states'], doc['masks']
        need(set(doc) == {'masks', 'public', 'raw_laws', 'root', 'states'}
             and len(doc['states']) == len(masks) == n and doc['root'] == item['root'],
             'original complete world')
        need(all(len(row) == 6 and all(type(x) is bool for x in row) and any(row) for row in masks),
             'original literal masks')
        raw_masks = bytes(x for row in masks for x in row)
        saved = npz(self.input(item['forward_role']), {
            'q': ((n, 6), '<f8'), 'belief': ((n,), '<f8'), 'logit': ((n,), '<f8'),
            'actions': ((n,), '<i8'), 'legal_masks': ((n, 6), '|b1')},
            ['q.npy', 'belief.npy', 'logit.npy', 'mass.npy', 'bank.npy', 'actions.npy', 'legal_masks.npy'])
        need(saved['legal_masks'] == raw_masks, 'saved baseline masks')
        actions = actions_from_bytes(saved['actions'], masks)
        for key, width in (('q', 6), ('belief', 1), ('logit', 1)):
            finite_words(saved[key], n * width)
        h = self.hidden[item['hidden_source']]
        lo, hi = item['hidden_start'], item['hidden_start'] + n
        need(h['masks'][lo * 6:hi * 6] == raw_masks, 'captured H mask mapping')
        if item['hidden_source'] == 'old33':
            need(all(x['world'] == wi and x['state'] == si for si, x in enumerate(self.state_map[lo:hi])),
                 'old33 original H row mapping')
        else:
            oi = item['hidden_world_index']
            need(h['offsets'][oi:oi + 2] == (lo, hi), 'captured world offsets')
        for si, gi in enumerate(self.state_group[wi]):
            g = self.groups[gi]
            hraw = h['H'][(lo + si) * 392:(lo + si + 1) * 392]
            fixed = saved['logit'][8 * si:8 * (si + 1)] + saved['belief'][8 * si:8 * (si + 1)]
            fixed += saved['q'][48 * si:48 * si + 8] + saved['q'][48 * si + 32:48 * si + 48]
            need(hraw == self.group_hidden(gi) and fixed == g['fixed']
                 and tuple(a for a in range(6) if masks[si][a]) == g['legal'], 'group/state binding')
        return {'item': item, 'doc': doc, 'saved': saved, 'actions': actions,
                'H': h['H'][lo * 392:hi * 392], 'groups': self.state_group[wi]}

    def advantage_doc(self, wi):
        name = f'run/worlds/world_{wi:03d}.private.json.gz'
        need({k: self.archive.leaves[name][k] for k in ('bytes', 'sha256')} == self.world_artifacts[wi],
             'saved advantage artifact identity')
        doc = json.loads(gzip.decompress(self.archive.read(name)))
        item = self.items[wi]
        need(doc['world'] == wi and doc['states'] == item['states'] and doc['root'] == item['root']
             and doc['baseline'] == item['baseline'] and len(doc['rows']) == item['states'],
             'complete saved advantage world')
        need(doc['baseline_model_sha256'] == self.previous['baseline_model_sha256'][item['baseline']],
             'saved advantage baseline model identity')
        for field, role in (('world_input', 'world_role'), ('values_input', 'values_role'),
                            ('forward_input', 'forward_role')):
            need(doc[field] == self.inputs[item[role]], 'saved advantage original input binding')
        return doc

    def baseline_values(self, wi):
        item = self.items[wi]
        doc = json.loads(gzip.decompress(self.input(item['values_role'])))
        n = item['states']
        if item['domain'] == 'old49':
            need(set(doc) == set(LAWS), 'old49 original values')
            return {name: fractions_old(doc[name]['candidate'], n) for name in LAWS}
        need(doc['encoding'] == 'signed numerator hex, positive denominator hex'
             and set(doc['values']) == set(LAWS), 'Fresh6 original values')
        return {name: fractions_hex(doc['values'][name]['f32_576'], n) for name in LAWS}


