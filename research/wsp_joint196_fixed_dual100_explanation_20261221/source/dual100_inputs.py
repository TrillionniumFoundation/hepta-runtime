"""Bind selected support rows to original saved words, without any forward."""
from pathlib import Path
from fractions import Fraction
import gzip
import hashlib
import json
import struct

import concat_exact_math as original
from saved_bytes_io import pinned, npz
from dual100_core import need, fraction


def ref_bytes(identity):
    path = Path(identity['path'])
    need(path.is_absolute() and path.resolve() == path and path.is_file() and not path.is_symlink(), 'frozen regular absolute reference')
    raw = path.read_bytes()
    need(len(raw) == identity['bytes'] and hashlib.sha256(raw).hexdigest() == identity['sha256'], 'original reference identity')
    return raw


def canonical_real_words(raw):
    need(len(raw) % 8 == 0, 'binary64 word extent')
    out = bytearray()
    for k in range(0, len(raw), 8):
        word = raw[k:k + 8]
        original.binary64(word)
        out.extend(bytes(8) if int.from_bytes(word, 'little') == (1 << 63) else word)
    return bytes(out)


class SelectedInputs:
    def __init__(self, protocol, counts, budget):
        self.p, self.counts, self.budget = protocol, counts, budget
        self.root = Path(protocol['original_input_root'])
        refs = protocol['original_references']
        self.catalog = json.loads(ref_bytes(refs['catalog']))
        self.manifest = json.loads(ref_bytes(refs['input_manifest']))
        self.pins = self.manifest['files']
        need(len(self.pins) == 548 and len(self.catalog['worlds']) == 177, 'original B177 closure')
        self.check_inputs('input_byte_pins_before')
        result_raw = ref_bytes(refs['original_result'])
        result = json.loads(result_raw)
        owner = json.loads(ref_bytes(refs['original_owner']))
        need(result['status'] == 'COMPLETE' and result['decision'] == 'PROVEN_IDEAL_FIXED_ACTION_EXCLUDED'
             and owner['passed'] is True and owner['worker_result'] == {
                 'bytes': len(result_raw), 'sha256': hashlib.sha256(result_raw).hexdigest()}, 'original terminal pair')
        proof_raw = ref_bytes(refs['original_proof'])
        need(result['dual'] == {'bytes': len(proof_raw), 'sha256': hashlib.sha256(proof_raw).hexdigest()}, 'original proof/result binding')
        self.proof = json.loads(proof_raw)
        need(self.proof['passed'] is True and self.proof['support_size'] == 100
             and self.proof['no_alternative_support_or_solver'] is True, 'one previously verified support')
        matrix_raw = ref_bytes(refs['matrix_manifest'])
        need(result['matrix'] == {'bytes': len(matrix_raw), 'sha256': hashlib.sha256(matrix_raw).hexdigest()}, 'original matrix/result binding')
        matrix = json.loads(matrix_raw)
        self.descriptors = ref_bytes(refs['descriptors'])
        need(matrix['shape'] == [210428, 149] and len(self.descriptors) == 210428 * 16
             and matrix['blobs']['descriptors']['sha256'] == hashlib.sha256(self.descriptors).hexdigest(), 'complete original descriptor map')
        self.hidden, self.worlds, self.states = {}, {}, {}
        self.old_state_map = None

    def check_inputs(self, key):
        for item in self.pins.values():
            self.budget()
            pinned(self.root, item)
            self.counts[key] += 1

    def hidden_source(self, name):
        if name not in self.hidden:
            spec = self.catalog['hidden_sources'][name]
            wanted = {spec['H_member']: ((spec['rows'], 49), '<f8'), 'masks': ((spec['rows'], 6), '|b1')}
            if spec['world_offsets_count']:
                wanted['world_offsets'] = ((spec['world_offsets_count'],), '<i8')
            saved = npz(pinned(self.root, self.pins[spec['role']]), wanted, spec['members'])
            offsets = None if not spec['world_offsets_count'] else struct.unpack('<' + str(spec['world_offsets_count']) + 'q', saved['world_offsets'])
            self.hidden[name] = {'H': saved[spec['H_member']], 'masks': saved['masks'], 'offsets': offsets, 'spec': spec}
            self.counts['hidden_containers_read'] += 1
        return self.hidden[name]

    def world(self, wi):
        if wi not in self.worlds:
            need(0 <= wi < 177, 'original world index')
            item = self.catalog['worlds'][wi]
            need(item['world'] == wi and item['baseline'] == ('candidate_939b' if wi < 49 else 'f32_576'), 'original baseline assignment')
            n = item['states']
            world = json.loads(gzip.decompress(pinned(self.root, self.pins[item['world_role']])))
            need(len(world['states']) == len(world['masks']) == n and world['root'] == item['root'], 'original world extent')
            saved = npz(pinned(self.root, self.pins[item['forward_role']]), {
                'q': ((n, 6), '<f8'), 'actions': ((n,), '<i8'), 'legal_masks': ((n, 6), '|b1')},
                ['q.npy', 'belief.npy', 'logit.npy', 'mass.npy', 'bank.npy', 'actions.npy', 'legal_masks.npy'])
            self.worlds[wi] = (item, world['masks'], saved)
            self.counts['selected_world_containers_read'] += 1
        return self.worlds[wi]

    def state(self, wi, si):
        key = (wi, si)
        if key not in self.states:
            item, masks, saved = self.world(wi)
            need(0 <= si < item['states'], 'original state index')
            mask = masks[si]
            need(len(mask) == 6 and all(type(v) is bool for v in mask), 'literal original mask')
            action = struct.unpack_from('<q', saved['actions'], si * 8)[0]
            need(0 <= action < 6 and mask[action], 'original legal baseline action')
            h = self.hidden_source(item['hidden_source'])
            hi = item['hidden_start'] + si
            mask_bytes = bytes(mask)
            need(saved['legal_masks'][si * 6:si * 6 + 6] == mask_bytes
                 and h['masks'][hi * 6:hi * 6 + 6] == mask_bytes, 'selected saved/task/H mask identity')
            if item['hidden_source'] == 'old33':
                if self.old_state_map is None:
                    self.old_state_map = json.loads(gzip.decompress(pinned(self.root, self.pins['mapping/old33_states'])))
                    need(len(self.old_state_map) == 13452, 'original old33 map extent')
                row = self.old_state_map[hi]
                need(row['world'] == wi and row['state'] == si, 'selected old33 H mapping')
            else:
                oi = item['hidden_world_index']
                need(h['offsets'][oi:oi + 2] == (item['hidden_start'], item['hidden_start'] + item['states']), 'selected original world offsets')
            hraw = h['H'][hi * 392:hi * 392 + 392]
            qraw = saved['q'][si * 48:si * 48 + 48]
            hidden = [original.binary64(hraw[j:j + 8]) for j in range(0, 392, 8)]
            scores = [original.binary64(qraw[j:j + 8]) for j in range(0, 48, 8)]
            need(len(hidden) == 49 and hidden[48] == 1, 'exact selected H49/bias')
            self.counts['selected_numeric_words_interpreted'] += 55
            for other, legal in enumerate(mask):
                if legal and other != action:
                    need(scores[action] > scores[other] if other < action else scores[action] >= scores[other], 'selected original first-index consistency')
                    self.counts['selected_saved_score_pair_checks'] += 1
            terminal_raw = b''.join(qraw[j * 8:j * 8 + 8] for j in (0, 4, 5))
            alias = canonical_real_words(hraw) + canonical_real_words(terminal_raw) + mask_bytes
            info = {'world': wi, 'state': si, 'baseline': item['baseline'], 'desired_action': action,
                    'legal_mask': mask, 'hidden_source': item['hidden_source'], 'hidden_row': hi,
                    'hidden_container': self.pins[h['spec']['role']],
                    'H49_le_hex': hraw.hex(), 'H49_words_sha256': hashlib.sha256(hraw).hexdigest(),
                    'fixed_terminal_0_4_5_le_hex': terminal_raw.hex(),
                    'complete_ideal_decision_input_sha256': hashlib.sha256(alias).hexdigest(),
                    'alias_comparison_uses_complete_bytes_not_only_digest': True}
            self.states[key] = {'hidden': hidden, 'scores': scores, 'mask': mask, 'action': action, 'alias': alias, 'info': info}
            self.counts['selected_state_mappings'] += 1
        return self.states[key]

    def entries(self):
        rows = self.proof['weighted_rows']
        need(len(rows) == 100 and self.proof['support_indices'] == [r['row_index'] for r in rows], 'unchanged original support order')
        result = []
        for row in rows:
            self.budget()
            index = row['row_index']
            need(type(index) is int and 0 <= index < 210428, 'original row index')
            wi, si, desired, other = struct.unpack_from('<4i', self.descriptors, index * 16)
            if wi == -1:
                need(0 <= si < 299 and desired == other == -1, 'original normalization descriptor')
                exact = original.normalization_rows()[si]
                domain = 'normalization'
            else:
                state = self.state(wi, si)
                need(state['action'] == desired and 0 <= other < 6 and state['mask'][other], 'selected descriptor/action/mask')
                row_id = 'comparison.w%03d.s%d.a%d.j%d' % (wi, si, desired, other)
                exact, _ = original.comparison(row_id, desired, other, state['mask'], state['hidden'], state['scores'])
                domain = 'old49' if wi < 49 else 'fresh128'
            terms = tuple((j, fraction(a)) for j, a in row['terms'])
            rhs = fraction(row['rhs'])
            need(row['row_id'] == exact.row_id and terms == exact.terms and rhs == exact.rhs, 'selected proof row equals original input-derived exact row')
            self.counts['original_coefficient_entries_checked'] += len(terms)
            self.counts['original_support_rows_mapped'] += 1
            result.append({'row_index': index, 'row_id': row['row_id'], 'multiplier': fraction(row['multiplier']),
                           'terms': terms, 'rhs': rhs, 'world': wi, 'state': si, 'desired': desired,
                           'other': other, 'domain': domain})
        return result

    def selected_aliases(self):
        buckets = {}
        for key, state in sorted(self.states.items()):
            buckets.setdefault(state['alias'], []).append((key, state['action']))
        rows = []
        for raw, members in buckets.items():
            rows.append({'complete_input_sha256': hashlib.sha256(raw).hexdigest(),
                         'states': [{'world': k[0], 'state': k[1], 'desired_action': a} for k, a in members],
                         'conflicting_desired_actions': len({a for _, a in members}) > 1})
        return rows
