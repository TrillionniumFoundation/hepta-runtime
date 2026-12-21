"""Fixed observable words from original B177 inputs; no learned normalization."""
from saved_bytes_io import need, npz, sha
from semantic_features import observable_features

MEMBERS = ['q.npy', 'belief.npy', 'logit.npy', 'mass.npy', 'bank.npy',
           'actions.npy', 'legal_masks.npy']


def bank_words(system, world):
    n = world['item']['states']
    data = npz(system.input(world['item']['forward_role']),
               {'bank': ((n, 9), '<f8'), 'legal_masks': ((n, 6), '|b1')}, MEMBERS)
    need(data['legal_masks'] == bytes(x for mask in world['doc']['masks'] for x in mask),
         'original complete bank/mask identity')
    return data['bank']


def feature_words(tick, q5, bank, state):
    i = state * 72
    result = observable_features(tick, q5, bank[i+8:i+16], bank[i+56:i+64])
    return b''.join(bytes.fromhex(x) for x in result['word_hex'][1:])


class Features:
    def __init__(self, system, writer, counts, budget):
        self.raw, self.pins = {}, {}
        for wi in range(177):
            world = system.world(wi)
            bank = bank_words(system, world)
            out = bytearray()
            for si, state in enumerate(world['doc']['states']):
                q5 = world['saved']['q'][48*si+40:48*si+48]
                out.extend(feature_words(state['tick'], q5, bank, si))
                counts['construction_feature_rows'] += 1
                counts['construction_feature_F64_subtractions'] += 1
                counts['construction_feature_F64_products_including_tau'] += 3
                if si % 256 == 0:
                    budget()
            data = bytes(out)
            need(len(data) == 40 * world['item']['states'], 'five F64 features per original state')
            path = f'features/world_{wi:03d}.f64.raw'
            identity = writer.raw_write(path, data)
            self.raw[wi], self.pins[wi] = data, {'path': path, **identity}
            budget()
        need(counts['construction_feature_rows'] == 76522, 'all original finite states, no sampling')
        writer.write('FEATURE_WORDS_MANIFEST.private.json', {'schema': 'wsp.sb15.feature-words.v1',
            'feature_source_sha256': system.p['feature_source_sha256'], 'worlds': self.pins,
            'normalization_fitted': False, 'world_or_state_ID_in_feature_function': False,
            'new_represent_or_hidden': 0})

    def world(self, wi, n):
        raw, identity = self.raw[wi], self.pins[wi]
        need(len(raw) == n * 40 == identity['bytes'] and sha(raw) == identity['sha256'],
             'immutable complete feature words')
        return raw

    def at(self, wi, si):
        return self.raw[wi][40*si:40*(si+1)]
