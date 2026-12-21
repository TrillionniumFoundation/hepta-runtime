"""Frozen new16 sampling definitions. Never invoked by the construction event."""
from fresh16_contract import (need, SEED_BASE, OOD_SEED_OFFSET, PROPOSALS_PER_DOMAIN,
                              NAMESPACE, KNOWN_COUNT, WORLD_COUNTS)


class CountedRng:
    def __init__(self, rng, counts):
        self.rng, self.counts = rng, counts

    def choice(self, *args, **kwargs):
        self.counts['rng_choice_calls'] += 1
        return self.rng.choice(*args, **kwargs)


def sample(np, ctx, original_domain, known, draw_one, signature, record, budget, counts):
    """Two fixed PCG64 streams; reject old/peer signatures within a finite cap.

    The six original public-field choice statements are supplied by the exact
    pinned proposal AST. The seed is a declared literal, never selected by fit
    or results. This is a reproducible deterministic validation sample, not an
    assertion of fresh physical entropy or IID draws after rejection.
    """
    need(type(known) is frozenset and len(known) == KNOWN_COUNT, 'complete known4240')
    d = {'namespace': NAMESPACE, 'prior_distances': original_domain['prior_distances']}
    accepted_signatures, rows = set(), []
    for domain_index, split in enumerate(('iid', 'ood')):
        seed = SEED_BASE + domain_index * OOD_SEED_OFFSET
        counts['default_rng_calls'] += 1
        rng = np.random.default_rng(seed)
        need(type(rng.bit_generator) is np.random.PCG64, 'frozen PCG64 backend')
        rng = CountedRng(rng, counts)
        domain = original_domain['train_domain' if split == 'iid' else 'ood_domain']
        accepted = 0
        for slot in range(PROPOSALS_PER_DOMAIN):
            budget()
            before = counts['rng_choice_calls']
            counts['proposal_calls_started'] += 1
            public = draw_one(d, ctx, domain, rng, split, slot)
            counts['proposal_calls_completed'] += 1
            need(counts['rng_choice_calls'] - before == 6, 'six unchanged proposal choices')
            key = signature(public)
            old, peer = key in known, key in accepted_signatures
            record({'split': split, 'slot': slot, 'seed': seed, 'signature': key,
                    'historical_match': old, 'new_peer_match': peer,
                    'accepted': not (old or peer), 'public': public})
            if old or peer:
                continue
            accepted_signatures.add(key)
            rows.append({'split': split, 'index': accepted, 'global_index': len(rows),
                         'slot': slot, 'public': public, 'signature': key})
            accepted += 1
            if accepted == WORLD_COUNTS[split]:
                break
        need(accepted == WORLD_COUNTS[split], 'fixed proposal cap exhausted; no new seed/tape')
    need(len(rows) == len(accepted_signatures) == 16 and counts['default_rng_calls'] == 2
         and counts['rng_choice_calls'] <= 49152, 'complete bounded new16 design')
    return rows
