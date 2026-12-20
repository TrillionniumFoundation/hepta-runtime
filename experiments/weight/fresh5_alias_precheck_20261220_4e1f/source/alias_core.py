"""Exact-key necessary conditions; no numeric model or value evaluation."""
import hashlib


def need(ok, message):
    if not ok:
        raise ValueError(message)


def alias_key(hidden_bytes, mask):
    need(type(hidden_bytes) is bytes and len(hidden_bytes) == 49*8, '49 raw F64 words')
    need(len(mask) == 6 and all(type(v) is bool for v in mask) and any(mask), 'six legal bits')
    # Full bytes are the dictionary key. SHA is only a display identifier.
    return hidden_bytes, bytes(int(v) for v in mask)


def add_member(groups, key, safe, member):
    legal = {a for a, v in enumerate(key[1]) if v}
    need(type(safe) is list and len(safe) == len(set(safe))
         and all(type(a) is int and a in legal for a in safe), 'safe subset of legal')
    if key not in groups:
        groups[key] = {'group_index': len(groups),
            'key_sha256': hashlib.sha256(key[0]+key[1]).hexdigest(),
            'hidden_f64le_hex': key[0].hex(), 'legal_mask': list(map(bool, key[1])),
            'safe_intersection': set(safe), 'members': []}
    group = groups[key]
    group['safe_intersection'].intersection_update(safe)
    group['members'].append(member)
    return group['group_index']


def check_requirements(groups, requirements):
    by_key = {}
    for req in requirements:
        key = req['key']
        need(key in groups, 'required state is in frozen domain')
        need(type(req['action']) is int and 0 <= req['action'] < 6, 'required action domain')
        by_key.setdefault(key, []).append({k: v for k, v in req.items() if k != 'key'})
    violations, checked = [], []
    for key, reqs in by_key.items():
        group = groups[key]
        actions = sorted({r['action'] for r in reqs})
        unsafe = sorted(set(actions)-group['safe_intersection'])
        row = {'group_index': group['group_index'], 'key_sha256': group['key_sha256'],
               'required_actions': actions, 'safe_intersection': sorted(group['safe_intersection']),
               'requirements': reqs}
        checked.append(row)
        if len(actions) > 1:
            violations.append(dict(row, reason='MUTUALLY_EXCLUSIVE_ACTIONS_AT_IDENTICAL_KEY'))
        if unsafe:
            violations.append(dict(row, reason='REQUIRED_ACTION_OUTSIDE_WHOLE_GROUP_SAFE_INTERSECTION',
                                   outside_safe_actions=unsafe))
    return {'alias_necessary_condition_pass': not violations,
            'required_groups': checked, 'violations': violations}


def public_group(group):
    return dict(group, safe_intersection=sorted(group['safe_intersection']))
