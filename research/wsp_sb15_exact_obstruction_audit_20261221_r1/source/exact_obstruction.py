"""Exact necessary-condition audit of a fixed saved branch; no work on import."""
import hashlib
import math
import struct

UNIT = 1 << 1074
U2 = UNIT * UNIT
DIM = 162
PROFILES = (('construction_2m20', UNIT >> 20), ('stored_2m21', UNIT >> 21),
            ('zero_first_index', 0))


def need(ok, message):
    if not ok:
        raise ValueError(message)


def terms_bytes(terms):
    """Injective sparse integer encoding: comparisons never rely only on hashes."""
    need(0 < len(terms) <= 108, 'fixed sparse extent')
    out, previous = bytearray(struct.pack('<H', len(terms))), -1
    for col, value in terms:
        need(type(col) is int and previous < col < DIM and type(value) is int and value != 0,
             'sorted unique nonzero physical coordinates')
        previous = col
        mag = abs(value)
        raw = mag.to_bytes((mag.bit_length() + 7) // 8, 'big')
        need(0 < len(raw) <= 263, 'finite-binary64 integer coefficient extent')
        out.extend(struct.pack('<HBH', col, int(value < 0), len(raw)))
        out.extend(raw)
    return bytes(out)


def decode_terms(raw):
    need(type(raw) is bytes and len(raw) >= 2, 'normal form bytes')
    n, = struct.unpack_from('<H', raw)
    offset, out = 2, []
    for _ in range(n):
        need(offset + 5 <= len(raw), 'complete sparse header')
        col, neg, size = struct.unpack_from('<HBH', raw, offset)
        offset += 5
        need(neg in (0, 1) and 0 < size <= 263 and offset + size <= len(raw), 'sparse extent')
        block = raw[offset:offset + size]
        need(block[0] != 0, 'minimal integer magnitude')
        v = int.from_bytes(block, 'big')
        out.append((col, -v if neg else v))
        offset += size
    out = tuple(out)
    need(offset == len(raw) and terms_bytes(out) == raw, 'complete canonical normal form')
    return out


def identify(row, ordinal):
    return {'ordinal': ordinal, 'world': row.world, 'state': row.state, 'group': row.group,
            'desired': row.desired, 'other': row.other, 'original_strict': bool(row.strict)}


def normalize(terms, counts):
    raw = terms_bytes(terms)
    divisor = 0
    for _, value in terms:
        divisor = math.gcd(divisor, abs(value))
        counts['coefficient_gcd_calls'] += 1
    need(divisor > 0, 'nonzero gcd')
    orientation = 1 if terms[0][1] > 0 else -1
    primitive = []
    for col, value in terms:
        v, remainder = divmod(value, divisor)
        need(remainder == 0 and orientation * divisor * (orientation * v) == value,
             'integer-by-integer primitive identity')
        primitive.append((col, orientation * v))
        counts['primitive_exact_coefficient_checks'] += 1
    key = terms_bytes(tuple(primitive))
    need(primitive[0][1] > 0, 'fixed first-nonzero sign')
    return key, divisor, orientation, hashlib.sha256(raw).hexdigest()


def output_terms(terms):
    return [[j, hex(a)] for j, a in terms]


def check_single(terms, constant, center, gamma, strict, claimed_minimum):
    """Separate integer certificate check; the closed box minimum is attained."""
    need(len(center) == DIM and all(type(x) is int for x in center), 'complete exact center')
    dot = sum(a * center[j] for j, a in terms)
    support = (UNIT // 8) * sum(abs(a) for _, a in terms)
    minimum = dot - support + constant * UNIT
    need(minimum == claimed_minimum, 'independent minimum identity')
    residual = minimum + gamma * UNIT
    need(residual >= 0 if strict else residual > 0, 'strict/weak single-row contradiction')
    return {'minimum_lhs_U2_hex': hex(minimum), 'required_rhs_U2_hex': hex(-gamma * UNIT),
            'strict': strict, 'contradiction_residual_U2_hex': hex(residual),
            'closed_box_minimum_attained': True}


def check_pair(a, b, ca, cb, wa, wb, gamma, strict):
    """Check every coordinate of the strictly positive integer combination."""
    need(wa > 0 and wb > 0, 'positive integer multipliers')
    left, right = dict(a), dict(b)
    need(len(left) == len(a) and len(right) == len(b), 'no duplicate coefficients')
    for j in range(DIM):
        need(wa * left.get(j, 0) + wb * right.get(j, 0) == 0,
             'all162 exact cancellation identities')
    combined = wa * (-ca - gamma) + wb * (-cb - gamma)
    need(combined <= 0 if strict else combined < 0, 'strict/weak two-row contradiction')
    return {'left_positive_multiplier_hex': hex(wa), 'right_positive_multiplier_hex': hex(wb),
            'combined_rhs_units_hex': hex(combined), 'strict_combination': strict,
            'all162_coefficients_cancel_exactly': True, 'box_not_needed_for_this_pair': True}


class Audit:
    def __init__(self, center, writer, counts, budget, limits):
        need(len(center) == DIM, 'R3 Q147 plus15 center')
        self.center, self.writer, self.c, self.budget, self.limits = center, writer, counts, budget, limits
        self.groups, self.key_bytes, self.constant_certificates = {}, 0, 0
        self.profile = {name: {'single_variable_obstructions': 0, 'constant_obstructions': 0,
            'opposite_direction_classes_obstructed': 0, 'single_certificates_saved': 0,
            'pair_certificates_saved': 0} for name, _ in PROFILES}

    def row_records(self, rows):
        for ordinal, row in enumerate(rows):
            self.c['rows_started'] += 1
            meta = identify(row, ordinal)
            need(type(row.constant) is int and type(row.strict) is bool, 'exact row metadata')
            record = {**meta, 'variable_terms': len(row.terms), 'constant_units_hex': hex(row.constant)}
            if not row.terms:
                self.c['constant_rows'] += 1
                bad = row.constant >= 0 if row.strict else row.constant > 0
                record.update(constant_only=True, obstruction_in_all_three_profiles=bad)
                for name, _ in PROFILES:
                    self.profile[name]['constant_obstructions'] += int(bad)
                if bad and self.constant_certificates < self.limits['certificates_per_profile']:
                    self.writer.write('certificates/constant_%06d.json' % ordinal,
                        {'kind': 'constant_original_first_index', 'row': meta,
                         'constant_units_hex': hex(row.constant), 'strict': row.strict,
                         'applies_to_profiles': [name for name, _ in PROFILES],
                         'positive_margin_not_applied_to_constant_rows': True})
                    self.constant_certificates += 1
            else:
                self.c['variable_rows'] += 1
                key, divisor, sign, digest = normalize(row.terms, self.c)
                self.c['physical_nonzero_coefficient_occurrences'] += len(row.terms)
                dot = sum(a * self.center[j] for j, a in row.terms)
                support = (UNIT // 8) * sum(abs(a) for _, a in row.terms)
                minimum = dot - support + row.constant * UNIT
                record.update(constant_only=False, coefficient_sha256=digest,
                    primitive_sha256=hashlib.sha256(key).hexdigest(), coefficient_gcd_hex=hex(divisor),
                    orientation=sign, minimum_lhs_U2_hex=hex(minimum), single_obstruction={})
                if key not in self.groups:
                    need(len(self.groups) < self.limits['normal_form_classes'], 'normal-form class bound')
                    need(self.key_bytes + len(key) <= self.limits['normal_form_key_bytes'],
                         'exact normal-form byte bound')
                    self.groups[key] = {'counts': [0, 0], 'best': [[None]*3, [None]*3]}
                    self.key_bytes += len(key)
                group = self.groups[key]
                side = 0 if sign == 1 else 1
                group['counts'][side] += 1
                for pi, (name, gamma) in enumerate(PROFILES):
                    strict = bool(row.strict) if gamma == 0 else False
                    residual = minimum + gamma * UNIT
                    bad = residual >= 0 if strict else residual > 0
                    record['single_obstruction'][name] = bad
                    self.profile[name]['single_variable_obstructions'] += int(bad)
                    if bad and self.profile[name]['single_certificates_saved'] < self.limits['certificates_per_profile']:
                        proof = check_single(row.terms, row.constant, self.center, gamma, strict, minimum)
                        self.writer.write('certificates/%s_single_%06d.json' % (name, ordinal),
                            {'kind': 'single_row_closed_box', 'profile': name, 'row': meta,
                             'terms_units_hex': output_terms(row.terms), 'constant_units_hex': hex(row.constant),
                             'gamma_units_hex': hex(gamma), 'rho': ['0x1', '0x8'],
                             'coefficient_sha256': digest, 'verified': proof})
                        self.profile[name]['single_certificates_saved'] += 1
                    rhs = -row.constant - gamma
                    old = group['best'][side][pi]
                    replace = old is None
                    if old is not None:
                        difference = rhs * old['divisor'] - old['rhs'] * divisor
                        replace = difference < 0 or (difference == 0 and strict and not old['strict'])
                    if replace:
                        group['best'][side][pi] = {'rhs': rhs, 'divisor': divisor, 'strict': strict,
                            'constant': row.constant, 'row': meta, 'coefficient_sha256': digest}
                self.c['variable_single_profile_checks_completed'] += 3
            self.c['original_strict_rows'] += int(row.strict)
            self.c['rows_completed'] += 1
            if ordinal % 256 == 0:
                self.budget()
            yield record
        need(self.c['rows_completed'] == 179222 and self.c['variable_rows'] == 56555
             and self.c['constant_rows'] == 122667 and self.c['original_strict_rows'] == 128308
             and self.c['physical_nonzero_coefficient_occurrences'] == 3256760,
             'complete physical row/coefficient/strict extent')

    def pair_records(self):
        need(self.c['rows_completed'] == 179222, 'no partial-row completeness claim')
        for gi, (key, group) in enumerate(self.groups.items()):
            plus, minus = group['counts']
            if not plus or not minus:
                continue
            self.c['opposite_direction_classes'] += 1
            self.c['opposite_original_row_pairs_covered_by_extrema'] += plus * minus
            primitive = decode_terms(key)
            record = {'primitive_sha256': hashlib.sha256(key).hexdigest(), 'positive_rows': plus,
                'negative_rows': minus, 'member_pairs_covered_without_quadratic_enumeration': plus * minus,
                'profiles': {}}
            for pi, (name, gamma) in enumerate(PROFILES):
                left, right = group['best'][0][pi], group['best'][1][pi]
                gp, gm = left['divisor'], right['divisor']
                common = math.gcd(gp, gm)
                wp, wm = gm // common, gp // common
                a = tuple((j, gp*v) for j, v in primitive)
                b = tuple((j, -gm*v) for j, v in primitive)
                need(hashlib.sha256(terms_bytes(a)).hexdigest() == left['coefficient_sha256']
                     and hashlib.sha256(terms_bytes(b)).hexdigest() == right['coefficient_sha256'],
                     'reconstructed full coefficients match original row commitment')
                da, db = dict(a), dict(b)
                for j in range(DIM):
                    need(wp * da.get(j, 0) + wm * db.get(j, 0) == 0,
                         'integer-by-integer opposite-row match')
                combined = wp * left['rhs'] + wm * right['rhs']
                strict = left['strict'] or right['strict']
                bad = combined <= 0 if strict else combined < 0
                record['profiles'][name] = {'left_row': left['row'], 'right_row': right['row'],
                    'left_weight_hex': hex(wp), 'right_weight_hex': hex(wm),
                    'combined_rhs_units_hex': hex(combined), 'strict': strict, 'obstruction': bad}
                self.c['opposite_profile_pairs_verified'] += 1
                self.c['opposite_coefficient_equations_checked'] += DIM
                self.profile[name]['opposite_direction_classes_obstructed'] += int(bad)
                if bad and self.profile[name]['pair_certificates_saved'] < self.limits['certificates_per_profile']:
                    proof = check_pair(a, b, left['constant'], right['constant'], wp, wm, gamma, strict)
                    self.writer.write('certificates/%s_pair_%06d.json' % (name, gi),
                        {'kind': 'positive_integer_two_row_combination', 'profile': name,
                         'left_row': left['row'], 'right_row': right['row'],
                         'left_terms_units_hex': output_terms(a), 'right_terms_units_hex': output_terms(b),
                         'left_constant_units_hex': hex(left['constant']),
                         'right_constant_units_hex': hex(right['constant']),
                         'left_strict': left['strict'], 'right_strict': right['strict'],
                         'gamma_units_hex': hex(gamma), 'verified': proof})
                    self.profile[name]['pair_certificates_saved'] += 1
            self.budget()
            yield record
        self.c['normal_form_classes'] = len(self.groups)
        self.c['normal_form_key_bytes'] = self.key_bytes
        self.c['pair_pass_completed'] = 1

    def summary(self):
        need(self.c['pair_pass_completed'] == 1, 'complete opposite-direction pass')
        result = {}
        for name, _ in PROFILES:
            row = dict(self.profile[name])
            proven = any(row[k] > 0 for k in ('single_variable_obstructions', 'constant_obstructions',
                                              'opposite_direction_classes_obstructed'))
            row['fixed_saved_linear_branch_infeasible_proven'] = proven
            row['conclusion'] = 'EXACT_OBSTRUCTION_FOUND' if proven else 'NOT_EXCLUDED_BY_THIS_DIAGNOSTIC'
            result[name] = row
        return {'profiles': result, 'constant_certificates_saved': self.constant_certificates,
                'all_rows_and_opposite_direction_classes_consumed': True,
                'zero_matches_or_obstructions_does_not_prove_feasibility': True,
                'not_all_SB_branches_or_F64_sequential_execution_exclusion': True,
                'no_parameter_or_margin_change_chosen_from_results': True}
