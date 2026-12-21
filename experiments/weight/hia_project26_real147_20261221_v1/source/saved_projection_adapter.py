"""SOURCE_ONLY: map retained shared147 records to the qualified H26 wire.

This module never computes an inverse, a midpoint, a floating-point operation,
a rank projection, a head, or a value. It decodes the producer's saved exact
cut. Authenticity and successful upstream execution are obligations of the
frozen entry-point binder, not consequences of a caller-supplied digest.
"""
from dataclasses import dataclass
import hashlib
import json
import struct

STATES = 319
ACTIVE = 95
COORDINATES = 147
SHARED_BYTES = 4096
FAMILY_BYTES = 256
STATE_BYTES = 28416
K32 = 0x7F7FFFFF
MAX_RANK = 0xFEFFFFFE
NONE_RANK = 0xFFFFFFFF
INPUT_MAGIC = 0x0031563632504648
PARENT_SHA = "563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86"
FAMILY_SHA = "5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce"
PARENT_F32_SHA = "4646d3717b4f1564a9dc91cdd11b5534aa04f5542b5a420fbfc18b92daf2fa8b"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    need(type(raw) is bytes, "complete immutable byte input")
    return hashlib.sha256(raw).hexdigest()


def _digest_text(value):
    need(type(value) is str and len(value) == 64 and
         all(c in "0123456789abcdef" for c in value), "canonical SHA256 text")
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON object key")
        result[key] = value
    return result


def _no_real_number(token):
    raise ValueError("geometry contains a non-integer JSON number: " + token)


def _finite_word(word):
    need(type(word) is int and 0 <= word < 1 << 64 and
         ((word >> 52) & 2047) != 2047, "finite saved binary64 word")
    return word


def _rank(word):
    need(type(word) is int and 0 <= word < 1 << 32 and
         (word & 0x7F800000) != 0x7F800000, "finite stored binary32 word")
    magnitude = word & 0x7FFFFFFF
    return K32 - magnitude if word >> 31 else K32 + magnitude


def _interval(pair):
    if pair is None:
        return None
    need(type(pair) in (list, tuple) and len(pair) == 2 and
         all(type(x) is int for x in pair) and
         0 <= pair[0] <= pair[1] <= MAX_RANK, "finite nonempty rank interval")
    return tuple(pair)


def _read_interval(raw, offset, domain):
    lower, upper = struct.unpack_from("<II", raw, offset)
    if (lower, upper) == (NONE_RANK, NONE_RANK):
        return None
    result = _interval((lower, upper))
    need(domain[0] <= lower <= upper <= domain[1], "saved local interval inside its original domain")
    return result


def _complement(domain, winning):
    # Pure interval bookkeeping on the already saved result, not projection.
    if winning is None:
        return domain
    if winning == domain:
        return None
    need(winning[0] == domain[0] or winning[1] == domain[1], "oriented saved half-line")
    if winning[0] == domain[0]:
        return winning[1] + 1, domain[1]
    return domain[0], winning[0] - 1


def _allowed(domain, winning, allowed_mask, target, competitor):
    target_in = bool(allowed_mask & (1 << target))
    competitor_in = bool(allowed_mask & (1 << competitor))
    if target_in and competitor_in:
        return domain
    if not target_in and not competitor_in:
        return None
    return winning if target_in else _complement(domain, winning)


@dataclass(frozen=True)
class Geometry:
    sha256: str
    intervals: tuple
    parent_words: tuple
    active_coordinates: tuple


@dataclass(frozen=True)
class ProjectionRequest:
    state: int
    coordinate: int
    family_index: int
    kind: int
    source_state_sha256: str
    source_family_sha256: str
    control: int
    domain: tuple
    expected_interval: object
    numerator_bits: int
    denominator_bits: int
    wire: bytes

    @property
    def expected_packed_interval(self):
        if self.expected_interval is None:
            return 1
        return (self.expected_interval[1] << 32) | self.expected_interval[0]


@dataclass(frozen=True)
class StateExtraction:
    state: int
    source_sha256: str
    projections: tuple
    constant_records: tuple
    family_records_checked: int


def decode_geometry(raw, expected_sha256):
    need(digest(raw) == _digest_text(expected_sha256), "complete frozen geometry bytes")
    obj = json.loads(raw, parse_float=_no_real_number, parse_constant=_no_real_number,
                     object_pairs_hook=_pairs)
    need(obj["schema"] == "hepta.shared147.original-geometric-domains.v1" and
         obj["parent_sha256"] == PARENT_SHA and
         obj["original_family_report_sha256"] == FAMILY_SHA and
         obj["original_parent_Q147_sha256"] == PARENT_F32_SHA,
         "original independent-family subject identities")
    need(obj["nonempty_families"] == ACTIVE and obj["empty_families"] == 52 and
         obj["common_parent_applies_separately_to_every_family"] is True and
         obj["geometric_result_is_prior_saved_output_not_new_result"] is True and
         obj["new_slack_or_ball_or_rank_search"] is False and
         obj["previous_objectives_or_winner_used_by_new_algorithm"] is False,
         "unchanged saved geometric scope")
    rows = obj["families"]
    need(type(rows) is list and len(rows) == COORDINATES, "all147 original declarations")
    domains, words, active = [], [], []
    for coordinate, row in enumerate(rows):
        need(type(row["coordinate"]) is int and row["coordinate"] == coordinate and
             row["row"] == coordinate // 49 and row["feature_or_bias"] == coordinate % 49,
             "original row-major49 coordinate axis")
        text = row["parent_f32_word"]
        need(type(text) is str and len(text) == 8 and
             all(c in "0123456789abcdef" for c in text), "literal parent F32 word")
        word = int(text, 16)
        _rank(word)
        domain = _interval(row["original_rank_interval"])
        need(type(row["previous_geometric_empty"]) is bool and
             row["previous_geometric_empty"] == (domain is None), "unchanged empty-family label")
        endpoints = row["original_endpoint_words"]
        if domain is None:
            need(endpoints is None, "empty family has no endpoints")
        else:
            need(type(endpoints) is list and len(endpoints) == 2 and
                 all(type(t) is str and len(t) == 8 and all(c in "0123456789abcdef" for c in t)
                     for t in endpoints), "two original endpoint words")
            need(tuple(_rank(int(t, 16)) for t in endpoints) == domain,
                 "original endpoint words and saved numerical ranks")
            active.append(coordinate)
        domains.append(domain)
        words.append(word)
    need(len(active) == ACTIVE, "exactly95 nonempty original domains")
    return Geometry(expected_sha256, tuple(domains), tuple(words), tuple(active))


def _denominator_from_hidden(word):
    # H = sign * I * 2^-1074; the serialized product cut has D=2*abs(I).
    # No conversion through Python float and no rational normalization occurs.
    _finite_word(word)
    magnitude = word & ((1 << 63) - 1)
    need(0 < magnitude <= 0x3FF0000000000000, "nonzero original |H|<=1")
    exponent = (word >> 52) & 2047
    fraction = word & ((1 << 52) - 1)
    denominator = fraction << 1 if exponent == 0 else ((1 << 52) | fraction) << exponent
    need(0 < denominator <= 1 << 1075, "inclusive H26 denominator bound")
    return denominator


def extract_state(raw, expected_state, expected_sha256, geometry):
    need(type(geometry) is Geometry, "geometry from the explicitly bound decoder")
    need(type(expected_state) is int and 0 <= expected_state < STATES and
         type(raw) is bytes and len(raw) == STATE_BYTES and
         digest(raw) == _digest_text(expected_sha256), "complete original indexed STATE bytes")
    magic, version, state, active, legal, inner, outer, geometry_hash = struct.unpack_from(
        "<8sHHHBBB15x32s", raw, 0)
    need(magic == b"S147STA1" and version == 1 and state == expected_state and
         active == ACTIVE and geometry_hash.hex() == geometry.sha256 and
         raw[17:32] == bytes(15), "exact shared header, state, geometry and padding")
    need(1 <= legal <= 63 and 1 <= inner <= 63 and 1 <= outer <= 63 and
         inner & outer == inner and outer & legal == outer, "saved action-set containment")
    scores = struct.unpack_from("<6Q", raw, 64)
    hidden = struct.unpack_from("<48Q", raw, 112)
    for word in scores + hidden:
        _finite_word(word)
    need(scores[0] == 0 and all((word & ((1 << 63) - 1)) <= 0x3FF0000000000000
                              for word in hidden), "saved STOP +0 and complete |H|<=1")
    caches = []
    for row in range(3):
        offset = 496 + row * 1176
        axis, target, winner, is_legal, has_threshold, has_suffix, r0, r1 = struct.unpack_from(
            "<8B", raw, offset)
        other_mask = legal & ~(1 << (row + 1))
        need(axis == row and target == row + 1 and is_legal in (0, 1) and
             bool(is_legal) == bool(legal & (1 << target)) and
             has_threshold in (0, 1) and has_suffix in (0, 1) and r0 == r1 == 0,
             "complete original cache axis and mask metadata")
        need((not other_mask and winner == 255) or
             (other_mask and winner < 6 and bool(other_mask & (1 << winner))),
             "saved fixed competitor is present and legal, or genuinely absent")
        need(bool(has_threshold) == bool(is_legal and other_mask), "threshold presence")
        expected_suffix = bool(has_threshold and any(c // 49 == row and c % 49 < 48
                                                    for c in geometry.active_coordinates))
        need(bool(has_suffix) == expected_suffix, "complete original suffix-cache presence")
        threshold = struct.unpack_from("<Q", raw, offset + 8)[0]
        products = struct.unpack_from("<48Q", raw, offset + 16)
        prefixes = struct.unpack_from("<49Q", raw, offset + 400)
        suffixes = struct.unpack_from("<48Q", raw, offset + 792)
        for word in (threshold,) + products + prefixes + suffixes:
            _finite_word(word)
        need((has_threshold or threshold == 0) and (has_suffix or suffixes == (0,) * 48) and
             prefixes[0] == 0, "original cache zero padding and initial +0")
        caches.append((winner, bool(is_legal), threshold, prefixes, bool(has_threshold), bool(has_suffix)))
    need(raw[4024:4096] == bytes(72), "shared reserved tail")
    projections, constants = [], []
    for family_index, coordinate in enumerate(geometry.active_coordinates):
        offset = SHARED_BYTES + family_index * FAMILY_BYTES
        record = raw[offset:offset + FAMILY_BYTES]
        saved_coordinate, kind, flags = struct.unpack_from("<HBB", record, 0)
        domain = geometry.intervals[coordinate]
        need(saved_coordinate == coordinate and kind in (1, 2, 3, 4, 5) and
             flags <= 7 and record[248:256] == bytes(8), "canonical family identity and reserved bytes")
        winning, saved_inner, saved_outer = tuple(_read_interval(record, 4 + 8 * j, domain)
                                                   for j in range(3))
        need(saved_inner is None or (saved_outer is not None and
             saved_outer[0] <= saved_inner[0] <= saved_inner[1] <= saved_outer[1]),
             "saved inner interval remains inside saved outer interval")
        prefix, threshold = struct.unpack_from("<QQ", record, 28)
        _finite_word(prefix); _finite_word(threshold)
        numerator_bytes = record[44:247]
        numerator = int.from_bytes(numerator_bytes, "little")
        negative = record[247]
        need(numerator.bit_length() <= 1617 and negative in (0, 1) and
             (numerator != 0 or negative == 0), "full203-byte magnitude and canonical independent sign")
        row, feature = divmod(coordinate, 49)
        target = row + 1
        winner, is_legal, row_threshold, prefixes, has_threshold, has_suffix = caches[row]
        denominator = None
        if kind in (1, 2):
            need(feature < 48 and is_legal and winner != 255 and has_threshold and has_suffix and
                 prefix == prefixes[feature], "saved product branch and fixed prefix")
            h = hidden[feature]
            magnitude = h & ((1 << 63) - 1)
            if kind == 1:
                need(magnitude != 0 and flags <= 3 and bool(flags & 2) == bool(h >> 63),
                     "saved product direction is bound to H sign")
                denominator = _denominator_from_hidden(h)
            else:
                need(magnitude == 0 and flags in (0, 4) and numerator == 0 and negative == 0 and
                     winning == (domain if flags & 4 else None), "saved zero-H branch is constant")
        elif kind == 3:
            need(feature == 48 and is_legal and winner != 255 and has_threshold and flags <= 1 and
                 prefix == prefixes[48] and threshold == row_threshold, "direct bias cut and fixed prefix")
            denominator = 1 << 1075
        else:
            need((flags, prefix, threshold, numerator, negative) == (0, 0, 0, 0, 0),
                 "constant branch has no hidden cut payload")
            if kind == 4:
                need(not is_legal and winner != 255 and winning is None, "illegal target branch")
            else:
                need(is_legal and winner == 255 and winning == domain, "sole legal target branch")
        if kind == 4:
            expected_inner = domain if inner & (1 << winner) else None
            expected_outer = domain if outer & (1 << winner) else None
        elif kind == 5:
            expected_inner = domain if inner & (1 << target) else None
            expected_outer = domain if outer & (1 << target) else None
        else:
            _complement(domain, winning)
            expected_inner = _allowed(domain, winning, inner, target, winner)
            expected_outer = _allowed(domain, winning, outer, target, winner)
        need(saved_inner == expected_inner and saved_outer == expected_outer,
             "retained winning interval, allowed masks and saved local intervals agree")
        if denominator is None:
            constants.append((coordinate, kind, digest(record), winning, saved_inner, saved_outer))
            continue
        # The stored numerator is already the signed cut for GE or LE. In the
        # negative-H branch the producer already negated it; do not negate again.
        control = negative | ((flags & 1) << 1) | ((flags & 2) << 1)
        wire = (struct.pack("<8Q", INPUT_MAGIC, 1, 480, 26, control, *domain, 0) +
                numerator_bytes + bytes(5) + denominator.to_bytes(208, "little"))
        need(len(wire) == 480, "complete H26 wire without truncation")
        projections.append(ProjectionRequest(state, coordinate, family_index, kind,
            expected_sha256, digest(record), control, domain, winning,
            numerator.bit_length(), denominator.bit_length(), wire))
    need(len(projections) + len(constants) == ACTIVE, "all95 original records consumed once")
    return StateExtraction(state, expected_sha256, tuple(projections), tuple(constants), ACTIVE)
