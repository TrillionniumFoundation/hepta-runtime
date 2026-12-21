"""SOURCE_ONLY byte adapter for the original18,117 inverse-add requests.

No numerical inverse, midpoint, float, projection, native load or model call.
A future host must bind original process/archive/source provenance separately.
"""
from dataclasses import dataclass
import struct
from retained_dataset import RetainedDataset, bind_retained_dataset, metadata
from saved_projection_adapter import (
    Geometry, STATES, ACTIVE, STATE_BYTES, PARENT_SHA, PARENT_F32_SHA, digest, need)

INPUT_MAGIC = 0x0031563436414948
BOUND_WORD = 1531 << 52
MAG_MASK = (1 << 63) - 1
NO_FAMILY = (1 << 64) - 1
TOTAL, SUFFIX_TOTAL, PREFIX_TOTAL = 18117, 9216, 8901
SUFFIX_BIAS, SUFFIX_PRODUCT, PREFIX = 0, 1, 2


def word(w):
    need(type(w) is int and 0 <= w < 1 << 64 and ((w >> 52) & 2047) != 2047,
         "finite binary64 original word")
    return w


def domain_word(w):
    word(w)
    need((w & MAG_MASK) < BOUND_WORD, "actual |t|,|c| must be strictly below2^508")
    return w


def lift_f32(w):
    """Exact storage expansion; no host FP, preserving the sign of zero."""
    need(type(w) is int and 0 <= w < 1 << 32, "F32 original word")
    s, e, f = w >> 31, (w >> 23) & 255, w & ((1 << 23) - 1)
    need(e != 255, "finite original bias")
    if e:
        return (s << 63) | ((e + 896) << 52) | (f << 29)
    if not f:
        return s << 63
    k = f.bit_length() - 1
    return (s << 63) | ((k + 874) << 52) | ((f - (1 << k)) << (52 - k))


def parent_bias_words(geometry):
    need(type(geometry) is Geometry and len(geometry.parent_words) == 147,
         "complete original geometry")
    need(digest(struct.pack("<147I", *geometry.parent_words)) == PARENT_F32_SHA,
         "full original parent Q147 F32 storage SHA")
    return tuple(domain_word(lift_f32(geometry.parent_words[49 * r + 48]))
                 for r in range(3))


@dataclass(frozen=True)
class InverseRequest:
    ordinal: int
    state: int
    row: int
    phase: int
    feature: int
    family_index: int
    threshold_word: int
    addend_word: int
    expected_word: int
    source_state_sha256: str

    def wire(self):
        return struct.pack("<8Q", INPUT_MAGIC, 1, 64, self.threshold_word,
                           self.addend_word, 0, 0, 0)


@dataclass(frozen=True)
class StateExtraction:
    state: int
    source_sha256: str
    requests: tuple
    suffix_count: int
    prefix_count: int
    kind_counts: tuple
    suffix_rows: int


def interval(raw, offset, domain):
    lo, hi = struct.unpack_from("<II", raw, offset)
    if (lo, hi) == (0xFFFFFFFF, 0xFFFFFFFF):
        return None
    need(domain[0] <= lo <= hi <= domain[1], "saved interval in original geometry")
    return lo, hi


def read_caches(raw, geometry, legal):
    caches = []
    for row in range(3):
        off = 496 + 1176 * row
        axis, target, winner, legal_bit, ht, hs, r0, r1 = struct.unpack_from("<8B", raw, off)
        other = legal & ~(1 << (row + 1))
        need(axis == row and target == row + 1 and legal_bit in (0, 1) and
             bool(legal_bit) == bool(legal & (1 << target)) and
             ht in (0, 1) and hs in (0, 1) and r0 == r1 == 0, "canonical cache header")
        need((not other and winner == 255) or
             (other and winner < 6 and bool(other & (1 << winner))), "saved legal competitor")
        need(bool(ht) == bool(legal_bit and other), "original threshold presence")
        need(bool(hs) == bool(ht and any(c // 49 == row and c % 49 < 48
                                        for c in geometry.active_coordinates)),
             "original full suffix presence")
        t = struct.unpack_from("<Q", raw, off + 8)[0]
        products = struct.unpack_from("<48Q", raw, off + 16)
        prefixes = struct.unpack_from("<49Q", raw, off + 400)
        suffix = struct.unpack_from("<48Q", raw, off + 792)
        for w in (t,) + products + prefixes + suffix:
            word(w)
        need((ht or t == 0) and (hs or suffix == (0,) * 48) and prefixes[0] == 0,
             "absent original cache padding and initial+0")
        caches.append((bool(legal_bit), winner, bool(ht), bool(hs),
                       t, products, prefixes, suffix))
    return tuple(caches)


def read_families(raw, geometry, hidden, caches):
    by_row = [[], [], []]
    kinds = [0] * 5
    for index, coordinate in enumerate(geometry.active_coordinates):
        off = 4096 + 256 * index
        f = raw[off:off + 256]
        coord, kind, flags = struct.unpack_from("<HBB", f)
        need(coord == coordinate and kind in (1, 2, 3, 4, 5) and
             flags <= 7 and f[248:] == bytes(8), "complete original family axis")
        domain = geometry.intervals[coordinate]
        win, inner, outer = tuple(interval(f, 4 + 8 * j, domain) for j in range(3))
        need(inner is None or (outer is not None and outer[0] <= inner[0] <= inner[1] <= outer[1]),
             "saved local inclusion")
        prefix, threshold = struct.unpack_from("<QQ", f, 28)
        word(prefix); word(threshold)
        numerator, sign = int.from_bytes(f[44:247], "little"), f[247]
        need(numerator.bit_length() <= 1617 and sign in (0, 1) and
             (numerator or sign == 0), "complete canonical signed magnitude")
        row, feature = divmod(coordinate, 49)
        is_legal, winner, ht, hs, row_threshold, _, prefixes, _ = caches[row]
        if kind in (1, 2):
            need(feature < 48 and is_legal and winner != 255 and ht and hs and
                 prefix == prefixes[feature], "original prefix inverse branch")
            magnitude = hidden[feature] & MAG_MASK
            if kind == 1:
                need(magnitude != 0 and flags <= 3 and
                     bool(flags & 2) == bool(hidden[feature] >> 63), "original nonzero-H direction")
            else:
                need(magnitude == 0 and flags in (0, 4) and numerator == sign == 0 and
                     win == (domain if flags & 4 else None), "original zero-H branch")
        elif kind == 3:
            need(feature == 48 and is_legal and winner != 255 and ht and flags <= 1 and
                 prefix == prefixes[48] and threshold == row_threshold,
                 "direct bias cut must not become inverse-add")
        else:
            need((flags, prefix, threshold, numerator, sign) == (0, 0, 0, 0, 0),
                 "constant branch has no cut payload")
            need((kind == 4 and not is_legal and winner != 255 and win is None) or
                 (kind == 5 and is_legal and winner == 255 and win == domain),
                 "original constant branch semantics")
        kinds[kind - 1] += 1
        by_row[row].append((coordinate, index, kind, prefix, threshold))
    need(sum(kinds) == ACTIVE, "all95 saved family records")
    return by_row, tuple(kinds)


def extract_state(raw, expected_state, expected_sha, geometry, biases, first):
    need(type(raw) is bytes and len(raw) == STATE_BYTES and digest(raw) == expected_sha,
         "complete immutable indexed original state")
    need(type(geometry) is Geometry and type(expected_state) is int and 0 <= expected_state < STATES
         and type(first) is int and 0 <= first <= TOTAL and type(biases) is tuple and len(biases) == 3,
         "bounded original state and request axes")
    magic, version, state, active, legal, inner, outer, gh = struct.unpack_from(
        "<8sHHHBBB15x32s", raw)
    need(magic == b"S147STA1" and version == 1 and state == expected_state and active == ACTIVE
         and gh.hex() == geometry.sha256 and raw[17:32] == bytes(15)
         and raw[4024:4096] == bytes(72), "original header and reserved bytes")
    need(1 <= legal <= 63 and 1 <= inner <= 63 and 1 <= outer <= 63 and
         inner & outer == inner and outer & legal == outer, "original legal action masks")
    scores, hidden = struct.unpack_from("<6Q", raw, 64), struct.unpack_from("<48Q", raw, 112)
    for w in scores + hidden:
        word(w)
    need(scores[0] == 0 and all((h & MAG_MASK) <= 0x3FF0000000000000 for h in hidden),
         "original STOP+0 and |H|<=1")
    caches = read_caches(raw, geometry, legal)
    by_row, kinds = read_families(raw, geometry, hidden, caches)
    calls = []
    suffix_count = prefix_count = suffix_rows = 0

    def append(row, phase, feature, family_index, t, c, expected):
        nonlocal suffix_count, prefix_count
        domain_word(t); domain_word(c); word(expected)
        need(expected != 1 << 63, "original inverse output uses canonical+0")
        ordinal = first + len(calls)
        need(ordinal < TOTAL, "fixed full call count; no extra call or selection")
        calls.append(InverseRequest(ordinal, state, row, phase, feature, family_index,
                                    t, c, expected, expected_sha))
        if phase == PREFIX:
            prefix_count += 1
        else:
            suffix_count += 1

    for row in range(3):
        _, _, _, hs, threshold, products, prefixes, suffix = caches[row]
        if hs:
            suffix_rows += 1
            append(row, SUFFIX_BIAS, 48, NO_FAMILY, threshold, biases[row], suffix[47])
            for feature in range(47, 0, -1):
                # stored suffix[j-1] = producer thresholds[j]
                append(row, SUFFIX_PRODUCT, feature, NO_FAMILY,
                       suffix[feature], products[feature], suffix[feature - 1])
        for coordinate, index, kind, prefix, threshold in by_row[row]:
            if kind in (1, 2):
                feature = coordinate % 49
                append(row, PREFIX, feature, index, suffix[feature], prefix, threshold)
    need(len(calls) == suffix_count + prefix_count <= 288 and suffix_count == suffix_rows * 48,
         "bounded complete per-state inverse axis")
    return StateExtraction(state, expected_sha, tuple(calls), suffix_count,
                           prefix_count, kinds, suffix_rows)


def bind_inverse_dataset(raw_by_role, pins):
    # Reuse only the completed-producer metadata binder, not its H26 extractor.
    dataset = bind_retained_dataset(raw_by_role, pins)
    result = metadata(raw_by_role["result"])
    counts = result["worker_cost"]["counts"]
    for name, expected in (("suffix_inverse_add_intents", SUFFIX_TOTAL),
                           ("suffix_inverse_add_completed", SUFFIX_TOTAL),
                           ("prefix_inverse_add_intents", PREFIX_TOTAL),
                           ("prefix_inverse_add_completed", PREFIX_TOTAL)):
        need(type(counts[name]) is int and counts[name] == expected, "original count:" + name)
    exact = result["compiler_exact_reference"]["counts"]
    need(all(type(exact[n]) is int and exact[n] == TOTAL for n in
             ("inverse_fixed_additions", "binary64_exact_cut_projections",
              "inverse_projection_RN64_roundings")), "original completed inverse semantics")
    return dataset


def extract_complete_catalog(dataset):
    need(type(dataset) is RetainedDataset and dataset.source_parent == PARENT_SHA,
         "source-bound same563a original data")
    # The retained type has legacy H26 expected_* fields. They are not inverse
    # counts and are intentionally unused by this adapter.
    biases = parent_bias_words(dataset.geometry)
    calls, states = [], []
    for state in range(STATES):
        raw, original_sha = dataset.state_bytes(state)
        item = extract_state(raw, state, original_sha, dataset.geometry, biases, len(calls))
        states.append(item)
        calls.extend(item.requests)
    need(len(calls) == TOTAL and sum(x.suffix_count for x in states) == SUFFIX_TOTAL and
         sum(x.prefix_count for x in states) == PREFIX_TOTAL and
         sum(x.suffix_rows for x in states) == 192 and
         sum(sum(x.kind_counts) for x in states) == 30305, "all original operations retained")
    return tuple(calls), tuple(states), {
        "requests": TOTAL, "suffix": SUFFIX_TOTAL, "prefix": PREFIX_TOTAL,
        "exact_parent_bias_storage_lifts": 3, "states": STATES, "family_records": 30305,
        "inverse_midpoint_projection_or_float_calls": 0, "native_calls_by_adapter": 0,
        "full_workspace_numerical_reference_supplied": False}

