"""Source-only exact Bellman bridge ABI; no fixture or dataset evaluation.

The dataclasses describe a proposed interface. No capacity profile is admitted,
no native implementation is claimed by this file, and no F64 secant ABI changes.
"""
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

MAX_BUFFER = 1 << 20
GRAPH_HEADER_BYTES = 384
NUMBERS_HEADER_BYTES = 64
ROW_BYTES = 128
EDGE_BYTES = 96
OUTPUT_HEADER_BYTES = 256
COMMITMENT_COUNT = 8
MISSING = (1 << 64) - 1
TERMINAL_ACTIONS = frozenset((0, 4, 5))

class Mode(IntEnum):
    ORIGINAL_FRACTION = 1
    RAW_MASS_F64_POTENTIAL = 2

class Sign(IntEnum):
    ZERO = 0
    NEGATIVE = 1
    POSITIVE = 2

class FloorRelation(IntEnum):
    NONE = 0
    NONSTRICT = 1
    STRICT = 2

class CoreStatus(IntEnum):
    COMPLETE = 0
    HEADER_OR_PROFILE = 1
    LENGTH_OR_CAPACITY = 2
    EXPECTED_HEADER = 3
    INTEGER_CANONICAL_FORM = 4
    GRAPH_OR_ACTION = 5
    DENOMINATOR_WITNESS = 6
    MASS_OR_FEE = 7
    ARITHMETIC_CAPACITY = 8

@dataclass(frozen=True)
class Capacity:
    """Must be frozen from actual source/data bounds before native emission.

    atom_limbs applies to rational primary and floor atoms. In F64 mode primary
    atoms are always 8 bytes, while rational floor atoms still use atom_limbs.
    natural_limbs is zero in F64 mode. work_limbs includes carry/partial-sum
    proof, not merely the maximum normalized input Fraction bit length.
    """
    mode: Mode
    atom_limbs: int
    natural_limbs: int
    work_limbs: int
    numerator_bits: int
    denominator_bits: int
    max_degree: int
    max_rows: int
    max_edges: int
    max_primary_atoms: int
    max_floor_atoms: int
    max_naturals: int

    def validate_static(self) -> None:
        values = (self.atom_limbs, self.work_limbs, self.numerator_bits,
                  self.denominator_bits, self.max_degree, self.max_rows,
                  self.max_primary_atoms)
        if any(type(v) is not int or v <= 0 for v in values):
            raise ValueError("strictly positive frozen capacities")
        counts = (self.natural_limbs, self.max_edges, self.max_floor_atoms,
                  self.max_naturals)
        if any(type(v) is not int or v < 0 for v in counts):
            raise ValueError("nonnegative frozen capacities")
        if self.mode not in (Mode.ORIGINAL_FRACTION, Mode.RAW_MASS_F64_POTENTIAL):
            raise ValueError("separate explicit mathematical profile")
        if self.max_degree > 64:
            raise ValueError("original producer complete edge-row bound")
        if max(self.numerator_bits, self.denominator_bits) > 64*self.atom_limbs:
            raise ValueError("rational atom bits exceed storage")
        if self.mode == Mode.ORIGINAL_FRACTION:
            if self.natural_limbs == 0 or self.max_naturals == 0:
                raise ValueError("positive common-denominator witness capacity")
        elif self.natural_limbs != 0 or self.max_naturals != 0:
            raise ValueError("F64 mass profile has no denominator witness pool")
        # Proof bounds apply after the positive D identities have been checked.
        # Invalid positive products may overflow and must then be refused.
        if self.mode == Mode.ORIGINAL_FRACTION:
            terms = 2*self.max_degree + 1
            residual_bound = (64*self.natural_limbs + 2*self.numerator_bits
                              + (terms-1).bit_length())
            floor_bound = self.numerator_bits + self.denominator_bits + 1
        else:
            residual_bound = max(3173, 4196 + (3*self.max_degree-1).bit_length())
            floor_bound = max(2098+self.denominator_bits,
                              1074+self.numerator_bits) + 1
        if 64*self.work_limbs < max(residual_bound, floor_bound):
            raise ValueError("proved full signed expression exceeds workspace")
        # Each count limit is checked simultaneously, not as independent claims.
        if max(self.graph_bytes(self.max_rows, self.max_edges),
               self.numbers_bytes(self.max_primary_atoms, self.max_floor_atoms,
                                  self.max_naturals),
               self.output_bytes(self.max_rows)) > MAX_BUFFER:
            raise ValueError("all simultaneous maximum buffers must fit 1 MiB")

    def rational_atom_bytes(self) -> int:
        return 8 + 16*self.atom_limbs

    def primary_atom_bytes(self) -> int:
        return self.rational_atom_bytes() if self.mode == Mode.ORIGINAL_FRACTION else 8

    def graph_bytes(self, rows: int, edges: int) -> int:
        return GRAPH_HEADER_BYTES + ROW_BYTES*rows + EDGE_BYTES*edges

    def numbers_bytes(self, primary: int, floors: int, naturals: int) -> int:
        return (NUMBERS_HEADER_BYTES + primary*self.primary_atom_bytes()
                + floors*self.rational_atom_bytes()
                + naturals*8*self.natural_limbs)

    def output_row_bytes(self) -> int:
        # 64 bytes metadata plus two (sign, full work-limb magnitude) records.
        return 80 + 16*self.work_limbs

    def workspace_bytes(self) -> int:
        # Eight nonaliasing signed work slots, including complete scratch result.
        return 8*(8 + 8*self.work_limbs)

    def output_bytes(self, rows: int) -> int:
        return OUTPUT_HEADER_BYTES + rows*self.output_row_bytes() + self.workspace_bytes()

@dataclass(frozen=True)
class RationalAtom:
    numerator: int
    denominator: int

    def validate_bits(self, cap: Capacity) -> None:
        if type(self.numerator) is not int or type(self.denominator) is not int:
            raise ValueError("integer numerator and denominator")
        if self.denominator <= 0:
            raise ValueError("positive denominator")
        if abs(self.numerator).bit_length() > cap.numerator_bits:
            raise ValueError("numerator profile exceeded")
        if self.denominator.bit_length() > cap.denominator_bits:
            raise ValueError("denominator profile exceeded")
        # No gcd is claimed. The host must bind original canonical Fraction
        # serialization; a non-reduced pair still has an unambiguous exact value.

@dataclass(frozen=True)
class Edge:
    child_id: int
    child_tick: int
    mass_or_probability: int       # primary atom index
    child_value: int               # primary atom index
    fee: int                       # primary atom index
    value_cofactor: int = MISSING  # natural-pool index, mode A only
    fee_cofactor: int = MISSING

@dataclass(frozen=True)
class Row:
    state_id: int
    tick: int
    action: int
    legal_mask: int
    edge_begin: int
    edge_count: int
    self_value: int
    terminal_reward: int = MISSING
    floor: int = MISSING
    floor_relation: FloorRelation = FloorRelation.NONE
    common_denominator: int = MISSING
    self_cofactor: int = MISSING
    reward_cofactor: int = MISSING

@dataclass(frozen=True)
class HostBindings:
    """These are commitments, not native source authentication.

    Exact complete bytes and all real row identities must be verified by a
    separate typed host consumer; matching the expected header alone is not it.
    """
    model_and_actions: bytes
    law_and_producer: bytes
    state_order_and_masks: bytes
    potential_values: bytes
    protection_and_objective: bytes
    encoding_profile: bytes
    implementation_and_protocol: bytes
    input_manifest: bytes

    def ordered(self) -> Tuple[bytes, ...]:
        result = (self.model_and_actions, self.law_and_producer,
                  self.state_order_and_masks, self.potential_values,
                  self.protection_and_objective, self.encoding_profile,
                  self.implementation_and_protocol, self.input_manifest)
        if len(result) != COMMITMENT_COUNT or any(type(x) is not bytes or len(x) != 32 for x in result):
            raise ValueError("eight complete immutable commitments")
        return result

@dataclass(frozen=True)
class RowResult:
    state_id: int
    residual_numerator: int
    residual_denominator: int
    residual_semantics: str  # normalized residual, or positive-mass-scaled
    floor_cross_numerator: Optional[int]
    residual_nonnegative: bool
    floor_passed: bool
    # Local arithmetic does not authenticate a candidate or admit production.
    source_qualified: bool = False
    whole_dag_admitted: bool = False
    ndu_admitted: bool = False
    production_eligible: bool = False

def validate_row_envelope(row: Row, edges: Tuple[Edge, ...], global_n: int,
                          cap: Capacity) -> None:
    if not (0 <= row.state_id < global_n and 0 <= row.tick <= 6):
        raise ValueError("original state/clock range")
    if not (0 <= row.action < 6 and 0 < row.legal_mask < 64
            and row.legal_mask & (1 << row.action)):
        raise ValueError("fixed legal action")
    if row.edge_count != len(edges) or row.edge_count > cap.max_degree:
        raise ValueError("complete edge-row count")
    if row.action in TERMINAL_ACTIONS:
        if edges or row.terminal_reward == MISSING:
            raise ValueError("terminal reward and no continuation edges")
    elif not edges or row.terminal_reward != MISSING:
        raise ValueError("continuation requires complete edges, no terminal reward")
    for edge in edges:
        if not (row.state_id < edge.child_id < global_n
                and edge.child_tick == row.tick + 1):
            raise ValueError("strict original DAG and clock")
    if row.floor_relation == FloorRelation.NONE:
        if row.floor != MISSING:
            raise ValueError("unused floor sentinel")
    elif row.floor_relation not in (FloorRelation.NONSTRICT, FloorRelation.STRICT) or row.floor == MISSING:
        raise ValueError("predeclared floor relation")
