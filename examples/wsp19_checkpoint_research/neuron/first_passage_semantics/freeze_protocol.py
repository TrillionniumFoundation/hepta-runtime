"""Freeze the actual-generator semantic diagnostic before any matrix exponential."""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE_GZIP = "f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"
BASE_JSON = "608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def matrix_bytes(matrix):
    return struct.pack("<1089d", *(value for row in matrix for value in row))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path,
        default=HERE.parent / "fit53_historical/value_edit/inputs/fit_53_A.json.gz")
    args = parser.parse_args()
    compressed = args.checkpoint.read_bytes()
    raw = gzip.decompress(compressed)
    if sha(compressed) != BASE_GZIP or sha(raw) != BASE_JSON:
        raise ValueError("not the fixed original fit53 A checkpoint")
    model = json.loads(raw)
    coordinates = model["coordinates"]
    generators = model["core"]["generators"]
    if model["n_grid"] != 31 or len(coordinates) != 33 or sorted(map(int, generators)) != [-1, 0, 1]:
        raise ValueError("unexpected source generator dimensions or drive set")
    if sorted(set(float(row["dt"]) for row in model["core"]["tables"])) != [0.25, 0.5, 0.75, 1.5]:
        raise ValueError("unexpected stored horizon set")
    lower = [i for i, value in enumerate(coordinates) if value <= coordinates[8]]
    upper = [i for i, value in enumerate(coordinates) if value >= coordinates[24]]
    interior = [i for i in range(33) if i not in lower and i not in upper]
    if lower != list(range(9)) + [31] or upper != list(range(24, 31)) + [32] or interior != list(range(9, 24)):
        raise ValueError("source coordinate/state ordering differs")
    protocol = dict(
        schema="fit53-first-passage-reset-semantics-v1",
        created_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        registration="Local create-only protocol before any diagnostic propagation; not an external preregistration",
        scope="Actual stored fit53 A finite CTMC rates, fixed semantic diagnostics, no model repair or live service claim",
        input=dict(checkpoint_gzip_sha256=BASE_GZIP, checkpoint_decompressed_sha256=BASE_JSON,
            checkpoint_bytes=len(raw), schema=model["schema"], family=model["family"], fit=model["fit"],
            coordinates_sha256=sha(canonical(coordinates)), core_sha256=sha(canonical(model["core"])),
            raw_generator_sha256={drive: sha(matrix_bytes(generators[drive])) for drive in ("-1", "0", "1")},
            stored_tables_sha256=sha(canonical(model["core"]["tables"]))),
        source_sha256={name:sha((HERE / name).read_bytes()) for name in ("freeze_protocol.py", "run_semantics.py")},
        state_semantics=dict(states=33, storage_order="31 internal ascending nodes, then lower_ref at 31 and upper_ref at 32",
            lower_threshold_index=8, upper_threshold_index=24, initial_index=16, reset_index=16,
            lower_threshold_coordinate=coordinates[8], upper_threshold_coordinate=coordinates[24],
            initial_coordinate=coordinates[16], lower_set=lower, upper_set=upper, interior_set=interior,
            threshold_rule="Inclusive coordinate sets. Never classify upper by raw array index >=24.",
            initial_rule="Use the requested index16 unchanged; it is the midpoint of these diagnostic thresholds, not coordinate zero."),
        cases=dict(drives=[-1, 0, 1], horizons=[0.25, 0.5, 0.75, 1.0, 1.5], case_count=15,
            horizon_origin="Original stored dt values plus fixed horizon1; all cases retained, no output-based selection"),
        base_generator=dict(source="Read core.generators directly; do not invent or refit off-diagonal rates",
            closure="Keep every stored off-diagonal rate bitwise. Set each diagonal to minus the binary64 sum of off-diagonal rates. Report the change and raw-vs-closed propagation error.",
            no_clipping=True, original_renewal_reset="Original lower_ref/upper_ref recovery rows remain in the base diagnostic."),
        history_modes=["none", "lower_only_first_lower", "upper_only_first_upper", "both_first_lower", "both_first_upper"],
        original_queries=["endpoint lower/upper/interior", "ever lower/upper and overlap", "first lower/upper and survival",
            "upper hit then finish outside upper", "lower hit then finish outside lower", "any hit then finish interior",
            "same initial/current-index witnesses with different event history"],
        reset_diagnostic=dict(policy="On entry into either diagnostic target set, instantaneously reset physical state to index16",
            rates="Aggregate the actual base rates from each interior state into each target set; retain actual interior transition rates",
            retained_state="15 interior physical states times five event-history modes",
            forgotten_state="15 physical states only, with history marginalized; this does not define an identified past-event label",
            original_physical_claim=False, original_model_modified=False,
            self_event_rule="An event returning to the same physical/history state is not counted as an off-diagonal state transition",
            first_history="Preserve the first side and the ever-hit flags across every reset"),
        independent_checks=dict(
            primary="scipy.linalg.expm of base, first-absorption, history-augmented, reset-history and reset-physical generators",
            uniformization="Independent Poisson-weighted discrete Markov powers with lambda=1.01*max_exit_rate, sparse multiplication",
            poisson_tail=1e-13, maximum_poisson_terms=50000,
            backward_ode="DOP853 for killed-chain ever-hit, first-hit and survival equations; reset ever-hit uses opposite-side reinjection",
            ode_rtol=1e-11, ode_atol=1e-13, ode_max_step=0.01,
            reset_marginal="Compare retained-history physical marginal to Q_II+(q_L+q_U)e_center^T",
            first_reset_invariance="Before the first event, the reset and original diagnostics share the same first-side/survival law"),
        acceptance=dict(raw_generator_row_sum_max=1e-11, diagonal_closure_max=1e-10,
            generator_off_diagonal_min=0.0, generator_row_sum_max=2e-11,
            distribution_conservation_abs=2e-11, distribution_probability_abs=2e-11,
            method_max_abs_difference=2e-10, semantic_identity_max_abs=2e-11,
            raw_vs_closed_max_abs=2e-11, stored_table_max_abs=2e-10,
            assertion_policy="Abort and retain failure evidence when a bound fails. Do not alter horizons, rates, thresholds or numerical tolerances after results."),
        exclusions=["No new learned weights", "No interpretation as real Brownian paths or unknown environment validation",
            "No assertion that existing Hepta physical Reset implementation equals the added instant-reset graph",
            "No general claim that every Hepta representation omits event information",
            "No proof of new model ability, NDU optimization, production deployment or trading utility"],
        publication="Public aggregate probabilities, code, proof notes, identities and receipts only. Matrices and full state distributions remain private.")
    with (HERE / "PROTOCOL_FROZEN.json").open("x") as stream:
        stream.write(json.dumps(protocol, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(json.dumps(dict(protocol_sha256=sha((HERE / "PROTOCOL_FROZEN.json").read_bytes()),
        cases=15, lower_set=lower, upper_set=upper, initial_index=16), sort_keys=True))


if __name__ == "__main__":
    main()
