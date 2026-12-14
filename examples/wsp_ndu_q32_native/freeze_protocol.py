"""Seal source and budgets only; no case generation, native load or compilation."""
import argparse
import ast
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from integrity import FILES, sha
import contract as c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE/"SOURCE_PROTOCOL.json")
    args = parser.parse_args()
    if args.out.parent.resolve(strict=True) != HERE:
        raise ValueError("source protocol must reside beside its source")
    if args.out.exists():
        raise FileExistsError("source protocol is create-only")
    sources = {}
    source_bytes = {}
    for name in FILES:
        path = HERE/name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
            raise ValueError("unbounded or non-regular source")
        raw = path.read_bytes()
        if name.endswith(".py") or name.endswith(".pseudo"):
            ast.parse(raw.decode("utf-8"), filename=name)
        sources[name] = sha(raw)
        source_bytes[name] = len(raw)
    for name, expected in c.SUPPORT_PINS.items():
        path = HERE.parent/name
        if path.is_symlink() or not path.is_file() or sha(path.read_bytes()) != expected:
            raise ValueError("shared support pin differs: " + name)
    protocol = {
        "schema": "wsp-ndu-q32-source-protocol-v1",
        "source_sha256": sources, "source_bytes": source_bytes,
        "support_sha256": c.SUPPORT_PINS, "compiler_commit": c.COMPILER_COMMIT,
        "integer_contract": c.HIA_CONSTANTS,
        "foreign_buffer_max_extent": c.FOREIGN_MAX_EXTENT,
        "qualification_cases": {"valid_native": 62, "invalid_native": 22,
            "alias_native": 2, "host_refusals": 8, "maximum_native_calls": 86},
        "synthetic_seed": 20261214,
        "input_contract": {
            "endian": "little", "signed_raw_width_bits": 64,
            "fraction_bits": 32, "events_min": 1, "events_max": 512,
            "discount_min": 0, "discount_max": c.SCALE,
            "input_header_bytes": 48, "event_bytes": 16,
            "input_exact_bytes": "48+16*n",
            "terminal_and_every_instant_within_bounds": True,
            "bounds_strictly_ordered": True, "reserved_word": 0,
            "output_exact_bytes": "24+8*n",
            "output_words": "n,projection_count,U[0],...,U[n]",
            "validation_before_any_output_write": True,
            "success_return": "24+8*n",
            "kernel_error_words": {k: v for k, v in c.HIA_CONSTANTS.items() if k.startswith("INVALID_")},
            "foreign_extent_error": c.ABI_EXTENT, "foreign_alias_error": c.ABI_ALIAS},

        "numeric_contract": {
            "product": "nearest ties-to-even of discount_raw*value_raw/2^32",
            "sum": "mathematical signed integer sum before clipping",
            "projection": "min(upper,max(lower,mathematical_sum))",
            "projection_count": "number of events whose mathematical sum changes under clipping",
            "reference": "Fraction floor/remainder oracle, independent of native limbs/wrap",
            "rounding_error_reference": "same stored inputs, same clipping, exact real product",
            "error_bound_physical_units": "at index k: (n-k)*2^-33; n<=512 gives <=2^-24"},
        "build_budget": {
            "attempts": 1, "shared_image_emissions": 1, "object_emissions": 0,
            "kernel_invocations": 0, "cpu_affinity_count": 1,
            "cpu_limit_seconds": 120, "address_space_limit_bytes": 1024**3,
            "cooperative_result_deadline_seconds": 120,
            "external_operator_wall_limit_required": True},
        "qualification_budget": {
            "attempts": 1, "native_call_intents": 86, "host_refusals": 8,
            "compiler_calls": 0, "cpu_affinity_count": 1,
            "cpu_limit_seconds": 30, "address_space_limit_bytes": 256*1024**2,
            "cooperative_result_deadline_seconds": 30,
            "external_operator_wall_limit_required": True},
        "ordering": [
            "review and publish source protocol before build",
            "one build produces create-only BUILD_BINDING before any native qualification",
            "review/bind exact BUILD_BINDING SHA before qualification",
            "one qualification attempt; preserve all partial outputs and failures; no automatic retry"],
        "counters_at_source_freeze": {"builds": 0, "native_calls": 0,
            "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
            "parameter_writes": 0, "reference_cases_executed": 0},
        "scope": "Q32 clipped deterministic path numeric kernel",
        "not_implemented": ["objective authentication", "event digest or sequence validation",
            "stochastic expectation", "Bellman optimizer", "fixed-law robust policy evaluation",
            "general NDU/FBSDE solver", "weight editor", "production integration"],
        "evidence": {
            "valid": "input/output bytes plus Fraction equality and each-index error bounds",
            "invalid": "fixed expected error plus unchanged entire output sentinel",
            "alias": "fixed ABI error plus unchanged entire live allocation",
            "failure": "create-only attempt plus append/fsync call intents, partial files, failure receipt",
            "unknown_dispatch": "read original identity only; no automatic resubmission"}
    }
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(protocol, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")
    print(json.dumps({"source_protocol_sha256": sha(args.out.read_bytes()),
        "source_count": len(sources), "builds": 0, "native_calls": 0,
        "reference_cases_executed": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
