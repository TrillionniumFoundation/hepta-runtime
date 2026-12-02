# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare source-derived Rust cells with the unchanged original Fraction code."""
from fractions import Fraction
import hashlib
import importlib
import json
from pathlib import Path
import resource
import struct
import sys
import time

D = (1 << 53) - 98
VENDOR = {
    "policy_cell.py": (6894, "ff008d33b9395110abc0178096f11bd77cd723b15e1889db7a7cce2e85ba02fe"),
    "exact_dag_certificate.py": (9991, "defdc3ecd39c47121f5b258005bbe462ba1400b7b7dd94b9ea2c15dd3ff59458"),
}


def dyadic(value):
    if set(value) != {"coefficient_hex", "exponent2"} or type(value["exponent2"]) is not int:
        raise ValueError("exact serialized dyadic")
    coefficient = int(value["coefficient_hex"], 16)
    exponent = value["exponent2"]
    if coefficient.bit_length() > 8192 or abs(exponent) > 16384:
        raise ValueError("bounded serialized dyadic")
    return Fraction(coefficient) * (Fraction(2) ** exponent)


def rational(value):
    if set(value) != {"numerator", "denominator"} or value["denominator"] != D:
        raise ValueError("the original non-dyadic denominator must be retained")
    return dyadic(value["numerator"]) / D


def word(value):
    return struct.pack("<d", value).hex()


def main(fixture, output):
    started, cpu = time.monotonic(), time.process_time()
    report = dict(schema="hepta.native-fixed-b-cell.original-python-qualification.v1",
        complete=False, original_checkpoints=0, qualification_hidden_or_head_forwards=0,
        neural_derivatives=0, optimizer_calls=0, final_candidate_validated=False,
        owner_source_authenticated=False, production_eligible=False, python_work={})
    out = Path(output)
    out.mkdir()
    def budget():
        if time.monotonic() - started >= 30:
            raise TimeoutError("public Fraction comparison deadline")
    try:
        root = Path(__file__).resolve().parent
        vendor = root / "vendor"
        for name, (size, digest) in VENDOR.items():
            raw = (vendor / name).read_bytes()
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("original source pin differs: " + name)
        sys.path.insert(0, str(vendor))
        original = importlib.import_module("policy_cell")
        exact = importlib.import_module("exact_dag_certificate")
        if Path(original.__file__).resolve() != vendor / "policy_cell.py" or Path(exact.__file__).resolve() != vendor / "exact_dag_certificate.py":
            raise ValueError("actual original module origin")
        raw = Path(fixture).read_bytes()
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("manufactured fixture byte cap")
        data = json.loads(raw)
        if data["schema"] != "hepta-public-source-fixed-b-cell-reference-v1" or data["original_checkpoints"] != 0:
            raise ValueError("manufactured reference identity")
        report["fixture"] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        network = data["model"]["network"]
        q = [row + [bias] for row, bias in zip(network["w2"][:3], network["b2"][:3])]
        q_exact = [[Fraction.from_float(x) for x in row] for row in q]
        radius = sum((x*x for row in q_exact for x in row), Fraction(0)) / 4
        l1 = sum((abs(x) for row in q_exact for x in row), Fraction(0)) / 2
        assert dyadic(data["radius_squared"]) == radius
        assert dyadic(data["radius_l1_upper"]) == l1
        offset, worlds = 0, []
        for world_index, world in enumerate(data["worlds"]):
            budget()
            result = original.build_cell(world["graph"], world["hidden"], world["terminal_scores"],
                world["desired"], q, report["python_work"], budget)
            assert result["support"] == data["supports"][world_index]
            assert result["radius_squared"] == exact.pair(radius)
            assert result["radius_l1_upper"] == exact.pair(l1)
            enclosures = {}
            for index, expected in enumerate(result["identities"]):
                row = data["rows"][offset + index]
                assert row["world"] == world_index
                assert {k: row[k] for k in expected} == expected
                assert [word(x) for x in data["matrix"][offset + index]] == [word(x) for x in result["matrix"][index]]
                assert row["inner_upper_f64_le_hex"] == word(result["inner_rhs"][index])
                assert row["outer_lower_f64_le_hex"] == word(result["outer_rhs"][index])
                node, winner, rival = expected["node"], expected["winner"], expected["rival"]
                if node not in enclosures:
                    enclosures[node] = original.row_enclosures(q_exact, world["hidden"][node], l1,
                        report["python_work"], budget)
                anchors, errors = enclosures[node]
                fixed = [Fraction.from_float(x) for x in world["terminal_scores"][node]]
                scores = [fixed[0], *anchors, fixed[1], fixed[2]]
                eps = [Fraction(0), *errors, Fraction(0), Fraction(0)]
                center = scores[rival] - scores[winner]
                error = eps[winner] + eps[rival]
                strict = Fraction.from_float(1e-8) if winner > rival else 0
                assert rational(row["inner"]) == center + error + strict
                assert rational(row["outer"]) == center - error
                report["rational_rows_independently_checked"] = report.get("rational_rows_independently_checked", 0) + 1
            offset += len(result["matrix"])
            worlds.append(dict(nodes=len(world["graph"]["states"]), support=len(result["support"]),
                rows=len(result["matrix"]), exact_inner_and_outer=True, directed_f64_words_equal=True,
                coefficients_all147_words_equal=True))
        assert offset == len(data["rows"]) == len(data["matrix"])
        assert len(worlds) == 2 and any(row["winner"] == 5 for row in data["rows"]) and any(row["winner"] == 1 for row in data["rows"])
        for name in ("external_source_owner_authenticated", "original_numpy_parity_authenticated",
                     "floating_environment_attested", "solver_executed", "final_stored_candidate_or_argmax_checked",
                     "full_checkpoint_materialized", "global_q147_optimum_proved", "model_write_authority_granted",
                     "production_adoption_eligible"):
            assert data["identity"][name] is False
        report.update(complete=True, worlds=worlds, total_rows=offset,
            native_cell_identity=data["identity"], native_work=data["work"],
            native_refusal_work=data["refusal_work"],
            manufactured_source_graph_hidden_forwards=data["hidden_forwards"],
            manufactured_source_graph_head_forwards=data["head_forwards"],
            manufactured_source_graph_contexts=data["graph_contexts"],
            manufactured_exact_envelope_contexts=data["exact_envelope_contexts"],
            original_python_full_graph_validation_contexts=2,
            original_python_policy_DP_contexts=0)
    except BaseException as error:
        report["error"] = dict(type=type(error).__name__, message=str(error)[:500])
        raise
    finally:
        report["comparison_body_cpu_seconds"] = time.process_time() - cpu
        report["comparison_body_wall_seconds"] = time.monotonic() - started
        usage = resource.getrusage(resource.RUSAGE_SELF)
        report["whole_python_process_cpu_seconds"] = usage.ru_utime + usage.ru_stime
        encoded = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        with (out / "RESULT.json").open("xb") as stream:
            stream.write(encoded)
        print("CELL_ORIGINAL_FRACTION_QUALIFICATION " + json.dumps(report, sort_keys=True, allow_nan=False))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
