# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent exact-rational cross-check; no training or model-quality claim."""

import hashlib
import json
import math
import pathlib
import struct
import sys
from fractions import Fraction


def digest(data):
	return hashlib.sha256(data).hexdigest()


def tensor(data, name):
	size = struct.unpack_from("<Q", data)[0]
	header = json.loads(data[8:8 + size])
	entry = header[name]
	assert entry["dtype"] == "F32"
	start, end = entry["data_offsets"]
	start += 8 + size
	end += 8 + size
	return list(struct.unpack(f"<{(end-start)//4}f", data[start:end])), (start, end)


def main():
	fixtures = pathlib.Path(sys.argv[1])
	receipts = json.loads(pathlib.Path(sys.argv[2]).read_text())
	manifest = json.loads((fixtures.parent / "fixture_manifest.json").read_text())
	for name, identity in manifest.items():
		data = (fixtures / name).read_bytes()
		assert len(data) == identity["bytes"] and digest(data) == identity["sha256"]
	parent = (fixtures / "parent_adapter.safetensors").read_bytes()
	before, extent = tensor(parent, "model.scorer.3.A")
	scalar, _ = tensor(parent, "model.scorer.3.B")
	assert len(before) == 768 and len(scalar) == 1
	b = Fraction.from_float(scalar[0])
	assert b
	basis_raw = (fixtures / "basis.bin").read_bytes()
	basis = [Fraction.from_float(x) for (x,) in struct.iter_unpack("<d", basis_raw)]
	assert len(basis) == 768 * 64
	results = []
	for name, radius in [("direct0", 0.002), ("direct1", 0.42)]:
		golden = (fixtures / f"{name}.safetensors").read_bytes()
		after, after_extent = tensor(golden, "model.scorer.3.A")
		assert after_extent == extent
		assert parent[:extent[0]] == golden[:extent[0]] and parent[extent[1]:] == golden[extent[1]:]
		alpha_bytes = (fixtures / f"{name}.bin").read_bytes()
		alpha = [Fraction.from_float(x) for (x,) in struct.iter_unpack("<d", alpha_bytes)]
		assert len(alpha) == 64
		receipt = next(x for x in receipts if x["coefficients_sha256"] == digest(alpha_bytes))
		assert receipt["candidate"]["model"] == digest(golden)
		parameter_squared = Fraction(0)
		error_squared = Fraction(0)
		requested_squared = Fraction(0)
		materialized = bytearray(parent)
		for row in range(768):
			delta = sum((basis[row * 64 + j] * alpha[j] for j in range(64)), Fraction(0))
			old = Fraction.from_float(before[row])
			difference = Fraction.from_float(after[row]) - old
			parameter_squared += difference * difference
			error = b * difference - delta
			error_squared += error * error
			requested_squared += delta * delta
			# Independently sum all products as exact rationals before F32 packing.
			materialized[extent[0] + 4 * row:extent[0] + 4 * row + 4] = struct.pack("<f", float(old + delta / b))
		assert bytes(materialized) == golden
		effective_squared = b * b * parameter_squared
		strict_admitted = effective_squared <= Fraction.from_float(radius) ** 2
		assert strict_admitted == (name == "direct0")
		assert effective_squared <= Fraction.from_float(receipt["budget"]["maximum_effective_delta_l2"]) ** 2
		assert error_squared <= Fraction.from_float(receipt["effective_error_squared_upper"])
		units = parameter_squared * (1 << 298)
		assert units.denominator == 1
		assert format(units.numerator, "x") == receipt["exact_parameter_squared_units_hex"]
		results.append({
			"fixture": name,
			"golden_sha256": digest(golden),
			"exact_rational_projection_reproduces_all_golden_bytes": True,
			"non_target_bytes_unchanged": True,
			"strict_original_radius": radius,
			"strict_original_radius_admitted_by_exact_rationals": strict_admitted,
			"effective_delta_l2_diagnostic": math.sqrt(float(effective_squared)),
			"requested_delta_l2_diagnostic": math.sqrt(float(requested_squared)),
			"effective_error_l2_diagnostic": math.sqrt(float(error_squared)),
			"exact_error_is_bounded_by_rust_outward_interval": True,
			"exact_parameter_square_matches_native_576_bit_units": True,
		})
	print(json.dumps({"arithmetic": "Python Fraction exact rational values of all input F64/F32 words", "results": results}, indent=2))


if __name__ == "__main__":
	main()
