"""Independent decoded-command audit; this never trains or selects a candidate."""
from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path

from wsp_scan_ablation import ROOT, OUT, dump
import numpy as np
from weightcode.common.identity import params_sha256
from weightcode.data import scan as S


def main():
    target = ROOT / "out/scan_gradients"
    record = json.loads((target / "training_manifest.json").read_text())
    built = S.build_condition_splits(ROOT / "out/scan/downloads/scan", "addprim_jump")
    final_commands = set(S.decode(built.sealed["x"]))
    assert len(final_commands) == 3568
    report = {
        "audit_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "timing_note": "Independent audit after training started; the original pre-training manifest is preserved unchanged",
        "plan_sha256": hashlib.sha256((OUT / "plan.json").read_bytes()).hexdigest(),
        "training_manifest_file_sha256": hashlib.sha256((target / "training_manifest.json").read_bytes()).hexdigest(),
        "final_holdout_unique_command_strings": len(final_commands), "arms": {},
    }
    for arm in ("evidence_only", "rule_augmented"):
        with np.load(target / (arm + "_fit.npz"), allow_pickle=False) as z:
            arrays = {name: z[name] for name in z.files}
        assert params_sha256(arrays) == record["training_data_sha256"][arm]
        commands = S.decode(arrays["x"])
        intersection = sorted(set(commands) & final_commands)
        grammar_x, grammar_y = S.encode(commands)
        assert np.array_equal(grammar_x, arrays["x"])
        assert np.array_equal(grammar_y, arrays["y"])
        assert not intersection
        report["arms"][arm] = {
            "train_rows": len(commands), "unique_train_command_strings": len(set(commands)),
            "final_holdout_string_intersection_n": len(intersection),
            "final_holdout_string_intersection": intersection,
            "all_training_labels_match_published_grammar": True,
            "arrays_sha256": params_sha256(arrays),
        }
    assert report["plan_sha256"] == record["plan_sha256"]
    dump(target / "split_string_audit.json", report)
    print(json.dumps(report, indent=2))
    program_path = ROOT / "out/scan/downloads/hf/records/sessions/s9be29c2c302e4daa/final/centroid_meanrow_floor.py"
    spec = importlib.util.spec_from_file_location("published_scan_program", program_path)
    program = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(program)
    grammar = program._commands()
    jump = [command for command in grammar if "jump" in command.split() and command != "jump"][::8]
    ordinary = [command for command in grammar if "jump" not in command.split()]
    replacements = []
    for command in jump:
        words = command.split()
        primitive = next(word for word in ("walk", "look", "run") if word not in words)
        replacements.append(" ".join(primitive if word == "jump" else word for word in words))
    final_new = set(S.decode(built.sealed["x"][:2568]))
    final_old = set(S.decode(built.sealed["x"][2568:]))
    probe_audit = {
        "kind": "published_program_probe_audit",
        "published_program_path": str(program_path.relative_to(ROOT)),
        "n_generated_jump_probes": len(jump), "n_generated_replacement_probes": len(replacements),
        "n_generated_old_probes": len(ordinary),
        "new_holdout_strings_in_jump_probes": len(final_new & set(jump)),
        "old_holdout_strings_in_old_probes": len(final_old & set(ordinary)),
        "old_holdout_strings_in_replacement_probes": len(final_old & set(replacements)),
        "n_explicit_old_labeled_rows": 64,
        "total_forward_input_rows": 64 + len(jump) + len(replacements) + len(ordinary),
        "warning": "Published grammar-generated unlabelled probes include held-out input strings. Test labels are not used; this is not an input-disjoint discovery protocol. The jump asymmetry diagnostics do not enter final scalar b; b depends on unlabelled old-grammar logits.",
    }
    dump(OUT / "published_program_probe_audit.json", probe_audit)
    print(json.dumps(probe_audit, indent=2))


if __name__ == "__main__":
    main()
