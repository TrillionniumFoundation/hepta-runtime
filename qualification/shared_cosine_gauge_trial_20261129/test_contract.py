"""Selection, durability and real subprocess failure controls; no model input."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contract import replay, save, sha, strict_json
from process import execute


def metric(target=3., old=3., accuracy=.5):
    return dict(new=dict(n=2,nll=target,top1=.5),old=dict(n=2,nll=old,top1=accuracy),
                all=dict(n=4,nll=(target+old)/2,top1=(.5+accuracy)/2))


def fixture():
    parent=metric()
    rows=[]
    for i in range(4):
        rows.append(dict(index=i,metrics=parent if i==0 else metric(3.-i*.05),
            norm=i*.01,exact_radius_pass=True,retention_pass=True,quality_pass=i>=2,
            requested_scale=(0,.25,.5,1)[i],represented_scale=(0,.25,.5,1)[i],
            inward_corrections=0,candidate_sha256=str(i)*64))
    return dict(status="compiled",selected_sha256="3"*64,selection=dict(
        index=3,parent=parent,candidates=rows,dev_score_contexts=4,held_used_for_selection=False))


class ContractTests(unittest.TestCase):
    def test_retention_excludes_better_target_and_replays_actual_winner(self):
        arm=fixture()
        arm["selection"]["candidates"][3].update(metrics=metric(1.,3.2),
            retention_pass=False,quality_pass=False)
        arm["selection"]["index"]=2
        arm["selected_sha256"]="2"*64
        result=replay(arm,"2"*64,"0"*64)
        self.assertEqual(result["index"],2)
        self.assertFalse(result["all_candidate_logits_independently_recomputed"])

    def test_norm_then_index_break_equal_metric_ties(self):
        arm=fixture()
        for i in (1,2,3):
            arm["selection"]["candidates"][i].update(metrics=metric(2.8),quality_pass=True)
        arm["selection"]["candidates"][1]["norm"]=.03
        arm["selection"]["candidates"][2]["norm"]=.02
        arm["selection"]["candidates"][3]["norm"]=.02
        arm["selection"]["index"]=2
        arm["selected_sha256"]="2"*64
        self.assertEqual(replay(arm,"2"*64,"0"*64)["index"],2)

    def test_wrong_selected_bytes_and_nonfinite_metrics_refuse(self):
        arm=fixture()
        with self.assertRaises(ValueError):
            replay(arm,"9"*64,"0"*64)
        arm["selection"]["candidates"][2]["metrics"]["new"]["nll"]=float("nan")
        with self.assertRaises(ValueError):
            replay(arm,"3"*64,"0"*64)
        with self.assertRaises(ValueError):
            strict_json(b'{"a":1,"a":2}')

    def test_abstained_arm_is_only_original_keep(self):
        arm=fixture()
        arm.update(status="abstained",selected_sha256="0"*64)
        arm["selection"].update(index=0,candidates=arm["selection"]["candidates"][:1],
            dev_score_contexts=0,fallback_uses_original_parent_dev=True)
        self.assertTrue(replay(arm,"0"*64,"0"*64)["abstained"])
        arm["selected_sha256"]="3"*64
        with self.assertRaises(ValueError):
            replay(arm,"3"*64,"0"*64)

    def test_receipts_are_create_only_and_preserve_original(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"receipt.json"
            digest=save(path,dict(value=1))
            original=path.read_bytes()
            with self.assertRaises(FileExistsError):
                save(path,dict(value=2))
            self.assertEqual((sha(path.read_bytes()),path.read_bytes()),(digest,original))

    def test_spawn_failure_preserves_cost_and_forbids_second_attempt(self):
        limits=dict(cpu_soft=2,cpu_hard=3,wall=1,address_space_bytes=1<<30,file_size_bytes=32<<20)
        with tempfile.TemporaryDirectory() as d:
            first=execute(["/nonexistent/hepta-owned-control"],d,"owned",limits)
            raw=(Path(d)/"owned_PROCESS.json").read_bytes()
            self.assertFalse(first["completed"])
            self.assertTrue(first["incomplete_model_cost_prefix_unknown"])
            self.assertGreaterEqual(first["child_cpu_seconds"],0)
            second=execute([sys.executable,"-c","raise SystemExit(99)"],d,"owned",limits)
            self.assertEqual(second["failure_type"],"FileExistsError")
            self.assertEqual((Path(d)/"owned_PROCESS.json").read_bytes(),raw)

    def test_real_bounded_child_and_timeout_are_accounted(self):
        limits=dict(cpu_soft=2,cpu_hard=3,wall=1,address_space_bytes=1<<30,file_size_bytes=32<<20)
        with tempfile.TemporaryDirectory() as d:
            ok=execute([sys.executable,"-c","print('public control')"],d,"ok",limits)
            self.assertTrue(ok["completed"])
            limited=copy.deepcopy(limits);limited["wall"]=.05
            fail=execute([sys.executable,"-c","import time;time.sleep(5)"],d,"timeout",limited)
            self.assertTrue(fail["timeout"])
            self.assertFalse(fail["completed"])
            json.dumps(fail,allow_nan=False)


if __name__=="__main__":
    unittest.main()
