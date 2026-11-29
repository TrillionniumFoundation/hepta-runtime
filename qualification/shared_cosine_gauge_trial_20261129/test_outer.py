"""Real owned-process controls with synthetic scripts only; no model or checkpoint input."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import outer


class OuterControls(unittest.TestCase):
    def execute(self, code, timeout):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root/"run.py").write_text(code)
        (root/"PROTOCOL.json").write_text("{}")
        p = dict(worker_source_reference="synthetic-control",single_thread_env=[],
            outer_process=dict(wall=timeout,cleanup_wall=3,address_space_bytes=1<<30,
                cpu_soft=5,cpu_hard=6,file_size_bytes=1<<20))
        args = argparse.Namespace(worker=root/"unused",worker_sha256="not-a-model",
            execution_source_commit="synthetic-control",output=root/"trial",
            external_summary=root/"external")
        with patch.object(outer,"HERE",root),patch.object(outer,"protocol",return_value=p),\
                patch.object(outer,"active",side_effect=lambda _:None),contextlib.redirect_stdout(io.StringIO()):
            result = outer.run(args)
        record = json.loads((root/"external/OUTER_RESULT.json").read_text())
        return root,result,record

    def test_exited_leader_pid_remains_owned_until_descendant_cleanup(self):
        script = (
            "import pathlib,subprocess,sys\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "pathlib.Path(__file__).with_name('grandchild.pid').write_text(str(p.pid))\n"
        )
        root,ok,record = self.execute(script,3)
        self.assertTrue(ok)
        self.assertTrue(record["leader_exit_observed_without_reaping"])
        self.assertTrue(record["waited"])
        self.assertEqual(record["returncode"],0)
        pid = int((root/"grandchild.pid").read_text())
        # A reparented zombie can persist briefly; a live sleeper must not survive.
        path = Path("/proc")/str(pid)/"stat"
        if path.exists():
            state = path.read_text().rsplit(")",1)[1].split()[0]
            self.assertIn(state,("Z","X"))
        self.assertGreater(record["waited_child_cpu_seconds"],0)
        self.assertTrue(record["leader_waited_rusage_recorded"])
        self.assertEqual(record["all_descendant_cpu_complete"],"UNVERIFIED")

    def test_timeout_stops_owned_group_and_retains_unknown_cost_scope(self):
        _,ok,record = self.execute("import time\ntime.sleep(30)\n",.15)
        self.assertFalse(ok)
        self.assertTrue(record["timeout"])
        self.assertTrue(record["kill_sent"])
        self.assertTrue(record["waited"])
        self.assertEqual(record["returncode"],-9)
        self.assertTrue(record["leader_waited_rusage_recorded"])
        self.assertEqual(record["all_descendant_cpu_complete"],"UNVERIFIED")
        self.assertFalse(record["automatic_retry"])


if __name__ == "__main__":
    unittest.main()
