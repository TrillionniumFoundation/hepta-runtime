"""Generate the optional parent-overlap successor by exact reversible edits."""
from __future__ import annotations
import ast
import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent / "service-boundary-v4"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def main():
    original = (BASE / "parallel_reader.py").read_text()
    assert pin(original.encode())["git_blob"] == "cce015c2c8c5a3b6d0b2e7a686328ae019e83f78"
    addition = (ROOT / "overlap_addition.py.txt").read_text()
    edits = [
        ("class ForkChild:\n", addition + "class ForkChild:\n"),
        ("def execute_group(program, group, output, report, directory, deadline):\n",
         "def execute_group(program, group, output, report, directory, deadline, *, boundary_check=None, failure_started=None):\n"),
        ("        function, generated = program.compile_group(group, record.begin, record.end, record.call)\n",
         "        begin, end = record.begin, record.end\n"
         "        if boundary_check is not None:\n"
         "            require(group == \"serial_materialization\", \"child-exit check is parent-materialization-only\")\n"
         "            def begin(index):\n"
         "                boundary_check()\n"
         "                record.begin(index)\n"
         "            def end(index):\n"
         "                record.end(index)\n"
         "                boundary_check()\n"
         "        function, generated = program.compile_group(group, begin, end, record.call)\n"),
        ("        first = error\n        result[\"error\"] = {**failure(error), \"statement\": record.current}\n",
         "        first = error\n"
         "        if failure_started is not None:\n"
         "            failure_started(first)\n"
         "        result[\"error\"] = {**failure(error), \"statement\": record.current}\n"),
        ("            result.setdefault(\"additional_errors\", []).append(failure(error))\n"
         "            if first is None:\n"
         "                first = error\n"
         "        if first is None:\n",
         "            result.setdefault(\"additional_errors\", []).append(failure(error))\n"
         "            if first is None:\n"
         "                first = error\n"
         "                if failure_started is not None:\n"
         "                    failure_started(first)\n"
         "        if first is None:\n"),
        ("            if first is None:\n"
         "                first = error\n"
         "            directory.save(\"terminal-hold.json\", encoded({\"status\": \"HOLD\", \"first_terminal\": pin(raw),\n",
         "            if first is None:\n"
         "                first = error\n"
         "                if failure_started is not None:\n"
         "                    failure_started(first)\n"
         "            directory.save(\"terminal-hold.json\", encoded({\"status\": \"HOLD\", \"first_terminal\": pin(raw),\n"),
        ("def run_children(program, groups, output, report, directories, deadline, owner, outcome):\n",
         "def run_children(program, groups, output, report, directories, deadline, owner, outcome, *, during_readers=None):\n"),
        ("        while any(child.returncode is None for child in children.values()):\n",
         "        if during_readers is not None:\n"
         "            with reader_exit_during_materialization(owner, children) as child_checks:\n"
         "                during_readers(*child_checks)\n"
         "            remaining(deadline)\n"
         "        while any(child.returncode is None for child in children.values()):\n"),
        ("def run(program, output, report, evidence, deadline, owner_type, owner_raw, *, mode):\n",
         "def run(program, output, report, evidence, deadline, owner_type, owner_raw, *, mode, parent_overlap=False):\n"),
        ("    remaining(deadline)\n    require(type(program) is Program and mode in {\"serial\", \"parallel\"}, \"explicit fixed reader profile required\")\n",
         "    remaining(deadline)\n"
         "    require(type(parent_overlap) is bool and (not parent_overlap or mode == \"parallel\"),\n"
         "            \"parent overlap requires the explicit two-reader profile\")\n"
         "    require(type(program) is Program and mode in {\"serial\", \"parallel\"}, \"explicit fixed reader profile required\")\n"),
        ("    directories, owner, first, original_subreaper = {}, None, None, subreaper()\n",
         "    directories, owner, first, original_subreaper = {}, None, None, subreaper()\n"
         "    materialization_inputs = None\n"),
        ("            execute_group(program, \"serial_materialization\", output, report,\n"
         "                          directories[\"serial_materialization\"], deadline)\n"
         "            run_children(program, groups, output, report, directories, deadline, owner, outcome)\n",
         "            if parent_overlap:\n"
         "                outcome[\"parent_schedule\"] = \"after_reader_release_before_join\"\n"
         "                outcome[\"materialization_inputs\"] = {}\n"
         "                materialization_inputs = MaterializationInputs(\n"
         "                    output, report, deadline, outcome[\"materialization_inputs\"])\n"
         "                def materialize(child_exit_check, parent_failed):\n"
         "                    completed = False\n"
         "                    owner.events.append({\"kind\": \"parent_materialization_started\",\n"
         "                                         \"at_ns\": time.monotonic_ns()})\n"
         "                    try:\n"
         "                        materialization_inputs.verify()\n"
         "                        execute_group(program, \"serial_materialization\", output, report,\n"
         "                                      directories[\"serial_materialization\"], deadline,\n"
         "                                      boundary_check=child_exit_check, failure_started=parent_failed)\n"
         "                        materialization_inputs.verify()\n"
         "                        completed = True\n"
         "                    finally:\n"
         "                        owner.events.append({\"kind\": \"parent_materialization_finished\",\n"
         "                                             \"complete\": completed, \"at_ns\": time.monotonic_ns()})\n"
         "                run_children(program, groups, output, report, directories, deadline, owner, outcome,\n"
         "                             during_readers=materialize)\n"
         "                materialization_inputs.verify()\n"
         "            else:\n"
         "                execute_group(program, \"serial_materialization\", output, report,\n"
         "                              directories[\"serial_materialization\"], deadline)\n"
         "                run_children(program, groups, output, report, directories, deadline, owner, outcome)\n"),
        ("        # Preserve partial group streams and their original failures as well as\n",
         "        if materialization_inputs is not None:\n"
         "            try:\n"
         "                materialization_inputs.verify()\n"
         "                outcome[\"materialization_inputs\"][\"complete_after\"] = True\n"
         "            except BaseException as error:\n"
         "                note(error, \"overlapped_materialization_input_recheck\")\n"
         "            finally:\n"
         "                try:\n"
         "                    materialization_inputs.close()\n"
         "                except BaseException as error:\n"
         "                    note(error, \"overlapped_materialization_input_close\")\n"
         "        # Preserve partial group streams and their original failures as well as\n"),
    ]
    selected = original
    for before, after in edits:
        assert selected.count(before) == 1, before[:100]
        selected = selected.replace(before, after, 1)
    inverse = selected
    for before, after in reversed(edits):
        assert inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    assert inverse == original
    ast.parse(selected)
    (ROOT / "parallel_reader.py").write_text(selected)
    (ROOT / "candidate.patch").write_text("".join(difflib.unified_diff(
        original.splitlines(True), selected.splitlines(True), fromfile="V4/parallel_reader.py", tofile="candidate/parallel_reader.py")))
    report = {"schema": "runtime.original-readers.parent-overlap-source.v1", "status": "SOURCE_ONLY_NOT_RUN",
              "before": pin(original.encode()), "after": pin(selected.encode()),
              "edits": [{"before": before, "after": after} for before, after in edits],
              "whole_forward_inverse_equal": True,
              "statement_plan_unchanged": pin((ROOT / "plan.json").read_bytes()),
              "read_only_audit_unchanged": True, "owner_source_unchanged": pin((ROOT / "prepare.py").read_bytes()),
              "original52_tests_unchanged": pin((ROOT / "test_parallel_reader.py").read_bytes()),
              "default_parent_schedule_unchanged": True, "original900_qualified": False}
    (ROOT / "source-transformation.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"after": report["after"], "edits": len(edits), "plan_unchanged": report["statement_plan_unchanged"]}))


if __name__ == "__main__":
    main()
