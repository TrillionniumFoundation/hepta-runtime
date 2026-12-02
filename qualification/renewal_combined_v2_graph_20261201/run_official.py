# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Official format-only or build-plus-two-controls; no original numeric input."""
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RELATIVE = HERE.relative_to(ROOT)
MAIN = str(RELATIVE / "src/main.rs")


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def main(mode, output):
    start, own_start = time.monotonic(), time.process_time()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    record = dict(schema="hepta.combined-v2.official-qualification.v1", mode=mode,
        source_commit=os.environ["EXPECTED_SOURCE"], complete=False, commands=[],
        public_owner_controls_requested=0, public_owner_controls_completed=0,
        original_inputs_opened=0, original_graph_calls=0, hidden_or_head_calls=0,
        DP_calls=0, old_controls_replayed=False, production_adoption=False)
    def save():
        (output / "QUALIFICATION.json").write_bytes(encoded(record))
    def command(name, argv, timeout):
        at = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        item = dict(name=name, argv=argv, timeout_seconds=timeout,
                    status="STARTED", direct_child_reaped=False)
        record["commands"].append(item)
        save()
        process = None
        try:
            with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
                process = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, env=dict(os.environ), start_new_session=True)
                item["pid"] = process.pid
                save()
                try:
                    returncode = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    item["timed_out"] = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    returncode = process.wait(timeout=5)
                item.update(returncode=returncode, direct_child_reaped=True)
                stdout.flush(); os.fsync(stdout.fileno())
                stderr.flush(); os.fsync(stderr.fileno())
            # Build processes are cooperative. This is an official-CI command
            # receipt, not qualification of arbitrary descendant cleanup.
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                item["process_group_observed_absent"] = True
            else:
                item["process_group_observed_absent"] = False
                raise RuntimeError("command process group remains; no next command")
            item["status"] = "RETURNED"
        except BaseException as error:
            item["error"] = dict(type=type(error).__name__, message=str(error))
            if process is not None and not item["direct_child_reaped"]:
                item["cleanup_unknown"] = True
            raise
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            item["waited_cpu_seconds_prefix"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            item["wall_seconds"] = time.monotonic() - at
            for suffix in ("stdout", "stderr"):
                path = output / (name + "." + suffix)
                if path.exists():
                    raw = path.read_bytes()
                    item[suffix] = pin(raw)
                    print(raw.decode(errors="replace"), end="", flush=True)
            save()
            print("COMBINED_V2_COMMAND " + json.dumps(item, sort_keys=True), flush=True)
        if item.get("returncode") != 0 or item.get("timed_out"):
            raise RuntimeError("required command failed: " + name)

    try:
        if mode not in ("format", "build"):
            raise ValueError("fixed official phase")
        plan = json.loads((HERE / "OFFICIAL_PLAN.json").read_bytes())
        build = json.loads((HERE / "BUILD_SOURCE_PINS.json").read_bytes())
        if plan["phase"] != ("FORMAT_ONLY" if mode == "format" else "BUILD_AND_TWO_PUBLIC_OWNER_CONTROLS"):
            raise ValueError("sealed official phase differs")
        if pin(Path(__file__).read_bytes()) != plan["runner"]:
            raise ValueError("official runner source pin")
        before = {}
        for path, expected in {**build["source_files"], **plan["qualifier_sources"]}.items():
            raw = (ROOT / path).read_bytes()
            if pin(raw) != expected:
                raise ValueError("complete source differs: " + path)
            before[path] = raw
        record["source_files_verified"] = len(before)
        command("checkout", ["git", "rev-parse", "HEAD"], 15)
        if (output / "checkout.stdout").read_text().strip() != record["source_commit"]:
            raise ValueError("exact official checkout")
        command("toolchain", ["rustup", "toolchain", "install", "1.95.0",
            "--profile", "minimal", "--component", "rustfmt"], 240)
        command("rustc", ["rustc", "+1.95.0", "--version", "--verbose"], 15)
        command("cargo", ["cargo", "+1.95.0", "--version"], 15)
        rustfmt = ["rustfmt", "+1.95.0", "--edition", "2021", "--config", "skip_children=true", MAIN]
        command("format", rustfmt + (["--check"] if mode == "build" else []), 60)
        command("diff", ["git", "diff", "--no-ext-diff"], 15)
        changed = [path for path in before if (ROOT / path).read_bytes() != before[path]]
        if changed != ([] if mode == "build" else ([MAIN] if MAIN in changed else [])):
            raise ValueError("format modified another source")
        record["formatted_changed_files"] = changed
        if mode == "format":
            raw = (ROOT / MAIN).read_bytes()
            record["formatted_main"] = pin(raw)
            record["compiler_calls"] = 0
            print("FORMATTED_MAIN_BASE64 " + base64.b64encode(raw).decode(), flush=True)
        else:
            command("build", ["cargo", "+1.95.0", "build", "--locked", "--release",
                "--manifest-path", str(RELATIVE / "Cargo.toml")], 900)
            native = HERE / "target/release/hepta-renewal-combined-v2-graph-probe"
            raw = native.read_bytes()
            if not raw.startswith(b"\x7fELF") or not 0 < len(raw) <= 32 << 20:
                raise ValueError("bounded real ELF")
            (output / "native").write_bytes(raw)
            (output / "native").chmod(0o755)
            command("description", [str(native), "--describe"], 10)
            description = json.loads((output / "description.stdout").read_bytes())
            if description != build["expected_description"]:
                raise ValueError("actual compiled source description")
            record["public_owner_controls_requested"] = 2
            record["public_owner_controls_completed"] = None
            save()
            command("two-public-owner-controls", [sys.executable, "-B", str(HERE / "test_owner.py"),
                str(output / "public_controls")], 45)
            controls = json.loads((output / "public_controls/RESULT.json").read_bytes())
            if (controls["complete"] is not True or controls["numerical_calls"] != 0
                    or controls["original_five_graphs_executed"] is not False
                    or [x["name"] for x in controls["controls"]] != ["normal_whole_cost", "timeout_descendant"]
                    or not all(x["passed"] is True for x in controls["controls"])):
                raise ValueError("both exact new owner controls required")
            record["public_owner_controls_completed"] = 2
            record["public_owner_control_results"] = controls
            manifest = dict(schema="hepta.combined-v2.qualified-build.v1",
                source_commit=record["source_commit"], native=pin(raw), description=description,
                source_files=build["source_files"], toolchain_record=pin((output / "rustc.stdout").read_bytes()),
                no_original_inputs=True, original_graph_calls=0)
            (output / "BUILD.json").write_bytes(encoded(manifest))
            record["native"] = pin(raw)
            record["build"] = pin((output / "BUILD.json").read_bytes())
        inventory = {}
        for path in sorted(before):
            raw = (ROOT / path).read_bytes()
            target = output / "source" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            inventory[path] = pin(raw)
        (output / "SOURCE_FILES.json").write_bytes(encoded(inventory))
        record["complete"] = True
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message=str(error))
        (output / "failure.traceback").write_text(traceback.format_exc())
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(driver_cpu_seconds=time.process_time()-own_start,
            all_waited_child_cpu_seconds_prefix=after.ru_utime+after.ru_stime-children_start.ru_utime-children_start.ru_stime,
            wall_seconds_before_final=time.monotonic()-start,
            cost_scope="After runner imports through artifact copying. Nested command/control CPU is included, not additive. Final receipt, print and uploader tail excluded.")
        # Never claim a complete tree CPU when a command cleanup is unknown.
        record["commands_cleanup_observed"] = all(c.get("direct_child_reaped") and c.get("process_group_observed_absent") for c in record["commands"])
        record["file_inventory"] = ({str(path.relative_to(output)):pin(path.read_bytes())
            for path in sorted(output.rglob("*")) if path.is_file() and path.name != "QUALIFICATION.json"}
            if record["commands_cleanup_observed"] else None)
        save()
        print("COMBINED_V2_QUALIFICATION " + json.dumps(record, sort_keys=True), flush=True)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], Path(sys.argv[2]).resolve()))
