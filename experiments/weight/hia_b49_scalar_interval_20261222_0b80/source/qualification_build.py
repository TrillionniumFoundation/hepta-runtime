"""One assembly and one direct-machine link, using the pinned 52-file compiler."""
from pathlib import Path
import os
import stat
import sys
import time

from qualification_io import encode, need

TARGET = "hia_b49_scalar_interval_v1"
ENTRY_LIMITS = {"assemble": 1, "verify": 3, "emit": 2, "compile": 1}


def check_source_tree(compiler, pins, io):
    expected = {x["path"] for x in pins}
    pending, observed, directories = [compiler], set(), 0
    while pending:
        io.check()
        path = pending.pop()
        directories += 1
        need(directories <= 16 and stat.S_ISDIR(path.lstat().st_mode), "bounded ordinary compiler dirs")
        with os.scandir(path) as items:
            for item in items:
                need(len(observed) + len(pending) < 80, "bounded source-tree inventory")
                s = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(s.st_mode):
                    need(item.name != "__pycache__", "no stale bytecode source")
                    pending.append(Path(item.path))
                else:
                    need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and item.path in expected,
                         "only pinned ordinary compiler files")
                    observed.add(item.path)
    need(observed == expected and len(observed) == 52, "complete exact compiler source closure")


def build_once(protocol, io, counts, entries):
    compiler = Path(protocol["root"]) / "compiler"
    check_source_tree(compiler, protocol["compiler_sources"], io)
    need(not any(k == "hepta" or k.startswith("hepta.") for k in sys.modules),
         "no earlier compiler import")
    sys.path.insert(0, str(compiler))
    counts["compiler_import_intents"] += 1
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    counts["compiler_import_returns"] += 1
    mapping = {(str(compiler/"hepta"/filename), name): key for filename, name, key in (
        ("hia_agent_assembly.py", "assemble_program", "assemble"),
        ("hia_program.py", "verify_program", "verify"),
        ("hia_program_native.py", "emit_program_machine", "emit"),
        ("hia_program_native.py", "compile_program_machine", "compile"))}

    def observer(frame, event, arg):
        if event == "call":
            key = mapping.get((frame.f_code.co_filename, frame.f_code.co_name))
            if key is not None:
                entries[key] += 1
                need(entries[key] <= ENTRY_LIMITS[key], "compiler entry cap " + key)

    need(sys.getprofile() is None, "no inherited profiler")
    commands = []
    sys.setprofile(observer)
    try:
        io.event("before_assembly", source=protocol["generated_hia"])
        counts["assemble_intents"] += 1
        program = assemble_program(io.read(protocol["generated_hia"]))
        counts["assemble_returns"] += 1
        io.put("CORE_PROGRAM.json", program.canonical_bytes)
        io.event("before_emit")
        counts["emit_intents"] += 1
        image = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
        counts["emit_returns"] += 1
        need(list(image.exports) == [TARGET], "single selected foreign-buffer export")
        need(image.implementation_sha256 == protocol["compiler_implementation_sha256"],
             "fixed compiler implementation identity")
        io.put("MACHINE_TEXT.bin", image.text_bytes)
        io.put("MACHINE_OBJECT.o", image.object_bytes)
        io.put("EMIT.json", encode({"implementation_sha256": image.implementation_sha256,
            "core_sha256": image.core_sha256, "object_sha256": image.sha256,
            "exports": list(image.exports), "profile": image.profile, "target": image.target,
            "native_execution_qualified": False, "backend_refinement_proved": False}))
        io.event("before_link", linker=protocol["host"]["linker"])
        io.reserve_linkage()
        counts["compile_intents"] += 1
        before = time.monotonic()
        build = compile_program_machine(image, program=program, output=io.out/"interval.so",
            linker=protocol["host"]["linker"]["path"], timeout_seconds=20,
            parent_death_guard=True, command_log=commands)
        counts["compile_returns"] += 1
        need(time.monotonic()-before <= 20, "completed link deadline")
        artifact = io.finish_linkage("interval.so", {"bytes": build["artifact_bytes"],
                                                  "sha256": build["artifact_sha256"]})
        need(set(build["binary_inventory"]["unresolved_imports"]) <= {"abort"},
             "only checked-arithmetic abort import")
        need(build["exports"] == [TARGET] and entries == ENTRY_LIMITS,
             "exact compiler entries and exports")
        need(build["toolchain"]["path"] == protocol["host"]["linker"]["path"] and
             build["toolchain"]["sha256"] == protocol["host"]["linker"]["sha256"] and
             build["toolchain"]["mode"] == "gnu-ld", "fixed GNU linker identity")
        need(len(commands) == 2 and all(x["status"] == "completed" and x["returncode"] == 0
             and x.get("stdout_complete") is True and x.get("stderr_complete") is True
             for x in commands), "one version command and one complete link")
        io.put("BUILD.json", encode(build))
        return build, artifact
    finally:
        sys.setprofile(None)
        io.put("COMMANDS.json", encode(commands), terminal=True)
