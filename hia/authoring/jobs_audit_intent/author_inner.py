"""Produce the two D role sources without replacing any original physical role tools."""
import argparse
import ast
import hashlib
import json
import subprocess
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--hepta", type=Path, required=True)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
source = args.hepta.resolve(strict=True)
profile = json.loads((here / "PROFILE.json").read_bytes())
if profile.get("schema") != "hepta.runtime.jobs-audit-intent-candidate.v1":
    raise ValueError("unexpected intent candidate schema")

def checked(path, expected):
    raw = path.read_bytes()
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if actual != expected:
        raise ValueError(f"candidate input identity differs: {path}")

git = ["git", "--no-replace-objects", "-C", str(source)]
for obj, kind in ((profile["hepta_commit"], "HEAD"), (profile["hepta_tree"], "HEAD^{tree}")):
    if subprocess.check_output([*git, "rev-parse", kind], text=True).strip() != obj:
        raise ValueError(f"requires the exact Hepta release authority: {kind}")
for name, expected in profile["hepta_original"].items():
    checked(source / name, expected)
for name, expected in profile["local_inner"].items():
    checked(here / name, expected)
sys.path.insert(0, str(source))
from tools import generate_hia_mcp_job_bridge as author
from tools.generate_hia_mcp_job_bridge_common import C
from hepta.hia_agent_assembly import assemble_program, render_assembly

def once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new, 1)

def source_literal(path):
    text = path.read_text()
    assignment = next(item for item in ast.parse(text).body
                      if isinstance(item, ast.Assign) and any(isinstance(target, ast.Name)
                      and target.id == "SOURCE" for target in item.targets))
    expression = ast.get_source_segment(text, assignment.value)
    assert expression is not None
    return text, expression, ast.literal_eval(assignment.value)

base = C["STREAM"]
fields = {name: base + offset for name, offset in (
    ("MAGIC", 0), ("DEV", 8), ("INO", 16), ("OFFSET", 24), ("CREATED", 32),
    ("PID", 40), ("TIME", 48), ("LENGTH", 56), ("DIGEST", 64), ("FD", 128),
    ("DONE", 136), ("SIZE", 144), ("CURSOR", 152), ("SCAN", 160), ("LINE", 168),
    ("MATCH", 176), ("FOUND", 184), ("ACTIVE", 192), ("PATH", 256), ("TEMP", 512), ("STAT", 768),
    ("READ", 1024), ("ACTIVE_PATH", 5120), ("ACTIVE_STAT", 5376))}
constants = {"J_" + name: value for name, value in fields.items()}
constants.update(J_BYTES=128, J_VERSION=int.from_bytes(b"HIAAI001", "little"))
out = args.output.absolute()
out.mkdir(mode=0o700)

def audition(path):
    original, expr, role = source_literal(path)
    role = once(role, "        put(w, 1624, 0)", "        put(w, J_FD, 0)\n        put(w, 1624, 0)")
    role = once(role, "        put(w, 1648, line(w))",
                "        put(w, J_TIME, get(w, 9216) * 1000 + get(w, 9224) // 1000000)\n        put(w, 1648, line(w))")
    role = once(role, """        if size == 0:
            return first_audit_write(o, w)
        if failed(size):
            return audit_failure(o, w)
        put(w, 1640, size - 1)
        return read_audit_tail(o, w)""", """        if failed(size):
            return audit_failure(o, w)
        return journal_guard(o, w, size)""")
    role = once(role, """    if phase == 11:
        if failed(result):
            return audit_failure(o, w)
        return call(o, w, 12,""", """    if phase == 11:
        if failed(result):
            return audit_failure(o, w)
        if get(w, 1616) == 0 and get(w, J_ACTIVE) != 0:
            return journal_active_stat(o, w, 57)
        return call(o, w, 12,""")
    role = once(role, """    if phase == 19:
        if failed(result):
            return audit_failure(o, w)
        return enter(w, get(w, 1600), get(w, 1608))""", """    if phase == 19:
        if failed(result):
            return audit_failure(o, w)
        if get(w, 1616) == 0:
            return audit_clock(o, w, 60)
        return enter(w, get(w, 1600), get(w, 1608))""")
    role = once(role, """    if phase == 26:
        return audit_error(w)
    return audit_failure(o, w)""", """    if phase == 26:
        return audit_error(w)
    if phase == 39:
        if failed(result):
            return audit_failure(o, w)
        return audit_clock(o, w, 49)
    if phase >= 31 and phase <= 60:
        return journal_step(o, w, phase, result)
    return audit_failure(o, w)""")
    role = once(role, "def audit_failure(o:mutbuf, w:mutbuf) -> u32:\n",
                "def audit_failure(o:mutbuf, w:mutbuf) -> u32:\n    if get(w, J_FD) != 0:\n        return journal_close(o, w, 50)\n")
    role = once(role, "    at = decimal(w, at, get(w, 9216) * 1000 + get(w, 9224) // 1000000)",
                "    at = decimal(w, at, get(w, J_TIME))")
    role += """
def audit_has_time(w:mutbuf, result:u64) -> bool:
    seconds = get(w, 9216)
    nanos = get(w, 9224)
    if result != 0 or seconds > 18446744072 or nanos >= 1000000000:
        return False
    started = seconds * 1000000000
    now = started + nanos
    return now >= started and now < get(w, 48)
"""
    # Authored HIA reflects Python-shaped syntax but inline comments are not HIA.
    role += "\n".join(line for line in (here / "journal.pseudo").read_text().splitlines()
                      if not line.lstrip().startswith("#")) + "\n"
    original = once(original, expr, repr(role))
    original = once(original, "def source():", "TEXT.update(journal_prefix='.hia-intent-', journal_temp='.hia-intent.tmp-', journal_active='.hia-intent.active')\n\ndef source():")
    return once(original, "authored(SOURCE,text=TEXT)", f"authored(SOURCE,text=TEXT,extra={constants!r})")

def registry(path):
    original, expr, role = source_literal(path)
    role = once(role, "        if fresh(w) == 0:", "        put(w, J_CURSOR, get(w, 64))\n        if fresh(w, get(w, 32)) == 0:")
    role = once(role, "    if phase == 71:", """    if phase == 73:
        put(w, 64, get(w, J_CURSOR))
        put(w, 1512, get(w, J_CREATED))
        if fresh(w, get(w, J_PID)) == 0:
            return 0
        return enter(w, 8, 44)
    if phase == 71:""")
    role = once(role, "def fresh(w:mutbuf) -> u64:", "def fresh(w:mutbuf, pid:u64) -> u64:")
    role = once(role, "    at = hex_integer(w, at + 1, get(w, 32))", "    at = hex_integer(w, at + 1, pid)")
    original = once(original, expr, repr(role))
    return once(original, "extra={", "extra={**" + repr({n:constants[n] for n in ("J_CURSOR", "J_CREATED", "J_PID")}) + ",")

audit_base = here / "timed_audit_base.py"
roles = {"audit": audition(audit_base), "registry": registry(source / "tools/generate_hia_mcp_job_bridge_registry.py")}
summary = {}
for role, generator in roles.items():
    generator_path = out / f"generate_hia_mcp_job_bridge_{role}.py"
    generator_path.write_text(generator)
    namespace = {"__name__": f"round26_{role}"}
    exec(compile(generator, str(generator_path), "exec"), namespace)
    doc = author.document(namespace["source"](), f"mcp_job_bridge_{role}")
    raw = render_assembly(doc).encode()
    assert assemble_program(raw).as_dict() == doc
    role_path = out / f"mcp_job_bridge_{role}.hepta"
    role_path.write_bytes(raw)
    for path in (generator_path, role_path):
        checked(path, profile["hepta_output"][path.name])
    summary[role] = {"path": str(role_path), "source_sha256": hashlib.sha256(raw).hexdigest(),
                     "generator_sha256": hashlib.sha256(generator_path.read_bytes()).hexdigest()}
(out / "RESULT.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
print(json.dumps(summary, sort_keys=True))
