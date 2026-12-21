"""One source-text edit pass. AST only; no target/reference/compiler import."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import os

OLD=Path('/workspace/scratch/601614ff46a5/hia_midagg_qualification_v2')
NEW=Path(__file__).resolve().parent
KEY='wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2'

def replace_once(text, old, new):
    assert text.count(old)==1, old[:120]
    return text.replace(old,new,1)

def publish(name,text):
    original=(OLD/'driver'/name).read_bytes()
    current=NEW/'driver'/name
    assert current.read_bytes()==original
    ast.parse(text,filename=str(current))
    current.write_text(text)
    os.chmod(current,0o600)
    diff=''.join(difflib.unified_diff(original.decode().splitlines(True),text.splitlines(True),
        fromfile='original_v1/driver/'+name,tofile='retained_elf_v2/driver/'+name))
    (NEW/'review'/(name+'.patch')).write_text(diff)

def main():
    name='qualify_midpoint_aggregate.py'
    s=(OLD/'driver'/name).read_text()
    s=replace_once(s,'from reference_meter import ReferenceMeter',
        'from reference_meter import ReferenceMeter\nfrom retained_build_binding import retain_once')
    s=s.replace('"external_helper_calls"','"direct_exported_helper_calls"')
    s=replace_once(s,'"source_text_calls": 0, "factory_intents": 0, "factory_returns": 0,',
        '"source_text_calls": 0, "retained_ELF_copy_intents": 0, "retained_ELF_copy_returns": 0,\n          "factory_intents": 0, "factory_returns": 0,')
    s=replace_once(s,'ENTRY_CAPS = {"assemble": 1, "verify": 3, "emit": 2, "compile": 1}',
        'ENTRY_CAPS = {"assemble": 0, "verify": 0, "emit": 0, "compile": 0}')
    a=s.index('def compiler_observer(p):');b=s.index('def qualify(p, ev):',a)
    s=s[:a]+s[b:]
    s=replace_once(s,'"targets": TARGETS, "external_helpers_called": 0}',
        '"targets": TARGETS, "direct_exported_helpers_called": 0,\n              "native_external_imports": ["abort", "memset"],\n              "native_memset_calls_instrumented": False}')
    s=replace_once(s,'sys.path[:0] = [p["source_root"], p["compiler_root"]]',
        'sys.path.insert(0, p["source_root"])  # retained compiler sources are never imported')
    s=replace_once(s,'    elf_sha = compile_once(p, ev)',
        '    need(COUNTS["retained_ELF_copy_intents"] == 0, "one exact retained ELF copy")\n'
        '    COUNTS["retained_ELF_copy_intents"] += 1\n'
        '    start_c, start_w = time.process_time_ns(), time.monotonic_ns()\n'
        '    elf_sha = retain_once(p, ev)\n'
        '    COUNTS["retained_ELF_copy_returns"] += 1\n'
        '    TIMES["retained_binding_cpu_ns"] = time.process_time_ns() - start_c\n'
        '    TIMES["retained_binding_wall_ns"] = time.monotonic_ns() - start_w')
    s=replace_once(s,'need(ev.event_rows == 169, "exact complete durable event axis")',
        'need(ev.event_rows == 167, "exact complete durable retained-ELF event axis")')
    s=replace_once(s,'compiler_implementation_sha256=p["compiler_implementation_sha256"])',
        'compiler_implementation_sha256=p["compiler_implementation_sha256"],\n'
        '                  native_external_imports=["abort", "memset"],\n'
        '                  native_memset_calls_instrumented=False,\n'
        '                  memset_calls_implied_by_complete_successful_source_paths=46)')
    s=s.replace('hepta.midpoint-aggregate.functional40.result.v1','hepta.midpoint-aggregate.functional40.result.v2')
    publish(name,s)

    name='closure_binding.py';s=(OLD/'driver'/name).read_text()
    s=replace_once(s,'wsp601614-hia-midpoint-cut-aggregate40-20261221-v1',KEY)
    s=replace_once(s,'    for name, module in sorted(sys.modules.items()):',
        '    for name, module in sorted(sys.modules.items()):\n'
        '        need(not (name == "hepta" or name.startswith("hepta.")),\n'
        '             "no compiler-package import in retained-ELF qualification")')
    publish(name,s)

    name='saved_frame_check.py';s=(OLD/'driver'/name).read_text()
    s=s.replace('"external_helper_calls"','"direct_exported_helper_calls"')
    s=replace_once(s,'("factory_intents", 1), ("factory_returns", 1),',
        '("retained_ELF_copy_intents", 1), ("retained_ELF_copy_returns", 1),\n'
        '                    ("factory_intents", 1), ("factory_returns", 1),')
    s=replace_once(s,'need(result["compiler_entries"] == {"assemble": 1, "verify": 3, "emit": 2, "compile": 1},\n'
        '         "one original compiler build closure")',
        'need(result["compiler_entries"] == result["compiler_entry_caps"] ==\n'
        '         {"assemble": 0, "verify": 0, "emit": 0, "compile": 0},\n'
        '         "no new compile, assembly, verification or emission")')
    s=replace_once(s,'"same compiled and called ELF")','"same retained and called ELF")')
    s=replace_once(s,'    commands = decode(raw_files["COMMAND_LOG.json"])',
        '    need(build["binary_inventory"]["unresolved_imports"] == ["abort", "memset"] and\n'
        '         result["native_external_imports"] == ["abort", "memset"] and\n'
        '         result["native_memset_calls_instrumented"] is False and\n'
        '         result["memset_calls_implied_by_complete_successful_source_paths"] == 46,\n'
        '         "explicit standard-libc helper scope, not a zero-helper claim")\n'
        '    reuse = decode(raw_files["REUSE_BUILD_BINDING.json"])\n'
        '    need(reuse["prior_key"] == p["prior_key"] and reuse["prior_passed"] is False and\n'
        '         reuse["prior_normal_pre_target_failure"] is True and\n'
        '         reuse["new_compiler_commands"] == 0 and\n'
        '         reuse["ELF_sha256"] == result["ELF_sha256"] ==\n'
        '             p["retained_actual_files"]["worker/midpoint_aggregate.so"]["sha256"] and\n'
        '         reuse["loaded_libc"]["sha256"] == p["runtime_libc_pin"]["sha256"],\n'
        '         "original failure, retained ELF and actually mapped libc identity")\n'
        '    for name in ("CORE_PROGRAM.json", "MACHINE_TEXT.bin", "MACHINE_OBJECT.o",\n'
        '                 "EMISSION_RECEIPT.json", "BUILD_RESULT.json", "COMMAND_LOG.json",\n'
        '                 "midpoint_aggregate.so"):\n'
        '        original_pin = p["retained_actual_files"]["worker/" + name]\n'
        '        need(len(raw_files[name]) == original_pin["bytes"] and\n'
        '             digest(raw_files[name]) == original_pin["sha256"],\n'
        '             "exact original build artifact copied, never rebuilt")\n'
        '    commands = decode(raw_files["COMMAND_LOG.json"])')
    s=replace_once(s,'"normal identity query and link completed")',
        '"retained original identity query and link; no new linker command")')
    s=replace_once(s,'    phases = ["all_inputs_checked", "before_one_assembly", "before_one_compile",\n'
        '              "build_complete", "before_factory", "factory_complete",',
        '    phases = ["all_inputs_checked", "retained_ELF_verified", "before_factory", "factory_complete",')
    s=s.replace('len(events) == 169','len(events) == 167').replace('list(range(169))','list(range(167))')
    s=s.replace('events[8 + 4 * i:12 + 4 * i]','events[6 + 4 * i:10 + 4 * i]')
    s=s.replace('"events": 169','"events": 167')
    s=s.replace('hepta.midpoint-aggregate.saved-bytes.v1','hepta.midpoint-aggregate.saved-bytes.v2')
    publish(name,s)

    name='launch_once.py';s=(OLD/'driver'/name).read_text()
    s=replace_once(s,'fixed40 build/functional qualification.','fixed40 retained-ELF functional qualification.')
    s=replace_once(s,'"original integer compiler99 closure"','"retained compiler99 provenance only; not imported or executed"')
    s=replace_once(s,'len(sample["members"])>2 or sample["observed_identity_count"]>3',
        'len(sample["members"])>1 or sample["observed_identity_count"]>1')
    s=replace_once(s,'"linker":"one version and one link; inherited per-process limits and parent-death guard"',
        '"linker":"zero new commands; one retained prior version/link record only"')
    s=s.replace('hepta.midpoint-aggregate.launch-result.v1','hepta.midpoint-aggregate.launch-result.v2')
    publish(name,s)
    pins=[]
    for f in sorted((NEW/'driver').glob('*.py')):
        b=f.read_bytes();ast.parse(b,filename=str(f));os.chmod(f,0o600)
        pins.append({'path':str(f),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()})
    (NEW/'review/SOURCE_DELTA_AST_PINS.json').write_text(json.dumps(pins,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'changed':4,'new_binding':1,'all_driver_AST_parsed':len(pins),
                      'target_reference_compiler_imports':0,'key':KEY},sort_keys=True))

if __name__=='__main__':main()
