#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add an explicit owned-worker nine-case domain beside the full original twelve."""
import ast,hashlib,json
from pathlib import Path
ORIGINAL="authoring/ssh_master_lifecycle/qualify_owner.py"
PIN=dict(bytes=26042,sha256="37ddd9c28ee79c76f9de54235e6ee81dc1911717b52c6e22cfed0e3d576c631b")
EXCLUDED=("root-unknown-entry","root-mode-changed","deadline-plus-root-error")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(runtime):
    raw=(Path(runtime)/ORIGINAL).read_bytes();assert pin(raw)==PIN
    text=raw.decode();changes=[]
    def edit(before,after):
        nonlocal text
        n=text.count(before);assert n>0 and before!=after and after not in text,before
        text=text.replace(before,after);changes.append(dict(before=before,after=after,count=n))
    edit('"kill,wait4,nanosleep,clock_gettime,pidfd_open,rt_sigaction,rt_sigreturn,exit_group",',
         '"kill,wait4,nanosleep,clock_gettime,pidfd_open,rt_sigaction,rt_sigreturn,exit_group,"\n'
         '            "exit,rt_sigprocmask,eventfd2,futex,mmap,mprotect,munmap,timerfd_create,timerfd_settime,gettid",')
    edit('"-o", str(self.trace), str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,',
         '"-o", str(self.trace), str(executable), str(folder)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,')
    edit('    def send(self, wire):\n',
         '        identity_path = folder / "owned-identity.json"\n'
         '        while True:\n'
         '            assert time.monotonic() < until and self.process.poll() is None\n'
         '            try:\n'
         '                identity_raw = identity_path.read_bytes()\n'
         '            except FileNotFoundError:\n'
         '                identity_raw = b""\n'
         '            assert len(identity_raw) < 512\n'
         '            assert not identity_raw or (identity_raw[:1] == b"{" and b"\\n" not in identity_raw[:-1])\n'
         '            if identity_raw.endswith(b"\\n"):\n'
         '                break\n'
         '            time.sleep(.002)\n'
         '        self.worker_identity = json.loads(identity_raw)\n'
         '        assert self.worker_identity["pid"] == self.native["pid"]\n'
         '        assert self.worker_identity["main_tid"] == self.native["pid"]\n'
         '        assert self.worker_identity["worker_tid"] != self.native["pid"]\n\n'
         '    def send(self, wire):\n')
    edit('Path(f"/proc/{self.native[\'pid\']}/task/{self.native[\'pid\']}/children")',
         'Path(f"/proc/{self.native[\'pid\']}/task/{self.worker_identity[\'worker_tid\']}/children")')
    edit('    calls = [body for pid, body in records if pid == native]\n',
         '    physical_tid = capsule.worker_identity["worker_tid"]\n'
         '    calls = [body for pid, body in records if pid == physical_tid]\n')
    # FD numbers can be reused by the owned group timer after stderr closes.
    # Count every read in the actual pipe lease; retain exact byte equality.
    edit("    pipes = [re.match(r\"pipe2\\(\\[(\\d+), (\\d+)\\], O_CLOEXEC\\) = 0$\", body) for body in calls]\n    pipes = [match for match in pipes if match]\n    assert len(pipes) == 2\n    diagnostic_fd = int(pipes[0][1])\n    reads = [re.search(r\"= (\\d+)$\", body) for body in calls if body.startswith(f\"read({diagnostic_fd},\")]\n",
         "    pipes = [(i, re.match(r\"pipe2\\(\\[(\\d+), (\\d+)\\], O_CLOEXEC\\) = 0$\", body))\n             for i, body in enumerate(calls)]\n    pipes = [(i, match) for i, match in pipes if match]\n    assert len(pipes) == 2\n    diagnostic_open, diagnostic_pipe = pipes[0]\n    diagnostic_fd = int(diagnostic_pipe[1])\n    diagnostic_closes = [i for i, body in enumerate(calls)\n                         if i > diagnostic_open and body.startswith(f\"close({diagnostic_fd})\")]\n    assert diagnostic_closes, (diagnostic_fd, diagnostic_open)\n    diagnostic_close = diagnostic_closes[0]\n    assert calls[diagnostic_close] == f\"close({diagnostic_fd}) = 0\", calls[diagnostic_close]\n    diagnostic_calls = calls[diagnostic_open + 1:diagnostic_close]\n    reads = [re.search(r\"= (\\d+)$\", body) for body in diagnostic_calls\n             if body.startswith(f\"read({diagnostic_fd},\")]\n")
    edit('        diagnostic_read_bytes=count, root_removals=len(removals), actual_ssh_execs=1,',
         '        diagnostic_read_bytes=count, root_removals=len(removals), actual_ssh_execs=1,\n'
         '        diagnostic_fd=diagnostic_fd, diagnostic_open_index=diagnostic_open,\n'
         '        diagnostic_close_index=diagnostic_close, diagnostic_descriptor_lease_bound=True,')
    edit('    for index, name in enumerate(names):\n',
         '    for index, name in enumerate(names):\n'
         '        if name in ("root-unknown-entry", "root-mode-changed", "deadline-plus-root-error"):\n'
         '            continue\n')
    edit('report.update(status="NATIVE_MASTER_OWNER_PASS", native_master_lifecycle_qualified=True)',
         'report.update(status="NATIVE_MASTER_OWNER_PASS", native_master_lifecycle_qualified=False,\n'
         '        owned_worker_nine_cases_qualified=True, retained_root_error_custody_qualified=False,\n'
         '        original_twelve_case_domain_replaced=False, excluded_cases=list(\n'
         '        ("root-unknown-entry", "root-mode-changed", "deadline-plus-root-error")))')
    edit('"NATIVE_MASTER_OWNER_PASS"','"OWNED_MASTER_EFFECTS_NINE_CASES_PASS"')
    old='ssh.command([sys.executable, str(Path(__file__)), "--worker", str(spec_path)], "master-owner")'
    bootstrap=('import hashlib,sys;from pathlib import Path;p=Path(sys.argv[1]);'
        'raw=p.read_bytes();expected=sys.argv[2];assert hashlib.sha256(raw).hexdigest()==expected;'
        'sys.argv=[str(p),*sys.argv[3:]];'
        'exec(compile(raw,str(p),"exec",dont_inherit=True),'
        '{"__name__":"__main__","__file__":str(p),"GENERATED_PROGRAM_SHA256":expected})')
    new='ssh.command([sys.executable, "-I", "-B", "-c", '+repr(bootstrap)+', str(Path(__file__)), GENERATED_PROGRAM_SHA256, "--worker", str(spec_path)], "master-owner")'
    edit(old,new)
    inverse=text
    for change in reversed(changes):
        assert inverse.count(change["after"])==change["count"]
        inverse=inverse.replace(change["after"],change["before"])
    assert inverse.encode()==raw
    def loop(body):
        tree=ast.parse(body);worker=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="worker")
        return next(n for n in worker.body if isinstance(n,ast.For) and isinstance(n.target,ast.Tuple))
    original_loop=loop(raw);derived_loop=loop(text)
    assert len(derived_loop.body)==len(original_loop.body)+1
    assert isinstance(derived_loop.body[0],ast.If) and isinstance(derived_loop.body[0].body[0],ast.Continue)
    assert ast.dump(ast.Module(body=original_loop.body,type_ignores=[]),include_attributes=False)==ast.dump(
        ast.Module(body=derived_loop.body[1:],type_ignores=[]),include_attributes=False)
    output=text.encode()
    return output,dict(schema="hepta.runtime.master-owned-worker-case-source-relation.v1",
        original_path=ORIGINAL,original=PIN,derived=pin(output),changes=changes,
        full_original_source_inverse_exact=True,all_selected_original_case_bodies_and_finally_ast_exact=True,
        original_case_deadlines_unchanged=True,diagnostic_reads_bound_to_actual_pipe_lease=True,selected_cases=9,original_cases=12,excluded_cases=list(EXCLUDED),
        original_twelve_case_domain_replaced=False,retained_root_error_custody_qualified=False,
        fresh_worker_exec_uses_same_sha_admitted_immutable_source=True,actual_native_qualified=False)
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser()
    p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);raw,report=derive(a.runtime)
    (a.output/"qualify_effects_cases.py").write_bytes(raw)
    (a.output/"CASE_SOURCE_RELATION.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
