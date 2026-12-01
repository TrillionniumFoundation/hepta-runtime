#!/usr/bin/env python3
"""Execute the real restore assembly against independent ownership fixtures.

These controls include both failures observed on b027's unmodified restore and
the corresponding fixed behavior. They are not the full business qualification.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
OWN = ROOT / "authoring/runtime_read_fallback_v1"

HARNESS = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void run_restore(void *, void *);
#define Q(p,o) (*(uint64_t *)((unsigned char *)(p)+(o)))
static void *zero(size_t n) {void *p=calloc(1,n); if(!p)exit(80); return p;}
int main(int argc,char **argv) {
 if(argc!=3)return 81;
 const char *kind=argv[1],*change=argv[2];
 unsigned char *node=zero(4096),*engine=zero(32768),*descriptors=zero(105*64),*session=zero(4096),*context=zero(4096),*hub=zero(4096);
 int active=!strcmp(kind,"active"),absent=!strcmp(kind,"absent"),info=!strcmp(kind,"info");
 uint64_t mask=active?0x1fc00000000ULL:info?0xc00000000ULL:0x1400000000ULL;
 uint64_t work=active?0xfc00000000ULL:mask,oldwork=1536,oldout=512;
 Q(engine,8)=(uintptr_t)descriptors;Q(engine,400)=(uintptr_t)session;Q(session,224)=(uintptr_t)hub;Q(context,8)=(uintptr_t)hub;
 Q(engine,16128)=oldwork;Q(engine,16136)=oldout;
 Q(node,24)=1;Q(node,32)=17;Q(node,392)=(uintptr_t)engine;
 Q(node,1952)=active||absent?0:1;Q(node,2592)=active;Q(node,2600)=!absent;
 Q(node,3520)=active?(uintptr_t)context:0;Q(node,3528)=absent?0:work;Q(node,3536)=absent?0:mask;
 for(int i=0;i<7;i++) {
  unsigned char *live=descriptors+(98+i)*64,*saved=node+2624+i*64,*continuation=node+3072+i*64;
  Q(live,0)=Q(saved,0)=0x400000ULL+(98+i)*4096;
  if(mask&(1ULL<<(34+i))) {
   Q(saved,8)=0x1000000ULL+i*8192;Q(saved,16)=4096;Q(saved,24)=i+1;
   Q(saved,32)=0x2000000ULL+i*8192;Q(saved,40)=4096;Q(saved,48)=64;Q(saved,56)=64;
  }
  if(active&&(i==0||i==3||i==6)) {Q(continuation,0)=1;Q(continuation,8)=i==6?0:2;Q(continuation,16)=i+1;Q(continuation,48)=0xffffffdfULL;Q(saved,48)=0xffffffdfULL;Q(saved,56)=0;}
  if(!active&&i==0) {Q(continuation,16)=2;Q(continuation,24)=11;Q(continuation,32)=4527;Q(continuation,40)=25;Q(continuation,48)=64;Q(continuation,56)=64;}
 }
 unsigned char saved_desc[448],saved_cont[448];memcpy(saved_desc,node+2624,448);memcpy(saved_cont,node+3072,448);
 if(!strcmp(change,"active_range"))Q(node,2592)=2;
 else if(!strcmp(change,"present_range"))Q(node,2600)=2;
 else if(!strcmp(change,"missing_read"))Q(node,1952)=0;
 else if(!strcmp(change,"read_range"))Q(node,1952)=2;
 else if(!strcmp(change,"extract_overlap"))Q(node,480)=1;
 else if(!strcmp(change,"publication_overlap"))Q(node,1184)=1;
 else if(!strcmp(change,"health_overlap"))Q(node,2272)=1;
 else if(!strcmp(change,"inactive_context"))Q(node,3520)=(uintptr_t)context;
 else if(!strcmp(change,"missing_context"))Q(node,3520)=0;
 else if(!strcmp(change,"foreign_hub"))Q(context,8)=(uintptr_t)hub+8;
 else if(!strcmp(change,"shared_context"))Q(engine,504)=(uintptr_t)context;
 else if(!strcmp(change,"shared_work"))Q(engine,16128)|=1ULL<<34;
 else if(!strcmp(change,"shared_output"))Q(engine,16136)|=1ULL<<34;
 else if(!strcmp(change,"different_maps"))Q(node,3536)^=1ULL<<36;
 else if(!strcmp(change,"missing_selector"))Q(node,3528)=Q(node,3536)=1ULL<<36;
 else if(!strcmp(change,"unexpected_transport"))Q(node,3528)=Q(node,3536)=0x2400000000ULL;
 else if(!strcmp(change,"both_parameter_rows"))Q(node,3528)=Q(node,3536)=0x1c00000000ULL;
 else if(!strcmp(change,"shared_descriptor"))Q(descriptors+98*64,8)=1;
 else if(!strcmp(change,"shared_continuation"))Q(engine+512+98*64,0)=1;
 else if(!strcmp(change,"shared_wait"))Q(engine+512+98*64,8)=2;
 else if(!strcmp(change,"foreign_image"))Q(node+2624,0)^=8;
 else if(!strcmp(change,"unsettled_selection"))Q(node+3072,0)=1;
 else if(!strcmp(change,"unsettled_parameter"))Q(node+3072+2*64,8)=2;
 else if(!strcmp(change,"unsettled_unused_row"))Q(node+3072+6*64,0)=1;
 else if(!strcmp(change,"absent_active"))Q(node,2592)=1;
 else if(strcmp(change,"none"))return 82;
 run_restore(node,engine);
 if(absent) {
  if(Q(node,2600)||Q(engine,504)||Q(engine,16128)!=oldwork||Q(engine,16136)!=oldout)return 83;
 } else {
  if(Q(node,2600)||Q(node,3520)||Q(node,3528)||Q(node,3536))return 84;
  if(Q(engine,504)!=(active?(uintptr_t)context:0)||Q(engine,16128)!=(oldwork|work)||Q(engine,16136)!=(oldout|mask))return 85;
  if(memcmp(descriptors+98*64,saved_desc,448)||memcmp(engine+512+98*64,saved_cont,448))return 86;
 }
 puts("EXACT_RESTORE_AND_OWNERSHIP_PASS");return 0;
}
'''

WRAPPER = r'''
.global run_restore
run_restore:
    push r12
    push r15
    sub rsp,8
    mov r15,rsi
    call pump_ssh_restore
    add rsp,8
    pop r15
    pop r12
    ret
public_span_fail:
    mov edi,111
    mov eax,231
    syscall
.section .note.GNU-stack,"",@progbits
'''

REFUSALS = [
    ("active_range", "read"), ("present_range", "read"),
    ("missing_read", "read"), ("read_range", "read"),
    ("extract_overlap", "read"), ("publication_overlap", "read"), ("health_overlap", "read"),
    ("inactive_context", "read"), ("missing_context", "active"), ("foreign_hub", "active"),
    ("shared_context", "read"), ("shared_work", "read"), ("shared_output", "read"),
    ("different_maps", "read"), ("missing_selector", "read"),
    ("unexpected_transport", "read"), ("both_parameter_rows", "read"),
    ("shared_descriptor", "read"), ("shared_continuation", "read"), ("shared_wait", "read"),
    ("foreign_image", "read"), ("unsettled_selection", "read"),
    ("unsettled_parameter", "read"), ("unsettled_unused_row", "read"), ("absent_active", "absent"),
]


class RestoreControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise RuntimeError("actual Linux x86_64 assembly execution required; no platform skip")
        cls.owner = tempfile.TemporaryDirectory(prefix="read-fallback-native-controls-")
        cls.work = Path(cls.owner.name)
        spec = importlib.util.spec_from_file_location("read_fallback_source_author", OWN / "author.py")
        cls.author = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.author)
        delta_raw = cls.author.physical(OWN / "DELTA.json")
        if len(delta_raw) != cls.author.DELTA_BYTES or hashlib.sha256(delta_raw).hexdigest() != cls.author.DELTA_SHA256:
            raise ValueError("complete control recipe identity differs")
        cls.delta = json.loads(delta_raw)
        cls.fixed = cls.author.physical(ROOT / cls.author.SSH)
        row = cls.delta["products"][0]
        if cls.author.identity(cls.fixed) != row["output"]:
            raise ValueError("complete production restore source differs")
        original = cls.fixed.decode()
        for edit in reversed(row["edits"]):
            at = edit["offset"]
            if original[at:at + len(edit["after"])] != edit["after"]:
                raise ValueError("complete original restore inverse differs")
            original = original[:at] + edit["before"] + original[at + len(edit["after"]):]
        cls.original = original.encode()
        if cls.author.identity(cls.original) != row["input"]:
            raise ValueError("original restore Git blob differs")
        storage = cls.author.physical(ROOT / "scripts/runtime_mcp_task_storage.S").decode()
        engine = cls.author.physical(ROOT / "scripts/runtime_mcp_extra_engine.S").decode()
        declarations = "\n".join(line for line in storage.splitlines() if line.startswith(".equ PN_"))
        declarations += "\n" + "\n".join(line for line in engine.splitlines()
                                         if re.match(r"^\.equ RG_(WORK|OUTPUT)_HIGH,", line))
        macros = ".macro PM_SAVE" + storage.split(".macro PM_SAVE", 1)[1].split("/* Validate inherited", 1)[0]
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("C fixture compiler required; no native control skip")
        (cls.work / "fixture.c").write_text(HARNESS)
        cls.executables = {}
        for label, raw in (("original", cls.original), ("fixed", cls.fixed)):
            text = raw.decode()
            if text.count("\npump_ssh_restore:\n") != 1 or text.count("\npump_ssh_pending:\n") != 1:
                raise ValueError("complete production function boundary differs")
            function = "pump_ssh_restore:\n" + text.split("\npump_ssh_restore:\n", 1)[1].split("\npump_ssh_pending:\n", 1)[0]
            source = ".intel_syntax noprefix\n.section .text\n" + declarations + "\n.equ PSSH_MASK,0x1fc00000000\n" + macros + "\n" + function + WRAPPER
            path = cls.work / (label + ".S")
            path.write_text(source)
            executable = cls.work / label
            done = subprocess.run([compiler, "-O2", "-Wall", "-Wextra", "-o", str(executable),
                                   str(cls.work / "fixture.c"), str(path)], capture_output=True, check=False, timeout=30)
            if done.returncode:
                raise RuntimeError("actual restore fixture compilation failed: " + done.stderr.decode())
            cls.executables[label] = executable
        version = subprocess.run([compiler, "--version"], capture_output=True, check=True, timeout=10).stdout
        print(json.dumps({"control": "actual_original_and_fixed_restore_assembly", "compiler": compiler,
                          "compiler_version_sha256": hashlib.sha256(version).hexdigest(),
                          "original": cls.author.identity(cls.original), "fixed": cls.author.identity(cls.fixed),
                          "original_business_gate_executed": False}, sort_keys=True), flush=True)

    @classmethod
    def tearDownClass(cls):
        cls.owner.cleanup()

    def execute(self, label, kind, change, expected):
        done = subprocess.run([str(self.executables[label]), kind, change],
                              capture_output=True, check=False, timeout=5)
        self.assertEqual(done.returncode, expected, (label, kind, change, done.stdout, done.stderr))
        self.assertEqual(done.stderr, b"")
        self.assertEqual(done.stdout, b"EXACT_RESTORE_AND_OWNERSHIP_PASS\n" if expected == 0 else b"")

    def test_original_read_selection_regression(self):
        self.execute("original", "read", "none", 111)
        self.execute("fixed", "read", "none", 0)

    def test_original_info_selection_regression(self):
        self.execute("original", "info", "none", 111)
        self.execute("fixed", "info", "none", 0)

    def test_active_ssh_preserves_every_row_and_context(self):
        self.execute("original", "active", "none", 0)
        self.execute("fixed", "active", "none", 0)

    def test_absent_ssh_preserves_other_owner_maps(self):
        self.execute("original", "absent", "none", 0)
        self.execute("fixed", "absent", "none", 0)

    def test_complete_normal_forward_and_inverse(self):
        self.assertEqual(self.author.transform(self.original, self.delta["products"][0]), self.fixed)
        original = self.author.physical(OWN / "original_rebuild_all.py")
        self.assertEqual(self.author.transform(original, self.delta["products"][1]),
                         self.author.physical(ROOT / self.author.PIPELINE))

    def test_changed_preimage_is_refused(self):
        with self.assertRaises(ValueError):
            self.author.transform(self.original + b"\n", self.delta["products"][0])


def refusal(change, kind):
    def test(self):
        self.execute("fixed", kind, change, 111)
    return test


for _change, _kind in REFUSALS:
    setattr(RestoreControls, "test_refuses_" + _change, refusal(_change, _kind))


if __name__ == "__main__":
    unittest.main(verbosity=2)
