#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the two fixed direct HIA example images with Rust and C++.

Linux x86-64 only. Rebuild the approved local wrapping-u8 example every time.
The C consumer times dependent external calls through identical function
pointers. It checks all 256 values before timing and checks each batch sum.
"""
from __future__ import annotations

import argparse
import base64
import csv
from hashlib import sha256
import itertools
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys

RUST = """// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed C-ABI wrapping byte addition.
#![no_std]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn transform(value: u8) -> u8 {
    value.wrapping_add(7)
}
"""
CPP = """#include <cstdint>
extern "C" std::uint8_t transform(std::uint8_t value) {
    return static_cast<std::uint8_t>(value + 7u);
}
"""
DRIVER = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <time.h>
#include <stdio.h>
#include <dlfcn.h>
#include <stdlib.h>

typedef uint8_t (*subject)(uint8_t);
static uint64_t now(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) abort();
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static __attribute__((noinline,noclone)) uint64_t run(subject f, uint32_t count) {
    uint8_t x=19;
    uint64_t sum=0;
    for (uint32_t i=0;i<count;i++) {
        x=f(x);
        sum += x;
    }
    if (x!=19 || sum != (uint64_t)(count/256)*32640) abort();
    return sum;
}
int main(int argc,char **argv) {
    if (argc<2) return 2;
    subject calls[4];
    const char *names[]={"canonical","planned","rust","cpp"};
    const char *paths[]={"./canonical.so","./planned.so","./rust.so","./cpp.so"};
    for (int i=0;i<4;i++) {
        void *handle=dlopen(paths[i],RTLD_NOW|RTLD_LOCAL);
        if (!handle) { fprintf(stderr,"%s\n",dlerror()); return 3;}
        calls[i]=(subject)dlsym(handle,"transform");
        if (!calls[i]) return 4;
        for(int j=0;j<256;j++) if(calls[i](j)!=(uint8_t)(j+7)) return 5;
        run(calls[i],65536);
    }
    uint32_t count=1u<<21;
    puts("round,position,subject,calls,ns,cpu_ns,checksum");
    for (int r=1;r<argc;r++) {
        if (!argv[r][0]||!argv[r][1]||!argv[r][2]||!argv[r][3]||argv[r][4]) return 6;
        for (int k=0;k<4;k++) {
            int i=argv[r][k]-'0';
            if(i<0||i>3) return 7;
            uint64_t cpu_start = now(CLOCK_THREAD_CPUTIME_ID);
            uint64_t start = now(CLOCK_MONOTONIC_RAW);
            uint64_t sum = run(calls[i], count);
            uint64_t stop = now(CLOCK_MONOTONIC_RAW);
            uint64_t cpu_stop = now(CLOCK_THREAD_CPUTIME_ID);
            printf("%d,%d,%s,%u,%llu,%llu,%llu\n", r, k, names[i], count,
                   (unsigned long long)(stop - start), (unsigned long long)(cpu_stop - cpu_start),
                   (unsigned long long)sum);
        }
    }
    return 0;
}
"""
LABELS = ("canonical", "planned", "rust", "cpp")


def image_from_calls(calls, ref):
    # The example images fit a single read page. Do not accept a partial read.
    matches = [row["response"]["result"] for row in calls
               if row["phase"] == "response" and row["tool"] == "hia_read"
               and row["arguments"]["artifact"] == ref]
    if (len(matches) != 1 or matches[0]["artifact"] != ref
            or matches[0]["next_cursor"] is not None or matches[0]["encoding"] != "base64"):
        raise ValueError("expected one complete binary read for the example image")
    image = base64.b64decode(matches[0]["content"], validate=True)
    if sha256(image).hexdigest() != ref["sha256"]:
        raise ValueError("readback differs from the evaluated example image")
    return image


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private directory")
    args = parser.parse_args(argv)
    root = args.hepta_root.resolve(strict=True)
    output = args.output.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or output.is_relative_to(root):
        parser.error("use Linux x86-64 and output outside the reviewed Hepta checkout")
    output.mkdir(mode=0o700)
    client = Path(__file__).resolve().with_name("hia_agent_plan.py")
    commands = []

    def execute(command, timeout=60):
        commands.append(command)
        return subprocess.run(command, cwd=output, check=True, timeout=timeout,
                              stdout=subprocess.PIPE, text=True).stdout

    # Use only the two products of this new local, fixed-input evaluation.
    execute([sys.executable, "-I", "-B", str(client), "--hepta-root", str(root),
             "--local-domain", "--example", "--evaluate", "--campaign-id", "plus7-benchmark",
             "--output", "hia"], timeout=180)
    report = json.loads((output / "hia/report.json").read_bytes())
    calls = [json.loads(line) for line in (output / "hia/calls.jsonl").read_bytes().splitlines()]
    comparison = report["comparison"]
    for role, label in (("baseline", "canonical"), ("candidate", "planned")):
        ref = comparison["evaluation"][role + "_artifact"]
        (output / (label + ".so")).write_bytes(image_from_calls(calls, ref))
    tools = {name: execute([name, "--version"]).splitlines()[0] for name in ("rustc", "g++", "gcc")}
    for name, text in (("rust.rs", RUST), ("cpp.cpp", CPP), ("bench.c", DRIVER)):
        (output / name).write_text(text)
    execute(["rustc", "--edition", "2021", "--crate-type=cdylib", "-C", "opt-level=3",
             "-C", "panic=abort", "-C", "target-cpu=native", "-o", "rust.so", "rust.rs"])
    execute(["g++", "-std=c++17", "-O3", "-march=native", "-fPIC", "-shared", "cpp.cpp", "-o", "cpp.so"])
    execute(["gcc", "-std=c11", "-O3", "-march=native", "-fno-lto", "bench.c", "-ldl", "-o", "bench"])
    orders = ["".join(order) for order in itertools.permutations("0123")]
    random.Random(223719).shuffle(orders)
    cpu = max(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    raw = execute(["./bench", *orders])
    (output / "samples.csv").write_text(raw)
    rows = list(csv.DictReader(raw.splitlines()))
    if len(rows) != 96:
        raise ValueError("incomplete timing observations")
    observations = {label: [] for label in LABELS}
    cpu_times = {label: [] for label in LABELS}
    for i, row in enumerate(rows):
        index, position = divmod(i, 4)
        label = LABELS[int(orders[index][position])]
        if (row["subject"] != label or int(row["round"]) != index + 1 or int(row["position"]) != position
                or int(row["calls"]) != 1 << 21 or int(row["checksum"]) != (1 << 13) * 32640):
            raise ValueError("timing sample lost its original order, count or checksum")
        if min(int(row["ns"]), int(row["cpu_ns"])) <= 0:
            raise ValueError("missing timing interval")
        observations[label].append(int(row["ns"]) / int(row["calls"]))
        cpu_times[label].append(int(row["cpu_ns"]) / int(row["calls"]))
    result = {"schema": "hepta.runtime.agent-plan-benchmark.v1", "cpu_affinity": cpu,
              "scope": "single host, dependent u8 + 7 calls including ABI and checksum, 24 balanced orders",
              "clock": "CLOCK_MONOTONIC_RAW", "cpu_clock": "CLOCK_THREAD_CPUTIME_ID",
              "cases_per_implementation": 256,
              "calls_per_batch": 1 << 21, "warmup_calls": 65536, "tools": tools,
              "commands": commands, "hepta_source_sha": report["source_check"]["hepta_source_sha"],
              "image_sha256": {k: sha256((output / (k + ".so")).read_bytes()).hexdigest() for k in LABELS},
              "median_ns_per_call": {k: statistics.median(v) for k, v in observations.items()},
              "median_thread_cpu_ns_per_call": {k: statistics.median(v) for k, v in cpu_times.items()},
              "general_speedup_proved": False, "net_optimization_benefit_proved": False}
    (output / "benchmark.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: value for key, value in result.items() if key.endswith("ns_per_call")}))


if __name__ == "__main__":
    main()
