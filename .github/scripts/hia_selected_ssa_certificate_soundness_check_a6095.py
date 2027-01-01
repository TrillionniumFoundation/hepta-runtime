"""One fixed hosted Lean check of the generic SSA certificate theorem candidate.

This audit transport leaves all seven product model files and their verifier
unchanged. It invokes the reviewed preparation module only to emit inputs.
Every Lean result remains separate from the historical product qualification.
The hosted interpreter is observed here; it is not the relocated environment.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time

POLICY_ENABLED = True
BINDINGS = json.loads(r'''{
  "schema": "hia.audit.selected-ssa-certificate-soundness-hosted.v1",
  "carrier": {
    "repository": "TrillionniumFoundation/hepta-runtime",
    "parent": "afa46b43a4c305079911666f87dbf8f8729a525f",
    "parent_tree": "2e0847051b89ea662940f0f2d631af7d5e7f952f",
    "parent_files": 9594,
    "parent_bytes": 402403112,
    "ref": "refs/heads/audit/hia-selected-ssa-certificate-soundness-a6095",
    "event": "push",
    "attempt": 1
  },
  "source": {
    "repository": "TrillionniumFoundation/Hepta",
    "commit": "b9adf40dd7974132e9b8bc54d17063eb988a7bca",
    "tree": "7bfebe94a9d197af4c0a9737199e89c90a37cff1",
    "parent": "e3675e4e1ccec0ae3f62fc48c29591ec7affe21a",
    "parent_tree": "0b00482636876fd128f6d140b82819d03cf25c36",
    "files": 3402,
    "bytes": 92423123,
    "base_commit": "2f338f92064e5b67f2d3b77f15ab4469ab4a67b1",
    "base_tree": "9c9c34ea948af14fa1ab79b5ea017403cf28fae8",
    "base_files": 3394,
    "base_bytes": 92332666,
    "base_map": {
      "bytes": 937917,
      "sha256": "a9f81917260c9b961f354fd2a61ee686f039b2c127dcf6bdf6b69d71ba7c64a3",
      "git_blob": "1f2588fae7193a8cf7a04144b11416c6cbbd435a"
    },
    "candidate_files": [
      {
        "path": "docs/audit/components/selected_ssa_reflection_v1/HiaSelectedSsaReflection.lean",
        "mode": "100644",
        "bytes": 10082,
        "sha256": "715dc98923b712cd4c7f4c9967532aa4212859186dd2982c168b3bf47606b6b9",
        "git_blob": "e4fd1a4db19c3c261107a0d60c558a1b48383c0a"
      },
      {
        "path": "docs/audit/components/selected_ssa_reflection_v1/prepare.py",
        "mode": "100644",
        "bytes": 20091,
        "sha256": "4c67751cafd8f07989122c6c2c20351a66f964f49e9645ddf6329bb09b5599ab",
        "git_blob": "2d6d38e34f4305e09f31649968e34adb339459f4"
      },
      {
        "path": "docs/audit/components/selected_ssa_reflection_v1/plan.json",
        "mode": "100644",
        "bytes": 666,
        "sha256": "088b3b59860d05a25478078ced8921c267f94be609640ae689d1a8e12b7b5aaf",
        "git_blob": "0f5f6d7ce0d93a56c9a9a4223f7e72f3ca2708fd"
      },
      {
        "path": "docs/audit/components/selected_ssa_reflection_v1/README.md",
        "mode": "100644",
        "bytes": 9513,
        "sha256": "808d8b00aa4866977f35e7029bc9dd49c4f3bef4ae08b68afe9ec2b9164e9749",
        "git_blob": "dd04e11e2b01ba838179e265ccdcf11a5cad504b"
      },
      {
        "path": "docs/audit/components/selected_ssa_certificate_soundness_v1/HiaSsaCertificateSoundness.lean",
        "mode": "100644",
        "bytes": 18366,
        "sha256": "12a28d9e33997b38c0b5c61693645ca792c14791cb767e7b5a5eea008c32f988",
        "git_blob": "b5fadb6c34cca2a37515c5195b3c6eea413420ac"
      },
      {
        "path": "docs/audit/components/selected_ssa_certificate_soundness_v1/prepare.py",
        "mode": "100644",
        "bytes": 19130,
        "sha256": "dfe979cd0e83536bcf6f2f84c6f7d3a000a3ecd87c69ad4661ceed68860e2e22",
        "git_blob": "753072dba348cf5f2c91df38a800f1a568ec6981"
      },
      {
        "path": "docs/audit/components/selected_ssa_certificate_soundness_v1/plan.json",
        "mode": "100644",
        "bytes": 2082,
        "sha256": "7d08ac50d46f3b668714697d5eae411a6090b9250ac1f370e3181cdbb73d671a",
        "git_blob": "448b6a356762da99dc6a55c5a8206c503e2f1462"
      },
      {
        "path": "docs/audit/components/selected_ssa_certificate_soundness_v1/README.md",
        "mode": "100644",
        "bytes": 10527,
        "sha256": "bd057ffa896995c8e667228c1e08374d7bd2683285490bad01635708dbfbee9c",
        "git_blob": "f5c10e5c9b5a8ebe90c7f4e265a2239bc531f4db"
      }
    ]
  },
  "paths": {
    "method": ".github/scripts/hia_selected_ssa_certificate_soundness_check_a6095.py",
    "plan": "docs/audit/components/selected_ssa_certificate_soundness_v1/check-plan.json",
    "map": "docs/audit/components/selected_ssa_certificate_soundness_v1/hepta-base-map.json",
    "workflow": ".github/workflows/hia-selected-ssa-certificate-soundness-a6095.yml",
    "component": "docs/audit/components/selected_ssa_certificate_soundness_v1",
    "legacy_component": "docs/audit/components/selected_ssa_reflection_v1"
  },
  "preparation_active_plan": {
    "bytes": 2081,
    "sha256": "ad1dea1be92b8bff4bf3b50fe9f652ea12d5724fbb6f1cf2b443a6157c04f295",
    "git_blob": "3e929c0c965c208eee820801748a4848389838bb"
  },
  "toolchain": {
    "tool": "Lean",
    "version": "4.19.0",
    "url": "https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst",
    "archive_sha256": "6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe",
    "publisher_digest_available": false,
    "installed_profile": "Lean proof checker, shared runtime, and listed transitive .olean imports",
    "lean_binary_sha256": "92c3d35b5bfaa5e0fea413a775d504cf46cd95e1345df61c2274f76779e7e023",
    "proof_dependencies_file": "proof-dependencies.txt"
  },
  "dependencies": {
    "olean_files": 777,
    "required_shared_libraries": [
      "lib/lean/libInit_shared.so",
      "lib/lean/libleanshared.so",
      "lib/lean/libleanshared_1.so"
    ],
    "allowed_axioms": [
      "Classical.choice",
      "Quot.sound",
      "propext"
    ],
    "models": [
      "HiaSelectedCore",
      "HiaRegisterSafety",
      "HiaCapabilityRenaming",
      "HiaCapabilityLifecycle",
      "HiaCapabilityBorrow",
      "HiaInitializationPrefix",
      "HiaNduBudgetErasure"
    ],
    "formal_theorems": 114
  },
  "positive_theorems": [
    "HiaSelectedCore.run_append",
    "HiaSelectedCore.read_defined",
    "HiaSelectedCore.evaluate_total",
    "HiaSelectedCore.executeOne_total",
    "HiaSelectedCore.run_total",
    "HiaSelectedCore.execute_total",
    "HiaSelectedCore.read_append_existing",
    "HiaSelectedCore.dead_literal_preserves",
    "HiaSelectedSsaReflection.selected_certificate_checked",
    "HiaSelectedSsaReflection.selected_register_well_formed",
    "HiaSelectedSsaReflection.selected_register_correct",
    "HiaSelectedSsaReflection.selected_ssa_correct",
    "HiaSelectedSsaReflection.selected_semantics_agree",
    "HiaSelectedSsaReflection.selected_reflection",
    "HiaSelectedSsaReflection.selected_register_total",
    "HiaSelectedSsaReflection.wrong_operand_order_rejected",
    "HiaSelectedSsaReflection.wrong_output_slot_rejected",
    "HiaSelectedSsaReflection.wrong_return_register_rejected",
    "HiaSelectedSsaReflection.wrong_literal_rejected",
    "HiaSelectedSsaReflection.wrong_output_slot_program_unchanged",
    "HiaSelectedSsaReflection.wrong_output_slot_still_meets_specification",
    "HiaSelectedSsaReflection.wrong_return_register_still_meets_specification",
    "HiaSsaCertificateSoundness.aligned_length",
    "HiaSsaCertificateSoundness.aligned_append",
    "HiaSsaCertificateSoundness.position_bound",
    "HiaSsaCertificateSoundness.aligned_read",
    "HiaSsaCertificateSoundness.aligned_missing",
    "HiaSsaCertificateSoundness.bind_arguments_aligned",
    "HiaSsaCertificateSoundness.checked_operation_valid",
    "HiaSsaCertificateSoundness.checked_operation_agrees",
    "HiaSsaCertificateSoundness.check_rows_cons_facts",
    "HiaSsaCertificateSoundness.check_certificate_facts",
    "HiaSsaCertificateSoundness.checked_rows_valid",
    "HiaSsaCertificateSoundness.checked_rows_simulate",
    "HiaSsaCertificateSoundness.checked_certificate_well_formed",
    "HiaSsaCertificateSoundness.checked_certificate_semantics",
    "HiaSsaCertificateSoundness.checked_certificate_total",
    "HiaSsaCertificateSoundness.checked_certificate_soundness",
    "HiaSsaCertificateSoundness.selected_reflection_from_generic",
    "HiaSsaCertificateSoundness.selected_specification_from_generic"
  ],
  "controls": [
    [
      "wrong-operand-order.lean",
      "HiaSelectedSsaReflection.wrong_operand_order_accepted"
    ],
    [
      "wrong-output-slot.lean",
      "HiaSelectedSsaReflection.wrong_output_slot_accepted"
    ],
    [
      "wrong-return-register.lean",
      "HiaSelectedSsaReflection.wrong_return_register_accepted"
    ],
    [
      "wrong-literal.lean",
      "HiaSelectedSsaReflection.wrong_literal_accepted"
    ]
  ],
  "limits": {
    "whole_seconds": 660,
    "post_seconds": 30,
    "cleanup_seconds": 3,
    "git_seconds": 10,
    "prepare_seconds": 30,
    "venv_seconds": 30,
    "pip_seconds": 60,
    "install_seconds": 180,
    "lean_seconds": 60,
    "lean_combined_output_bytes": 1048576,
    "other_combined_output_bytes": 1048576,
    "git_combined_output_bytes": 4194304,
    "one_source_file_bytes": 16777216,
    "one_tool_file_bytes": 67108864,
    "checkout_bytes": 536870912,
    "artifact_bytes": 25165824,
    "transport_seconds": 690,
    "job_minutes": 15,
    "installed_file_bytes": 536870912,
    "installed_total_bytes": 2147483648
  },
  "hosted_python": {
    "version": "3.14.10",
    "jsonschema": "4.26.0",
    "execution_environment": "ordinary hosted Linux; not the private relocation-qualified environment"
  },
  "scope": {
    "generic_certificate_soundness_target": true,
    "accepted_language": "Unchanged original two-u32-argument, 1..128 instruction literal/add/sub SSA certificate checker",
    "selected_fixed_instantiation_retained": true,
    "python_exporter_verified": false,
    "python_verifier_soundness": false,
    "whole_core": false,
    "native_execution": false,
    "loader_or_rx_refinement": false,
    "existing_formal_counts_changed": false,
    "original_seven_models_replayed": false
  },
  "preparation_required_sources": [
    {
      "path": "formal/HiaSelectedCore.lean",
      "bytes": 1968,
      "sha256": "6e3ead9a3b3dc54a9a0aaa1748b4efc3274bbe8a24387fdc5702cb2ef7059b4d",
      "git_blob": "2f8db797ea34f0341c764c94545aee8c35d7413b"
    },
    {
      "path": "formal/toolchain-lock.json",
      "bytes": 517,
      "sha256": "af6824b79535fcf144ff823444649ef218b8af84a211cb2e9fa3082629003036",
      "git_blob": "86c50142561c3ab67dfa69ae051c09bc54649ebb"
    },
    {
      "path": "formal/proof-dependencies.txt",
      "bytes": 22994,
      "sha256": "77616e1c541092ffc3f6c32b02cf37746bef0466732c381e99e28de1b23310fa",
      "git_blob": "80d85e9b40a4ca2117ee1ef87bf19c04d476cd3b"
    },
    {
      "path": "tools/qualify_hia_selected_formal.py",
      "bytes": 20613,
      "sha256": "f0fa4994e631cb912cbce2d2785650ea989992883e8afcffbd381553f16a704f",
      "git_blob": "9b8a54ad45d0c19a5aac7cc6455331504fab6df4"
    },
    {
      "path": "hepta/hia_program.py",
      "bytes": 46366,
      "sha256": "0def9c55955ed61ece92eaad9ef6f244e812c7b92f3e877227db7173f8045288",
      "git_blob": "9c8005d31fd651a73da9a1e2d3eda63752efdbb2"
    },
    {
      "path": "hepta/hia_capability_flow.py",
      "bytes": 3064,
      "sha256": "305b5f747761f72c57dd5ff726ef6ef1350242cbdd5524931b7548eb5d7a5587",
      "git_blob": "145fa7b3a79531f9db65527d60677cc5831ddb25"
    },
    {
      "path": "hepta/hia_opcodes.py",
      "bytes": 20723,
      "sha256": "05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b",
      "git_blob": "eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3"
    },
    {
      "path": "hepta/hia_schema.py",
      "bytes": 5652,
      "sha256": "b6bd0864fbe2a90e8f2f705da1d81c8b1afae001d8608f54f8f1fca477cdf253",
      "git_blob": "28a7de9d1317a720f09e066427631b957bfdf16b"
    },
    {
      "path": "hepta/hia_program_runtime.py",
      "bytes": 29957,
      "sha256": "ce39be78627f253447f1d4e4b3272ba6689c594c31b22e3be204b1fcfea2ca56",
      "git_blob": "dd24880949eef55aa7516ddafe9e023c09ec48d6"
    },
    {
      "path": "hepta/hia_bounded_memory.py",
      "bytes": 2744,
      "sha256": "3413e3f7dfb77b7672eba6b99b1a2320cb6bd61c3842f37976ee4507ed1a4a3d",
      "git_blob": "35deffb3582a10ab46728d6300f7244e0d616687"
    },
    {
      "path": "tools/evidence_checks.py",
      "bytes": 3814,
      "sha256": "720a9f55e73e3af3467918efabf0db8b5ff85da8ab07c3efd115d8b1423bd3d7",
      "git_blob": "d1aa9de6214da6a1f14f801c7c588890444b6078"
    },
    {
      "path": "formal/HiaRegisterSafety.lean",
      "bytes": 4951,
      "sha256": "40f10041a8031f5f459d30229d42528b2f990d88c0035b5c6d31d76608f7b10a",
      "git_blob": "b76f2d94d9975dde2449a59d0829628ad1900435"
    },
    {
      "path": "formal/selected_u32_bias.core.hepta",
      "bytes": 1017,
      "sha256": "e06a4ecd471ce2381140b51e89a08d39eed9809cea9e84788b4a7dff57d0d377",
      "git_blob": "1e1e912cb6d4389771cf1881d96380a95edbd580"
    },
    {
      "path": "tools/qualify_hia_formal_inventory.py",
      "bytes": 13926,
      "sha256": "df33d10b4bba4ad1fc03026063d43092fb3bfc6ade7a6941f203d3eeb518e102",
      "git_blob": "d0311ac153686081a4b4591f11da2bfd07e3a619"
    },
    {
      "path": "tests/test_hia_selected_formal.py",
      "bytes": 5839,
      "sha256": "ff59e2917299009106662fa2c5ff1b4ef64bd5bd3500723bbd6820de89e6e246",
      "git_blob": "784cc2385558bc517ab732d1357e88ade8fe1906"
    }
  ],
  "negative_certificates": {
    "wrong-operand-order.lean": "wrongOperandOrder",
    "wrong-output-slot.lean": "wrongOutputSlot",
    "wrong-return-register.lean": "wrongReturnRegister",
    "wrong-literal.lean": "wrongLiteral"
  }
}''')

STREAMS = []
PHASES = []
END = None
WORK_END = None
EVIDENCE = None
ENVIRONMENT = None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def wire(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False,
                       sort_keys=True, indent=2) + "\n").encode("ascii")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                    + b"\0" + raw).hexdigest()}


def check_time(deadline=None):
    require(time.monotonic() < (END if deadline is None else deadline),
            "fixed task deadline exceeded")


def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_file(path, cap, *, keep=True):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical regular file required")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC
                         | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= cap, "regular file size/link bound")
        sha = hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        chunks, size = [], 0
        while True:
            check_time()
            chunk = os.read(descriptor, min(1 << 20, cap - size + 1))
            if not chunk:
                break
            size += len(chunk)
            require(size <= cap, "file grew beyond its fixed bound")
            sha.update(chunk)
            git.update(chunk)
            if keep:
                chunks.append(chunk)
        require(size == before.st_size
                and signature(os.fstat(descriptor)) == signature(before)
                and signature(path.stat(follow_symlinks=False)) == signature(before),
                "file changed during same-descriptor observation")
        result = {"bytes": size, "sha256": sha.hexdigest(),
                  "git_blob": git.hexdigest()}
        return (b"".join(chunks) if keep else None), result
    finally:
        os.close(descriptor)


def save(path, raw):
    check_time()
    require(len(raw) <= 4 << 20, "one evidence file exceeds 4 MiB")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    check_time()
    return pin(raw)


def save_json(name, value):
    return save(EVIDENCE / name, wire(value))


def require_custody():
    require(sys.platform == "linux" and os.name == "posix"
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "Linux default SIGCHLD child custody required")
    require(all(callable(getattr(os, name, None)) for name in
                ("waitid", "getpgid", "getsid", "killpg"))
            and all(hasattr(os, name) for name in
                    ("P_PID", "WEXITED", "WNOHANG", "WNOWAIT")),
            "non-reaping process-group observation unavailable")


def run_child(label, argv, cwd, seconds, cap, *, environment=None):
    """Bound pipes, hold the original leader until the last signal, then reap.

    This fixed-command transport records group absence, not a general subreaper
    ECHILD claim or an HIA target-owner qualification receipt.
    """
    require(re.fullmatch(r"[a-z0-9-]{1,80}", label) is not None,
            "closed phase label required")
    check_time(WORK_END)
    require(time.monotonic() + seconds + 3 < WORK_END,
            "insufficient original phase budget; no shortened/retried phase")
    require_custody()
    stdout_path, stderr_path = (EVIDENCE / (label + suffix)
                                for suffix in (".stdout", ".stderr"))
    process = None
    reason, observed, returncode = "UNSTARTED", None, None
    cleanup = {"leader_held_through_last_signal": False,
               "signal_sent": False, "leader_reaped": False,
               "group_absent": False, "general_descendant_ECHILD": None}
    started = time.monotonic()
    deadline = started + seconds
    record = {"schema": "hia.audit.fixed-lean-child.v1", "label": label,
              "argv": [str(value) for value in argv], "cwd": str(cwd),
              "qualification_seconds": seconds, "cleanup_seconds": 3,
              "combined_output_limit": cap, "returncode": None,
              "outcome": "UNSTARTED", "cleanup": cleanup}
    save_json(label + ".request.json", record)
    stdout = open(stdout_path, "xb", buffering=0)
    stderr = open(stderr_path, "xb", buffering=0)
    selector = selectors.DefaultSelector()
    kept, received = 0, {"stdout": 0, "stderr": 0}
    overflow = False

    def drain(timeout):
        nonlocal kept, overflow
        for key, _ in selector.select(timeout):
            chunk = os.read(key.fd, 65536)
            if not chunk:
                selector.unregister(key.fileobj)
                continue
            stream, name = key.data
            received[name] += len(chunk)
            allowed = min(len(chunk), max(0, cap - kept))
            if allowed:
                stream.write(chunk[:allowed])
                kept += allowed
            if allowed < len(chunk):
                overflow = True

    try:
        require_custody()
        process = subprocess.Popen(
            [str(value) for value in argv], cwd=cwd,
            env=ENVIRONMENT if environment is None else environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True)
        record["leader_pid"] = process.pid
        for pipe, stream, name in ((process.stdout, stdout, "stdout"),
                                   (process.stderr, stderr, "stderr")):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, (stream, name))
        while True:
            drain(0.005)
            if overflow:
                reason = "OUTPUT_LIMIT"
                break
            observed = os.waitid(os.P_PID, process.pid,
                                 os.WEXITED | os.WNOHANG | os.WNOWAIT)
            now = time.monotonic()
            if observed is not None and not selector.get_map():
                reason = "EXIT_OBSERVED" if now < deadline else "LATE_EXIT"
                break
            if now >= deadline:
                reason = "TIMEOUT"
                break
            check_time(WORK_END)
    except BaseException as error:
        reason = "OBSERVATION_EXCEPTION"
        record["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        cleanup_deadline = time.monotonic() + 3
        if process is not None:
            try:
                require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                        "SIGCHLD custody changed before cleanup")
                group, session = os.getpgid(process.pid), os.getsid(process.pid)
                cleanup["observed_group"] = group
                cleanup["observed_session"] = session
                require(group == process.pid and session == process.pid,
                        "original unreaped group/session identity differs")
                cleanup["leader_held_through_last_signal"] = True
                os.killpg(process.pid, signal.SIGKILL)
                cleanup["signal_sent"] = True
                returncode = process.wait(timeout=max(
                    0.001, cleanup_deadline - time.monotonic()))
                cleanup["leader_reaped"] = True
                # No signal with an effect is sent after the leader is reaped.
                while time.monotonic() < cleanup_deadline:
                    if selector.get_map():
                        drain(0.005)
                    try:
                        os.killpg(process.pid, 0)
                    except ProcessLookupError:
                        cleanup["group_absent"] = True
                    if cleanup["group_absent"] and not selector.get_map():
                        break
                    time.sleep(0.005)
            except BaseException as error:
                cleanup["error"] = {"type": type(error).__name__,
                                    "message": str(error)}
        cleanup["pipes_eof"] = not selector.get_map()
        selector.close()
        if process is not None:
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()
        for stream in (stdout, stderr):
            try:
                os.fsync(stream.fileno())
            finally:
                stream.close()
    try:
        out, out_pin = read_file(stdout_path, cap)
        err, err_pin = read_file(stderr_path, cap)
    except BaseException as error:
        record.update(outcome="STREAM_READBACK_REJECTED", returncode=returncode,
                      complete_bounded_streams=False, possible_truncation=overflow,
                      readback_error={"type": type(error).__name__,
                                      "message": str(error)})
        PHASES.append(record)
        save_json(label + ".json", record)
        raise
    elapsed = time.monotonic() - started
    bounded = len(out) + len(err) <= cap and not overflow and cleanup["pipes_eof"]
    record.update(returncode=returncode, outcome=reason,
                  wall_seconds=elapsed, stdout=out_pin, stderr=err_pin,
                  complete_bounded_streams=bounded and reason == "EXIT_OBSERVED",
                  received_bytes=received,
                  possible_truncation=overflow or not cleanup["pipes_eof"],
                  observed_terminal=(None if observed is None else
                                     {"code": observed.si_code,
                                      "status": observed.si_status}))
    PHASES.append(record)
    STREAMS.extend([stdout_path, stderr_path])
    save_json(label + ".json", record)
    require(reason == "EXIT_OBSERVED" and bounded
            and cleanup["leader_held_through_last_signal"]
            and cleanup["signal_sent"] and cleanup["leader_reaped"]
            and cleanup["group_absent"] and elapsed < seconds + 3,
            "phase did not complete within its custody/output/time bounds")
    return record, out, err


def git(root, label, *arguments):
    result, stdout, stderr = run_child(
        label, ["/usr/bin/git", "--no-replace-objects",
                "--no-optional-locks", *arguments], root,
        BINDINGS["limits"]["git_seconds"],
        BINDINGS["limits"]["git_combined_output_bytes"])
    require(result["returncode"] == 0, "fixed read-only Git query failed")
    return stdout


def tree_rows(raw):
    require(raw.endswith(b"\0") and len(raw) <= 4 << 20,
            "complete bounded raw tree listing required")
    rows = {}
    for item in raw[:-1].split(b"\0"):
        metadata, separator, path = item.partition(b"\t")
        fields = metadata.split(b" ")
        require(separator and len(fields) == 3, "raw Git row differs")
        mode, kind, blob = fields
        name = path.decode("utf-8", errors="strict")
        require(mode in (b"100644", b"100755") and kind == b"blob"
                and re.fullmatch(rb"[0-9a-f]{40}", blob)
                and name and not name.startswith("/")
                and all(part not in ("", ".", "..", ".git")
                        for part in name.split("/"))
                and str(PurePosixPath(name)) == name and name not in rows,
                "unsupported or duplicate raw source path")
        rows[name] = {"path": name, "mode": mode.decode("ascii"),
                      "git_blob": blob.decode("ascii")}
        require(len(rows) <= 12000, "source leaf bound")
    return rows


def true_tree(rows):
    root = {}
    for row in rows.values():
        node = root
        parts = row["path"].split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            require(type(node) is dict, "source path collides with a directory")
        require(parts[-1] not in node, "duplicate tree member")
        node[parts[-1]] = (row["mode"], row["git_blob"])

    def encode(node):
        parts = []
        order = sorted(node, key=lambda name:
                       (name + ("/" if isinstance(node[name], dict) else ""))
                       .encode("utf-8"))
        for name in order:
            value = node[name]
            mode, identity = ("40000", encode(value)) if isinstance(
                value, dict) else value
            parts.append(mode.encode("ascii") + b" " + name.encode("utf-8")
                         + b"\0" + bytes.fromhex(identity))
        raw = b"".join(parts)
        return hashlib.sha1(b"tree " + str(len(raw)).encode("ascii")
                            + b"\0" + raw).hexdigest()
    return encode(root)


def snapshot(root, label, head, parent, expected_tree, expected_rows=None):
    require(git(root, label + "-head", "rev-parse", "HEAD").decode().strip()
            == head, "checkout HEAD differs")
    require(git(root, label + "-parent", "show", "-s", "--format=%P",
                "HEAD").decode().strip() == parent, "sole parent differs")
    tree = git(root, label + "-tree", "rev-parse", "HEAD^{tree}").decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", tree)
            and (expected_tree is None or tree == expected_tree),
            "checkout tree differs")
    rows = tree_rows(git(root, label + "-leaves", "ls-tree", "-r",
                         "--full-tree", "-z", "HEAD"))
    if expected_rows is not None:
        require(set(rows) == set(expected_rows), "full source membership differs")
        for name, row in rows.items():
            require(all(row[key] == expected_rows[name][key]
                        for key in ("path", "mode", "git_blob")),
                    "raw tree/source-map row differs")
    complete, total = [], 0
    for name, row in rows.items():
        check_time()
        path = root / name
        raw, observed = read_file(
            path, BINDINGS["limits"]["one_source_file_bytes"], keep=False)
        mode = "100755" if path.stat().st_mode & stat.S_IXUSR else "100644"
        require(mode == row["mode"] and observed["git_blob"] == row["git_blob"],
                "working bytes/mode differ from raw Git tree")
        if expected_rows is not None:
            require(all(observed[key] == expected_rows[name][key]
                        for key in ("bytes", "sha256", "git_blob")),
                    "full working SHA/size differs from fixed source map")
        total += observed["bytes"]
        require(total <= BINDINGS["limits"]["checkout_bytes"],
                "whole checkout byte bound")
        complete.append({**row, **observed})
    require(true_tree(rows) == tree, "independent NUL Git tree differs")
    require(not git(root, label + "-status", "status", "--porcelain",
                    "--untracked-files=all"), "checkout is not clean")
    result = {"head": head, "parent": parent, "tree": tree,
              "file_count": len(complete), "total_bytes": total,
              "complete_working_rows_sha256": pin(wire(complete))["sha256"],
              "all_blob_mode_size_sha_checks": True}
    save_json(label + ".json", result)
    return result, rows


def observed_tool(path):
    real = Path(path).resolve(strict=True)
    _, identity = read_file(real, BINDINGS["limits"]["one_tool_file_bytes"],
                            keep=False)
    return {"path": str(real), "file": identity}


def original_modules(source):
    require(not any(name == "hepta" or name.startswith("hepta.")
                    or name == "tools" or name.startswith("tools.")
                    for name in sys.modules), "fresh product import namespace required")
    sys.path.insert(0, str(source))
    inventory = importlib.import_module("tools.qualify_hia_formal_inventory")
    selected = importlib.import_module("tools.qualify_hia_selected_formal")
    for module, name in ((inventory, "tools/qualify_hia_formal_inventory.py"),
                         (selected, "tools/qualify_hia_selected_formal.py")):
        require(Path(module.__file__).resolve(strict=True) == source / name,
                "original formal module import path differs")
    return inventory, selected


def validate_kernel_result(observation, stdout, stderr, expected, dependencies,
                           *, positive=None, assertion=None, source_text=None,
                           source_path=None):
    require(observation["complete_bounded_streams"] is True,
            "incomplete kernel observation")
    log = stdout.decode("utf-8", errors="strict") + stderr.decode("utf-8", errors="strict")
    if positive is None:
        require(observation["returncode"] == 0, "positive kernel return differs")
        return dependencies(log, expected)
    require(observation["returncode"] == 1 and assertion is not None
            and source_text is not None and source_path is not None,
            "negative kernel return/input differs")
    extended = tuple(expected) + (assertion,)
    found = dependencies(log, extended, broken=True)
    require({name: found[name] for name in expected} == positive,
            "unchanged positive theorem dependencies differ in negative run")
    require("sorryAx" in found[assertion]
            and all("sorryAx" not in found[name] for name in expected),
            "negative error did not isolate the intended assertion")
    leaf = assertion.rsplit(".", 1)[1]
    lines = source_text.splitlines()
    starts = [i + 1 for i, line in enumerate(lines)
              if line.startswith("theorem " + leaf + " :")]
    require(len(starts) == 1, "negative assertion declaration is not unique")
    first = starts[0]
    require(lines[first:first + 3] == [
        lines[first], "  decide", "end HiaSelectedSsaReflection"],
        "negative assertion source shape differs")
    require(lines[first].startswith("    checkCertificate selectedSsa ")
            and lines[first].endswith(" = true := by"),
            "negative assertion proposition differs")
    errors = re.findall(r"(?m)^(.+?):([0-9]+):([0-9]+): error:([^\n]*)", log)
    require(log.count("error:") == 1 and len(errors) == 1,
            "negative run must have exactly one located error")
    path, line, column, message = errors[0]
    require(path in (str(source_path), source_path.name)
            and int(line) == first + 2
            and int(column) == 2
            and "tactic 'decide' proved that the proposition" in message
            and "is false" in log[log.index("error:"):],
            "negative error is not the fixed decide-false assertion")
    return found


def validate_prepared(source, prepared, preparation_plan):
    raw, receipt_pin = read_file(prepared / "prepared-inputs.json", 1 << 20)
    receipt = json.loads(raw)
    require(receipt["schema"] == "hia.audit.selected-ssa-certificate-soundness-prepared-inputs.v1"
            and receipt["status"] == "PREPARED_NOT_KERNEL_CHECKED"
            and receipt["actual_kernel"] is None
            and receipt["kernel_returncode"] is None
            and receipt["kernel_checked"] is False
            and receipt["plan"] == preparation_plan,
            "preparation receipt does not match an unexecuted input stage")
    required = {row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                for row in BINDINGS["preparation_required_sources"]}
    require(receipt["source_files"] == required,
            "preparer required-source observations differ")
    component_reference = {"commit": BINDINGS["source"]["parent"],
                           "tree": BINDINGS["source"]["parent_tree"]}
    content_reference = {"commit": BINDINGS["source"]["base_commit"],
                         "tree": BINDINGS["source"]["base_tree"],
                         "source_map": BINDINGS["source"]["base_map"]}
    candidates = {row["path"]: row for row in BINDINGS["source"]["candidate_files"]}
    legacy_names = {BINDINGS["paths"]["legacy_component"] + "/" + name for name in (
        "HiaSelectedSsaReflection.lean", "prepare.py", "plan.json", "README.md")}
    legacy_expected = {name: {key: candidates[name][key]
                             for key in ("bytes", "sha256", "git_blob")}
                       for name in legacy_names}
    fragment_name = BINDINGS["paths"]["component"] + "/HiaSsaCertificateSoundness.lean"
    fragment = {key: candidates[fragment_name][key]
                for key in ("bytes", "sha256", "git_blob")}
    require(receipt["component_base_reference"] == component_reference
            and receipt["content_base_reference"] == content_reference
            and receipt["legacy_component_files"] == legacy_expected
            and receipt["positive_theorems"] == BINDINGS["positive_theorems"]
            and receipt["fragment"] == fragment,
            "preparation source, legacy component or theorem identities differ")
    names = {"positive.lean", "source.core.hepta", "canonical.core.hepta",
             "original-register-export.lean", "instruction-map.json", "composition.json"}
    names.update(filename for filename, _ in BINDINGS["controls"])
    require(set(receipt["files"]) == names
            and {path.name for path in prepared.iterdir()}
            == names | {"prepared-inputs.json"},
            "prepared file inventory differs")
    data = {}
    for name, expected in receipt["files"].items():
        body, observed = read_file(prepared / name, 1 << 20)
        require(observed == expected, "prepared file bytes changed")
        data[name] = body
    require(sum(map(len, data.values())) + len(raw) <= 1 << 20,
            "complete prepared output and receipt byte bound")
    require(data["source.core.hepta"] ==
            read_file(source / "formal/selected_u32_bias.core.hepta", 1 << 20)[0],
            "selected Core input differs")

    # Reconstruct the five checker inputs from the pinned source bodies. The
    # preparer is only an input producer; its receipt is not a kernel result.
    source_bodies = {}
    composing_names = ("formal/HiaSelectedCore.lean", "formal/HiaRegisterSafety.lean",
                       BINDINGS["paths"]["legacy_component"]
                       + "/HiaSelectedSsaReflection.lean", fragment_name)
    for name in composing_names:
        body, observed = read_file(source / name, 1 << 20)
        expected = required.get(name, legacy_expected.get(name, fragment))
        require(observed == expected, "proof composition source changed")
        source_bodies[name] = body
    prefix = b"\n".join(source_bodies[name] for name in composing_names[:3]) + b"\n"
    combined = prefix + b"\n" + source_bodies[fragment_name] + b"\n"
    old_names = BINDINGS["positive_theorems"][:22]
    old_prints = "".join("#print axioms " + name + "\n" for name in old_names).encode("ascii")
    prints = "".join("#print axioms " + name + "\n"
                     for name in BINDINGS["positive_theorems"]).encode("ascii")
    require(data["positive.lean"] == combined + prints,
            "positive input is not the exact pinned composition")
    controls = []
    for filename, assertion in BINDINGS["controls"]:
        leaf = assertion.rsplit(".", 1)[1]
        certificate = BINDINGS["negative_certificates"][filename]
        tail = ("\nnamespace HiaSelectedSsaReflection\n"
                "theorem " + leaf + " :\n"
                "    checkCertificate selectedSsa " + certificate + " = true := by\n"
                "  decide\n"
                "end HiaSelectedSsaReflection\n").encode("ascii")
        require(data[filename] == combined + tail + prints
                + ("#print axioms " + assertion + "\n").encode("ascii"),
                "negative input is not the exact fixed assertion composition")
        error_offset = (combined + tail).index(b"\n  decide\n", len(combined)) + 1
        error_line = (combined + tail)[:error_offset].count(b"\n") + 1
        controls.append({
            "file": filename, "intended_rejected_theorem": assertion,
            "expected_returncode": 1, "expected_error_line": error_line,
            "expected_error_column": 2, "positive_dependency_rows": 40,
            "negative_dependency_rows": 41,
            "unchanged_dependency_rows_must_equal_positive": True,
            "actual_returncode": None, "legacy_assertion": pin(tail)})
    composition = {
        "old_input_prefix": pin(prefix),
        "old_positive_input": pin(prefix + old_prints),
        "generic_fragment": fragment,
        "positive_theorems": BINDINGS["positive_theorems"],
        "negative_controls": controls,
        "original_evaluators_and_checker_modified": False,
        "original_fixed_data_modified": False,
        "old_22_dependency_targets_retained": True}
    require(data["composition.json"] == wire(composition)
            and wire({name: receipt[name] for name in composition}) == wire(composition),
            "prepared composition or exact negative error identities differ")
    require(all(receipt.get(name) is False for name in (
        "python_exporter_refinement_proved", "python_verifier_soundness_proved",
        "generic_certificate_soundness_kernel_checked",
        "llvm_or_native_refinement_proved", "whole_language_soundness_proved",
        "existing_formal_qualification_counts_changed")),
        "preparer overclaims its scope")
    return receipt, receipt_pin, data


def checker_identity(lean, selected, source, installation):
    _, executable = read_file(lean, 64 << 20, keep=False)
    require(executable["sha256"] == BINDINGS["toolchain"]["lean_binary_sha256"],
            "Lean executable differs from the original pinned checker")
    actual_lock = json.loads(read_file(source / "formal/toolchain-lock.json",
                                      16 << 10)[0])
    require(wire(actual_lock) == wire(BINDINGS["toolchain"]),
            "original toolchain lock differs")
    support = selected._support_identity(lean)
    names = [line for line in read_file(source / "formal/proof-dependencies.txt",
                                       1 << 20)[0].decode("utf-8").splitlines()
             if line and not line.startswith("#")]
    require(len(names) == len(set(names)) == 777
            and all(name.endswith(".olean") for name in names)
            and set(support) == set(BINDINGS["dependencies"]["required_shared_libraries"])
                | {"lib/lean/" + name for name in names}
            and len(support) == 780,
            "original checker support inventory differs")
    raw, installation_pin = read_file(installation / "installation.json", 16 << 10)
    receipt = json.loads(raw)
    require(receipt["schema"] == "hepta.hia.proof-checker-installation.v1"
            and receipt["archive_sha256"] == BINDINGS["toolchain"]["archive_sha256"]
            and receipt["lean_binary_sha256"] == executable["sha256"]
            and Path(receipt["executable"]).resolve(strict=True) == lean
            and type(receipt["installed_files"]) is int
            and receipt["installed_files"] >= 781,
            "original installer receipt differs")
    # Keep actual extra shared library identities, too. This does not substitute
    # a dynamic-loader or private-prefix relocation qualification.
    installed, installed_bytes = [], 0
    for directory, directories, files in os.walk(installation, followlinks=False):
        check_time()
        require(not any((Path(directory) / name).is_symlink()
                        for name in directories), "installed directory symlink")
        require(len(installed) + len(files) <= 1024, "installed file inventory bound")
        for name in sorted(files):
            path = Path(directory) / name
            relative = str(path.relative_to(installation))
            if path.is_symlink():
                target = path.resolve(strict=True)
                require(target.is_relative_to(installation),
                        "installed link escapes the private checker")
                installed.append({"path": relative, "symlink": os.readlink(path)})
            else:
                _, observed = read_file(path, BINDINGS["limits"]["installed_file_bytes"],
                                        keep=False)
                installed_bytes += observed["bytes"]
                require(installed_bytes <= BINDINGS["limits"]["installed_total_bytes"],
                        "private checker installed-byte observation bound")
                installed.append({"path": relative, "file": observed})
    return {"executable": executable, "required_support": support,
            "required_support_files": len(support), "installation_receipt": installation_pin,
            "installed_files": installed, "installed_regular_bytes": installed_bytes}


def controlled_source_checks(dependencies):
    """Six parser controls. These are not Lean invocations or theorem results."""
    expected = tuple(BINDINGS["positive_theorems"])
    positive_log = "".join("'" + name + "' does not depend on any axioms\n"
                           for name in expected)
    good = {"returncode": 0, "complete_bounded_streams": True}
    parsed = validate_kernel_result(good, positive_log.encode(), b"",
                                    expected, dependencies)
    assertion = BINDINGS["controls"][0][1]
    leaf = assertion.rsplit(".", 1)[1]
    text = ("namespace HiaSelectedSsaReflection\n"
            "theorem " + leaf + " :\n"
            "    checkCertificate selectedSsa wrongOperandOrder = true := by\n"
            "  decide\nend HiaSelectedSsaReflection\n\n")
    error = ("control.lean:4:2: error: tactic 'decide' proved that the proposition\n"
             "  checkCertificate selectedSsa wrongOperandOrder = true\nis false\n")
    failed_log = positive_log + error + "'" + assertion + "' depends on axioms: [sorryAx]\n"
    negative = {"returncode": 1, "complete_bounded_streams": True}

    def negative_check(log, code=1):
        return validate_kernel_result(
            {**negative, "returncode": code}, log.encode(), b"",
            expected, dependencies, positive=parsed, assertion=assertion,
            source_text=text, source_path=Path("/fixed/control.lean"))

    require(negative_check(failed_log)[assertion] == ["sorryAx"],
            "controlled intended negative did not pass parser")

    def refuses(callback):
        try:
            callback()
        except ValueError:
            return True
        return False

    checks = [
        ("positive-40-and-intended-negative-41", True),
        ("positive-nonzero-rejected", refuses(lambda: validate_kernel_result(
            {**good, "returncode": 1}, positive_log.encode(), b"",
            expected, dependencies))),
        ("negative-wrong-error-location-rejected",
         refuses(lambda: negative_check(failed_log.replace(":4:2:", ":1:2:")))
         and refuses(lambda: negative_check(failed_log.replace(":4:2:", ":4:3:")))),
        ("negative-unchanged-theorem-sorry-rejected", refuses(lambda:
            negative_check(failed_log.replace(
                "'" + expected[0] + "' does not depend on any axioms",
                "'" + expected[0] + "' depends on axioms: [sorryAx]")))),
        ("negative-wrong-return-rejected", refuses(lambda:
            negative_check(failed_log, 2))),
        ("missing-dependency-row-rejected", refuses(lambda:
            negative_check(failed_log.replace(
                "'" + expected[0] + "' does not depend on any axioms\n", "")))),
    ]
    require(all(ok for _, ok in checks), "controlled Source parser refusal failed")
    return {"scope": "synthetic text/parser controls, not actual Lean",
            "passed": len(checks), "tests": [{"id": name, "ok": ok} for name, ok in checks]}


def artifact_inventory():
    result, total = [], 0
    for directory, directories, files in os.walk(EVIDENCE, followlinks=False):
        check_time()
        require(not any((Path(directory) / name).is_symlink()
                        for name in directories), "evidence directory link")
        for name in sorted(files):
            path = Path(directory) / name
            _, observed = read_file(path, 4 << 20, keep=False)
            total += observed["bytes"]
            require(total <= BINDINGS["limits"]["artifact_bytes"]
                    and len(result) < 256, "bounded artifact inventory exceeded")
            result.append({"path": str(path.relative_to(EVIDENCE)), **observed})
    return {"files": result, "file_count": len(result), "total_bytes": total,
            "excludes": ["artifact-index.json", "completion.json"],
            "checker_archive_or_installation_bodies_uploaded": False}


def strict_plan(controller, plan_path, approved):
    raw, identity = read_file(plan_path, 64 << 10)
    require(identity["sha256"] == approved, "external plan approval hash differs")
    plan = json.loads(raw)
    _, method = read_file(Path(__file__).resolve(strict=True), 128 << 10)
    expected = {**BINDINGS, "enabled": True, "method": method}
    require(wire(plan) == wire(expected), "closed plan or fixed method differs")
    require(Path(__file__).resolve(strict=True) == controller / BINDINGS["paths"]["method"]
            and plan_path == controller / BINDINGS["paths"]["plan"],
            "controller method/plan location differs")
    return plan, raw, identity

def interrupted_by_transport(signum, frame):
    raise RuntimeError("external transport termination")


def run(args):
    global END, WORK_END, EVIDENCE, ENVIRONMENT
    started = time.monotonic()
    END = started + BINDINGS["limits"]["whole_seconds"]
    WORK_END = END - BINDINGS["limits"]["post_seconds"]
    signal.signal(signal.SIGTERM, interrupted_by_transport)
    require(args.task_root.is_absolute()
            and args.task_root.parent.resolve(strict=True) == args.task_root.parent
            and not os.path.lexists(args.task_root), "new canonical task root required")
    args.task_root.mkdir(mode=0o700)
    EVIDENCE = args.task_root / "evidence"
    EVIDENCE.mkdir(mode=0o700)
    ENVIRONMENT = {"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"],
                   "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1"}
    controller = args.controller_root.resolve(strict=True)
    source = args.source_root.resolve(strict=True)
    task = args.task_root
    require(not task.is_relative_to(controller) and not task.is_relative_to(source)
            and not source.is_relative_to(controller)
            and not controller.is_relative_to(source), "isolated sibling roots required")
    state = {"schema": BINDINGS["schema"], "status": "RUNNING", "ok": False,
             "native_execution": False, "kernel_checked": False,
             "generic_certificate_soundness_kernel_checked": False,
             "original_formal_counts_changed": False,
             "run": {"controller_commit": args.expected_controller,
                     "event": args.event_name, "ref": args.event_ref,
                     "run_id": args.run_id, "run_attempt": args.run_attempt},
             "source": BINDINGS["source"], "scope": BINDINGS["scope"],
             "positive": None, "negative_controls": [],
             "phases": PHASES, "before": {}, "after": {}}
    source_rows = None
    tools_before = None
    code = 1
    try:
        require(POLICY_ENABLED, "checker is disabled in reviewed source")
        require(sys.flags.isolated == 1 and sys.dont_write_bytecode
                and sys.version_info[:3] == (3, 14, 10)
                and os.uname().machine == "x86_64",
                "ordinary hosted isolated Python 3.14.10 required")
        require_custody()
        require(args.event_name == BINDINGS["carrier"]["event"]
                and args.event_ref == BINDINGS["carrier"]["ref"]
                and args.run_attempt == "1"
                and re.fullmatch(r"[1-9][0-9]*", args.run_id)
                and re.fullmatch(r"[0-9a-f]{40}", args.expected_controller),
                "exact isolated first-attempt push context required")
        plan, plan_raw, plan_pin = strict_plan(
            controller, args.plan.resolve(strict=True), args.approved_plan_sha256)
        save(EVIDENCE / "check-plan.json", plan_raw)
        state["plan"] = plan_pin
        map_raw, map_pin = read_file(controller / BINDINGS["paths"]["map"], 1 << 20)
        require(map_pin == BINDINGS["source"]["base_map"], "original complete source map differs")
        save(EVIDENCE / "hepta-base-map.json", map_raw)
        original_map = json.loads(map_raw)
        require(original_map["file_count"] == len(original_map["files"]) == 3394
                and original_map["total_bytes"] == BINDINGS["source"]["base_bytes"],
                "original source denominator differs")
        source_rows = {row["path"]: row for row in original_map["files"]}
        require(len(source_rows) == 3394, "original source map paths not unique")
        for row in BINDINGS["source"]["candidate_files"]:
            require(row["path"] not in source_rows, "candidate overwrites old source")
            source_rows[row["path"]] = row
        require(len(source_rows) == 3402
                and true_tree(source_rows) == BINDINGS["source"]["tree"],
                "fixed content base plus eight component files differs")
        source_before, _ = snapshot(
            source, "source-before", BINDINGS["source"]["commit"],
            BINDINGS["source"]["parent"], BINDINGS["source"]["tree"], source_rows)
        require(source_before["file_count"] == 3402
                and source_before["total_bytes"] == BINDINGS["source"]["bytes"],
                "full candidate source size differs")
        state["before"]["source"] = source_before
        carrier_before, carrier_rows = snapshot(
            controller, "carrier-before", args.expected_controller,
            BINDINGS["carrier"]["parent"], None)
        parent_rows = tree_rows(git(
            controller, "carrier-parent-leaves", "ls-tree", "-r", "--full-tree",
            "-z", BINDINGS["carrier"]["parent"]))
        parent_tree = git(controller, "carrier-parent-tree", "rev-parse",
                          BINDINGS["carrier"]["parent"] + "^{tree}").decode().strip()
        additions = {BINDINGS["paths"][name] for name in ("method", "plan", "map", "workflow")}
        require(len(parent_rows) == BINDINGS["carrier"]["parent_files"]
                and parent_tree == BINDINGS["carrier"]["parent_tree"]
                and true_tree(parent_rows) == parent_tree
                and set(carrier_rows) - set(parent_rows) == additions
                and all(carrier_rows[name] == row for name, row in parent_rows.items())
                and len(carrier_rows) == len(parent_rows) + 4,
                "carrier must add only its four fixed transport inputs")
        state["before"]["carrier"] = carrier_before
        tools_before = {name: observed_tool(path) for name, path in
                        (("python", sys.executable), ("git", "/usr/bin/git"),
                         ("tar", "/usr/bin/tar"), ("zstd", "/usr/bin/zstd"))}
        state["before"]["tools"] = tools_before
        save_json("hosted-tools-before.json", {
            "python_version": sys.version, "files": tools_before,
            "private_relocation_qualified": False,
            "trust_scope": "ordinary hosted transport; only Lean has an original pinned binary"})
        venv = task / "python"
        phase, _, _ = run_child(
            "private-venv", [sys.executable, "-I", "-B", "-m", "venv", str(venv)],
            task, BINDINGS["limits"]["venv_seconds"], 1 << 20)
        require(phase["returncode"] == 0, "private Python dependency environment failed")
        python = venv / "bin/python"
        phase, _, _ = run_child(
            "python-dependency", [str(python), "-I", "-B", "-m", "pip", "--isolated",
                                  "install", "--disable-pip-version-check",
                                  "--no-cache-dir", "--no-compile", "--only-binary=:all:",
                                  "jsonschema==4.26.0"],
            task, BINDINGS["limits"]["pip_seconds"], 1 << 20)
        require(phase["returncode"] == 0, "fixed Python schema dependency failed")
        require(observed_tool(python)["file"] == tools_before["python"]["file"],
                "private venv uses a different hosted interpreter")
        package_root = venv / "lib/python3.14/site-packages"
        require(package_root.resolve(strict=True) == package_root,
                "private dependency directory differs")
        sys.path.insert(0, str(package_root))
        require(importlib.metadata.version("jsonschema") == "4.26.0",
                "actual schema dependency version differs")
        inventory, selected = original_modules(source)
        require(Path(importlib.import_module("jsonschema").__file__).resolve(strict=True)
                .is_relative_to(package_root), "schema module escaped the private venv")
        _, original_theorems, original_sources = inventory.assemble_models(root=source)
        require([name for name, _ in inventory.MODELS] == BINDINGS["dependencies"]["models"]
                and len(original_theorems) == BINDINGS["dependencies"]["formal_theorems"]
                and set(inventory.ALLOWED_AXIOMS) ==
                    set(BINDINGS["dependencies"]["allowed_axioms"]),
                "original seven-model/axiom inventory differs")
        save_json("original-model-source-inventory.json", {
            "models": BINDINGS["dependencies"]["models"],
            "source_sha256": original_sources, "theorems": original_theorems,
            "replayed": False, "original_qualification_counts_changed": False})
        save_json("source-parser-controls.json",
                  controlled_source_checks(inventory.dependencies))
        component = source / BINDINGS["paths"]["component"]
        preparation_raw = read_file(component / "plan.json", 16 << 10)[0]
        preparation = json.loads(preparation_raw)
        require(preparation["enabled"] is False,
                "published preparation plan was unexpectedly enabled")
        preparation["enabled"] = True
        # Preserve the original format and only the one explicitly reviewed switch.
        preparation_active = (json.dumps(preparation, indent=2) + "\n").encode("utf-8")
        require(pin(preparation_active) == BINDINGS["preparation_active_plan"],
                "reviewed enabled preparation copy differs")
        save(EVIDENCE / "preparation-plan-active.json", preparation_active)
        prepared = EVIDENCE / "prepared"
        phase, _, _ = run_child(
            "prepare-inputs", [str(python), "-I", "-B", str(component / "prepare.py"),
                              "--source-root", str(source),
                              "--source-map", str(controller / BINDINGS["paths"]["map"]),
                              "--output-directory", str(prepared),
                              "--plan", str(EVIDENCE / "preparation-plan-active.json"),
                              "--approved-plan-sha256",
                              BINDINGS["preparation_active_plan"]["sha256"]],
            task, BINDINGS["limits"]["prepare_seconds"], 1 << 20)
        require(phase["returncode"] == 0, "input preparation failed")
        prepared_receipt, prepared_pin, prepared_files = validate_prepared(
            source, prepared, BINDINGS["preparation_active_plan"])
        state["prepared_inputs"] = prepared_pin
        installation = task / "proof-checker"
        phase, _, _ = run_child(
            "install-fixed-lean",
            [str(python), "-I", "-B", str(source / "tools/install_hia_proof_checker.py"),
             "--destination", str(installation)],
            task, BINDINGS["limits"]["install_seconds"], 1 << 20)
        require(phase["returncode"] == 0, "original fixed Lean installation failed")
        lean = installation / "lean-4.19.0-linux/bin/lean"
        lean = lean.resolve(strict=True)
        checker_before = checker_identity(lean, selected, source, installation)
        state["before"]["checker"] = pin(wire(checker_before))
        save_json("lean-support-before.json", checker_before)
        save(EVIDENCE / "installation.json",
             read_file(installation / "installation.json", 16 << 10)[0])
        lean_environment = dict(ENVIRONMENT)
        lean_environment["LEAN_SYSROOT"] = str(lean.parent.parent)
        expected = tuple(BINDINGS["positive_theorems"])
        require(len(expected) == len(set(expected)) == 40,
                "fixed positive declaration count differs")
        path = prepared / "positive.lean"
        require(read_file(path, 1 << 20)[0] == prepared_files["positive.lean"],
                "positive input changed before checker")
        positive_observation, out, err = run_child(
            "lean-positive", [str(lean), str(path)], prepared,
            BINDINGS["limits"]["lean_seconds"], 1 << 20,
            environment=lean_environment)
        positive = validate_kernel_result(positive_observation, out, err,
                                          expected, inventory.dependencies)
        state["positive"] = {"returncode": positive_observation["returncode"],
                             "theorem_count": 40, "dependencies": positive,
                             "source": pin(prepared_files["positive.lean"])}
        for filename, assertion in BINDINGS["controls"]:
            path = prepared / filename
            raw, identity = read_file(path, 1 << 20)
            require(raw == prepared_files[filename],
                    "negative input changed before checker")
            observation, out, err = run_child(
                "lean-" + filename.removesuffix(".lean"), [str(lean), str(path)],
                prepared, BINDINGS["limits"]["lean_seconds"], 1 << 20,
                environment=lean_environment)
            dependency_rows = validate_kernel_result(
                observation, out, err, expected, inventory.dependencies,
                positive=positive, assertion=assertion,
                source_text=raw.decode("utf-8", errors="strict"), source_path=path)
            state["negative_controls"].append({
                "file": filename, "source": identity,
                "returncode": observation["returncode"],
                "intended_rejected_theorem": assertion,
                "theorem_count": 41, "dependencies": dependency_rows,
                "unchanged_positive_40_equal": True,
                "status": "INTENDED_ASSERTION_REJECTED"})
        require(len(state["negative_controls"]) == 4,
                "all four original mapping controls required")
        require(validate_prepared(source, prepared, BINDINGS["preparation_active_plan"])[2]
                == prepared_files, "prepared input set changed during checker runs")
        checker_after = checker_identity(lean, selected, source, installation)
        require(checker_after == checker_before, "original checker/support changed")
        state["after"]["checker"] = pin(wire(checker_after))
        save_json("lean-support-after.json", {
            "same_as_before": True, "complete_identity": state["after"]["checker"]})
        source_after, _ = snapshot(
            source, "source-after", BINDINGS["source"]["commit"],
            BINDINGS["source"]["parent"], BINDINGS["source"]["tree"], source_rows)
        carrier_after, _ = snapshot(
            controller, "carrier-after", args.expected_controller,
            BINDINGS["carrier"]["parent"], carrier_before["tree"])
        tools_after = {name: observed_tool(row["path"])
                       for name, row in tools_before.items()}
        require(source_after == source_before and carrier_after == carrier_before
                and tools_after == tools_before, "sources or hosted tools changed")
        state["after"].update(source=source_after, carrier=carrier_after, tools=tools_after)
        check_time(WORK_END)
        state.update(ok=True, status="SSA_CERTIFICATE_SOUNDNESS_KERNEL_CHECKED",
                     kernel_checked=True,
                     generic_certificate_soundness_kernel_checked=True)
        code = 0
    except BaseException as error:
        state.update(ok=False, status="REJECTED", kernel_checked=False,
                     generic_certificate_soundness_kernel_checked=False,
                     error={"type": type(error).__name__, "message": str(error)})
    # Failure evidence is retained within the original final reserve. Missing
    # after joins are explicit; there is no second attempt or automatic repair.
    try:
        state["wall_seconds_before_finalization"] = time.monotonic() - started
        state["phase_count"] = len(PHASES)
        state["limits"] = BINDINGS["limits"]
        save_json("report.json", state)
        index = artifact_inventory()
        index_pin = save_json("artifact-index.json", index)
        check_time()
        completion = {
            "schema": "hia.audit.selected-ssa-certificate-soundness-completion.v1",
            "returncode": code, "status": state["status"], "ok": state["ok"],
            "report": pin(wire(state)), "artifact_index": index_pin,
            "wall_seconds": time.monotonic() - started,
            "all_final_writes_before_deadline": True,
            "native_execution": False}
        save_json("completion.json", completion)
        check_time()
        print(json.dumps(completion, sort_keys=True), flush=True)
        check_time()
    except BaseException as error:
        code = 1
        # This original failure marker cannot turn a prior partial report into
        # an accepted result. The process returncode and completion must join.
        try:
            check_time()
            save_json("finalization-failure.json",
                      {"status": "REJECTED", "error_type": type(error).__name__})
        except BaseException:
            pass
        print(json.dumps({"status": "FINALIZATION_REJECTED", "returncode": 1,
                          "error_type": type(error).__name__}), flush=True)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller-root", required=True, type=Path)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--task-root", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--approved-plan-sha256", required=True)
    parser.add_argument("--expected-controller", required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--event-ref", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    arguments = parser.parse_args()
    return run(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
