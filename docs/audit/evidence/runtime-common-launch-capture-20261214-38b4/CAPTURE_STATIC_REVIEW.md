{
  "schema": "hepta.audit.runtime-cgroup-launch-source-review.v1",
  "reviewed_source": {
    "base": "05205a89d99cfd6686a15e7e82f83e817a2c354a",
    "jobs": {
      "bytes": 188588,
      "sha256": "eb0bd4c0ffa34f55c8a1768d357487fb9f66f331ef4942d5a37b086c6f531f20",
      "method": "reconstructed from complete exact base plus all patch hunks; final hash equals staged source"
    },
    "entry": {
      "bytes": 22115,
      "sha256": "862a858c89c6d74adc28e0b4b52e7f876eef4bbed4033a2e91384766ec068ba0"
    },
    "terminal": {
      "bytes": 17537,
      "sha256": "a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444"
    },
    "tests": {
      "bytes": 30207,
      "sha256": "1edd0f9f9eb98715895167c8c583b63c487a83f9e202d94695bf4606da94bb02"
    },
    "patch": {
      "bytes": 30522,
      "sha256": "6895221667991d042d11e53de2fbbd99118bfbc11af783173b49a379795b943a"
    }
  },
  "verdict": "NO_NEW_STATIC_BLOCKER_WITHIN_NARROW_LAUNCH_SCOPE",
  "checks": [
    {
      "id": "original_owner_precedes_capture",
      "basis": "jobs.rs:2784-2812 holds original owner lock and fsyncs both owner-intent/started before capture; original identity is passed unchanged."
    },
    {
      "id": "cgroup_durable_before_only_spawn",
      "basis": "jobs.rs:2884-2926 validates integer protocol, captures actual systemd cgroup and atomic file+directory fsync, then entry receipt, cancellation and deadline checks, then sole existing Popen."
    },
    {
      "id": "same_finite_deadline",
      "basis": "hia_worker_entry.py:333-341 computes original deadline once; jobs.rs:2886,2890,2910,3113 reuse it. Added capture and both receipt barriers consume it."
    },
    {
      "id": "failure_stays_unlaunched",
      "basis": "Missing protocol/capture/publication error reaches existing prelaunch terminal error path, no Popen. Finally closes selected descriptors and cwd owner."
    },
    {
      "id": "selected_systemd_only",
      "basis": "jobs.rs:3431-3434 adds retained/hardened unit properties only for selected;3455 refuses detached fallback even when configured. No new retry/owner creation path."
    },
    {
      "id": "unselected_behavior_preserved",
      "basis": "All added launch/capture/embedding/property changes conditional on selected request. Existing detached fallback retained for unselected; no unselected function body modified."
    },
    {
      "id": "sealed_entry_and_stdin_unchanged",
      "basis": "hia_worker_entry.py complete bytes unchanged at862a...68ba0; original sole Popen descriptor/stdin block untouched."
    },
    {
      "id": "terminal_module_same_v2",
      "basis": "Complete new file matches previously reviewed17537B/a86957...4444 exactly; success rejects timed_out/cancelled. Concatenated helper function/class names do not collide with entry, runner or private-directory helpers."
    },
    {
      "id": "scope_and_authority_not_expanded",
      "basis": "This patch does not wire private observation, ledger RELEASE, retirement or deletion. observer outputs expressly deny those authorities."
    }
  ],
  "qualification": {
    "original_source_result": {
      "command": {
        "argv": [
          "/usr/bin/python3",
          "-B",
          "/home/REDACTED_OPERATOR/hia-audit-38b4-20261211/evidence/runtime/root-cgroup-launch-integration-38b4-v1/src/mcp/runtime/hia_worker_entry_tests.py"
        ],
        "elapsed_ns": 180521645,
        "returncode": 0,
        "stderr": {
          "bytes": 2195,
          "sha256": "f473ff5eca30ee056c1b3a3ee9ac2e1ee6bf1dd4e91ec1cd37ef082654ce266a"
        },
        "stdout": {
          "bytes": 0,
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "timeout_seconds": 60
      },
      "files": {
        "src/mcp/runtime/hia_worker_entry.py": {
          "bytes": 22115,
          "sha256": "862a858c89c6d74adc28e0b4b52e7f876eef4bbed4033a2e91384766ec068ba0"
        },
        "src/mcp/runtime/hia_worker_entry_tests.py": {
          "bytes": 30207,
          "sha256": "1edd0f9f9eb98715895167c8c583b63c487a83f9e202d94695bf4606da94bb02"
        },
        "src/mcp/runtime/hia_worker_terminal.py": {
          "bytes": 17537,
          "sha256": "a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444"
        },
        "src/mcp/runtime/jobs.rs": {
          "bytes": 188588,
          "sha256": "eb0bd4c0ffa34f55c8a1768d357487fb9f66f331ef4942d5a37b086c6f531f20"
        }
      },
      "fixture_source": {
        "binding_rows": 3,
        "bytes": 680233,
        "compiled_Rust_all_three": false,
        "path": "/home/REDACTED_OPERATOR/hia-audit-38b4-20261211/evidence/runtime/core06-release-stdin-38b4/source-controls-v1/control-input.json",
        "sha256": "886511088150b488ad64e0bb20930a99d0bc121d855c26a77a9102545dbb04a3",
        "unchanged": true
      },
      "scope": "actual selected-entry launch AST controls; unchanged three original standalone stdin fixtures; no native Worker or lease operation; compiled Rust variants remain pending",
      "source_unchanged": true,
      "status": "SOURCE_CONTROLS_PASS"
    },
    "reviewer_started_tests": false,
    "reviewer_started_native": false,
    "compilation_not_claimed": true,
    "real_selected_worker_cgroup_integration_not_yet_qualified": true
  },
  "remaining": [
    "Actual compiled selected Worker/systemd launch and descriptor-relative observation integration remain separate gates; 12 source controls isolate the cgroup function and do not themselves execute that full composition.",
    "Successful retained unit profile only; old selected jobs without origin and failed/cancelled/timed-out jobs remain held. No RELEASE/GC authority is inferred.",
    "The retained-unit lifecycle depends on trusted kernel/systemd/operator and configured user namespace; it is not hostile same-UID containment."
  ],
  "nonblocking_control_coverage": [
    "New source controls exercise actual supervisor Popen AST and capture failure/deadline boundaries, but do not execute START_CODE's systemd command construction/no-fallback branch. Read-only review finds the branch correct; meaningful original selected-systemd qualification should observe it."
  ]
}
