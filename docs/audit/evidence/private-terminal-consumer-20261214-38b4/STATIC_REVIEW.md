{
  "schema": "hepta.audit.runtime-private-terminal-consumer-review-chain.v1",
  "v1": {
    "schema": "hepta.audit.runtime-private-terminal-consumer-review.v1",
    "sources": {
      "runtime_consumer": {
        "blob": "87378014ce38f2861b0b224945d9c2f2061f0c06",
        "bytes": 21213,
        "sha256": "47763afce57e6e76f375492d82381aa160aa1fc3da15abbb1143916f43b2f008"
      },
      "runtime_base": "05205a89d99cfd6686a15e7e82f83e817a2c354a",
      "native_sources": "81635e24f56c18120f7430bece161452324a6718",
      "inspected": [
        "src/mcp/runtime/hia_release_owner.rs",
        "src/mcp/runtime/hia_release_ledger.rs",
        "src/mcp/runtime/hia_release_ledger_transport.py",
        "hepta/hia_installed_release_journal.py",
        "hepta/hia_installed_release_helper_ops.py",
        "hepta/hia_installed_release_ledger_protocol.py",
        "tools/hia_installed_release_ledger_helper.py",
        "tools/generate_hia_installed_release_ledger.py"
      ]
    },
    "status": "SOURCE_REVIEW_WITH_ONE_CONCRETE_RESOURCE_CORRECTION",
    "concrete_findings": [
      {
        "id": "temporary_directory_fd_chains_accumulate",
        "severity": "correctness-resource",
        "basis": "OriginalJob.check repeatedly invokes private_job_directory in the same namespace. Its original implementation appends one held descriptor per component to _hepta_directory_pins. Those newly opened chains are retained until the operation closes. A normal new-proof path traverses roughly twenty-four times; fd consumption scales with both depth and checks, despite only the original chain needing retention.",
        "suggestion": "Preserve the original chain/self.fd. Mark the existing pin-list length, perform the same full current walk and inode/lock checks, and in finally close/remove only this check's appended descriptors. Preserve refusal and original checker semantics.",
        "not_executed": true
      },
      {
        "id": "transport_budget_start",
        "severity": "minor-boundary",
        "basis": "run_transport validates the bounded query before recording started/deadline. Existing private transport starts its clock first.",
        "suggestion": "Record started before validation so all new validation work clearly falls within the unchanged original 15-second budget.",
        "not_executed": true
      }
    ],
    "confirmed_boundaries": [
      "Proof is created O_EXCL with 0600, file fsync, directory fsync, complete readback; partial proof is never replaced or treated as completed.",
      "Proof is under descriptor-bound original job directory, outside the journal's closed six-member inventory.",
      "Full pinned configuration, helper, subject, policy image/source and all seven modules are captured and rechecked; helper OPERATIONS is not modified or invoked as a new RELEASE operation.",
      "BOUND and FENCED use a fresh original cgroup observation; existing proof's full evidence must match apart from monotonic timestamp, which must not move backwards.",
      "RELEASED with the same retained proof only observes and never reapplies RELEASE.",
      "RELEASE uses the original InstalledReleaseJournal.apply_observed under actual journal flock; full lease/body/job/subject/authority binding remains, flags exactly7.",
      "Pending intent is refused before new transition; no automatic recovery, no RETIRE/RECLAIM/references/stop/GC.",
      "Full original deadline is propagated into capture/cgroup/native scope and child cleanup is reserved inside the outer budget. Unknown remains held.",
      "Native policy gives receipt/state-transition evidence, not business success or hostile-operator containment."
    ],
    "still_unqualified": [
      "New Python component execution and actual caller integration have not been run by this reviewer.",
      "The future private Rust caller must derive the whole query from frozen original owner and matched job under retained original locks; this draft alone does not authenticate an arbitrary supplied JSON request.",
      "The existing read-only old-owner observation route must remain distinct from the new private authorized journal update; historical no-origin jobs remain held.",
      "No compiled Rust variants, actual Worker lifecycle, crash continuation or whole release qualification is conferred by this review."
    ],
    "reviewer_started_native": false,
    "reviewer_modified_source": false
  },
  "v2": {
    "source": {
      "blob": "e987ab70a1b67566136b2158514fbf06e2ac1842",
      "bytes": 21607,
      "sha256": "8c4ac37d7b18b53d1b84fb5dc9ec9b444e2bb4919c3ef858267f269b144acd78"
    },
    "complete_delta_bytes": 394,
    "only_originaljob_check_and_budget_start_changed": true,
    "source_review": "NO_NEW_STATIC_BLOCKER_WITHIN_PRIVATE_COMPONENT_SCOPE",
    "findings_closed": [
      {
        "id": "temporary_directory_fd_chains_accumulate",
        "basis": "check records the initial pin-list length, always closes/removes only the newly opened complete path chain in finally, retains the original descriptor chain/self.fd and original full path/inode/lock checks, and rechecks the same deadline after walking."
      },
      {
        "id": "transport_budget_start",
        "basis": "started is captured before validate_query; the same timeout field and same cleanup reservation remain."
      }
    ],
    "unchanged_bytes": "Reconstructing v2 from exact v1 by replacing only these two function changes gives the entire published21607-byte v2 exactly.",
    "reviewer_executed_tests": false,
    "reviewer_executed_native": false,
    "still_pending": [
      "Actual finite FD resource control by root",
      "Actual isolated cgroup and original native policy/journal component composition",
      "Compiled private Rust FrozenOwner/JobRecord/held-lock integration",
      "Actual crash/lost-receipt/restart observation; no automatic pending-intent recovery"
    ]
  }
}
