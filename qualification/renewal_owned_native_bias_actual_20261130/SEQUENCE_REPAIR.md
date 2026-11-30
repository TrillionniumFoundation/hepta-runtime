# DRAFT controller-sequence repair

The original frozen source is preserved at `517378e68e033c50aba80cedf44a2952d12c1e75`. This source authenticates the small shared controller-sequence helper, closes and reaps the original controller before starting the foreign owner, and caches actual close receipts for final cleanup. After the original owner is closed, failure handling checks its already retained inverse bytes without attempting to impersonate that owner.

The full byte/scientific and quality contracts are unchanged. The tested outer owner, entry and artifact bodies are unchanged, including the exact required gate-name set. A new informational first-shutdown receipt accompanies the original final gate; uncertain closure raises before any next controller starts. The source and owner protocols deliberately remain DRAFT, so this commit cannot execute an original-model trial.

The original actual trial FAILED after its native Plan and full inverse completed. It must not be scientifically rerun. Only a separately frozen immutable-state/foreign-refusal continuation can fill the unobserved final checks.

See [the executed public lifecycle qualification](../renewal_native_owner_sequence_20261130/README.md). It used the unchanged real Runtime ELF and original MCP helper, three empty-state controller processes and zero model calls. It is not an original-model qualification, a cross-restart owner transfer, or a quality/adoption grant.
