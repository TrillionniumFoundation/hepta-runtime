# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A bounded fixture failure predicate; no real-model quality authority."""
from copy import deepcopy
from recovery_contract import canonical,sha,tensor_sha


class FrozenFailureGate:
    def __init__(self,policy,*,after_dispatch=None,verdict_mutator=None):
        self.policy=deepcopy(policy);self.calls=0
        self.after_dispatch=after_dispatch;self.verdict_mutator=verdict_mutator

    def __call__(self,context,evidence,current_bodies):
        self.calls+=1
        expected=dict(schema="hepta.wsp.synthetic-post-publication-failure.v1",
            owner_sha256=context["owner_sha256"],contract_sha256=context["contract_sha256"],
            generation=context["generation"],manifest_sha256=context["manifest_sha256"],
            control_sha256=context["control_sha256"],quality_contract_sha256=context["quality_contract_sha256"],
            evaluator_sha256=self.policy["evaluator_sha256"],dataset_sha256=self.policy["dataset_sha256"],
            reason=self.policy["reason"],tensor_sha256=self.policy["known_failure_tensor_sha256"])
        valid=(context["scope"]=="isolated-synthetic-recovery"
            and context["trigger_policy_sha256"]==sha(canonical(self.policy))
            and canonical(evidence)==canonical(expected)
            and tensor_sha(current_bodies)==self.policy["known_failure_tensor_sha256"])
        if self.after_dispatch is not None:self.after_dispatch()
        result=dict(schema="hepta.wsp.bound-failure-verdict.v1",context_sha256=sha(canonical(context)),
            confirmed=bool(valid),reason="frozen-failure-observed" if valid else "failure-evidence-mismatch",
            scope="isolated-synthetic-recovery")
        if self.verdict_mutator is not None:self.verdict_mutator(result)
        return result
