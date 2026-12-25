# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A fixed decoder profile is durably bound through the existing owner namespace.

The base owner still owns all parameter transactions and crash semantics. This
adapter permits no profile transition, so restoring 159 zero words means the
analytic_terminal_only parent, never original E6.
"""
import json
from parameter_contract import (PARAMETERS, PARENT_SHA, WORDS, canonical, digest,
                                 policy_identity)
from wsp_parameter_owner import OwnerRejected, SnapshotOwner, wire

CONTROL_SHA = "fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d"
NAMESPACE = "risk159/analytic_terminal_only/"+CONTROL_SHA


class FixedRisk159Owner(SnapshotOwner):
    def __init__(self, database, backend, *, quality_validator, control_profile):
        profile = json.loads(canonical(control_profile))
        if digest(profile) != CONTROL_SHA:
            raise OwnerRejected("E_RISK159_PROFILE", "exact frozen control profile required")
        self.control_profile = profile
        super().__init__(database, backend, quality_validator=quality_validator)
        try:
            self.bind_identity(NAMESPACE)
        except BaseException:
            self.close()
            raise

    def _profile_guard(self, expected=None):
        if digest(self.control_profile) != CONTROL_SHA:
            raise OwnerRejected("E_RISK159_PROFILE", "control profile changed after binding")
        identity = self.identity()
        if identity["namespace"] != NAMESPACE:
            raise OwnerRejected("E_RISK159_PROFILE", "persistent owner belongs to another control profile")
        if expected is not None and wire(expected.get("owner_identity")) != wire(identity):
            raise OwnerRejected("E_RISK159_OWNER", "different physical parameter owner")
        return identity

    def initialize(self, artifact):
        self._profile_guard()
        if artifact.get("sha256") != PARENT_SHA:
            raise OwnerRejected("E_RISK159_PARENT", "initial residual must be the frozen 159 positive-zero words")
        head = super().initialize(artifact)
        assert head["byte_length"] == WORDS*8
        return head

    def inspect(self):
        head = super().inspect()
        self._profile_guard(head)
        if head["byte_length"] != WORDS*8:
            raise OwnerRejected("E_RISK159_SHAPE", "owner does not contain the declared 3x53 tensor")
        return head

    def stage(self, key, expected, lease, edits, *, candidate_sha256, control_profile_sha256):
        self._profile_guard(expected)
        if control_profile_sha256 != CONTROL_SHA:
            raise OwnerRejected("E_RISK159_PROFILE", "parameter edits cannot change the decoder profile")
        if candidate_sha256 not in {v[1] for v in PARAMETERS.values()}:
            raise OwnerRejected("E_RISK159_CANDIDATE", "candidate was not frozen before evaluation")
        if expected["artifact"]["sha256"] != PARENT_SHA or expected["byte_length"] != WORDS*8:
            raise OwnerRejected("E_RISK159_PARENT", "edit parent is the fixed analytic-terminal zero residual")
        return super().stage(key, expected, lease, edits, candidate_sha256=candidate_sha256)

    def decide(self, key, expected, decision_artifact):
        self._profile_guard(expected)
        return super().decide(key, expected, decision_artifact)

    def combined_policy(self, head=None):
        head = self.inspect() if head is None else head
        self._profile_guard(head)
        return policy_identity(self.control_profile, head["artifact"]["sha256"])
