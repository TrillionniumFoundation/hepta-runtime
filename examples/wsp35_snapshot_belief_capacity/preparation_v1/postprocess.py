"""Exact WSP29 certificate ordering applied to one already returned numerical result.

Derived from the frozen diagnose.py by replacing its single numerical call with
an explicit result argument. This module imports no solver or model.
"""
from fractions import Fraction as F
import certificate as cert

def alias_summary(conflicts,metadata):
    total=same_law=same_context=0
    for group in conflicts:
        total+=group["opposite_pairs"]
        for field in ("law","context_sha256"):
            left={};right={}
            for i in group["negative_indices"]:
                key=metadata[i][field];left[key]=left.get(key,0)+1
            for i in group["positive_indices"]:
                key=metadata[i][field];right[key]=right.get(key,0)+1
            count=sum(v*right.get(k,0) for k,v in left.items())
            if field=="law":same_law+=count
            else:same_context+=count
    return dict(conflicting_feature_groups=len(conflicts),opposite_label_pairs=total,
        same_law_pairs=same_law,cross_law_pairs=total-same_law,
        same_full_state_task_and_mask_pairs=same_context,
        first_pair_row_indices=None if not conflicts else list(conflicts[0]["pair"]),
        mathematical_feature_equality=True,signed_zero_values_identified=True,
        original_shared_value_problem_impossibility_claim=False)


def diagnose_fixed(features,labels,metadata,width,protocol,parent_beta,numeric_result):
    G=cert.rows(features,labels,width)
    if len(metadata)!=len(G):raise ValueError("metadata extent mismatch")
    if not G:
        return dict(status="vacuous_no_strict_targets",strict_rows=0,width=width,
            normalized_optimum_exact="1",solver=dict(solver_calls=0),
            capability_claim=False,original_shared_value_problem_impossibility_claim=False),{}
    conflicts=cert.alias_groups(features,labels)
    aliases=alias_summary(conflicts,metadata)
    alias_report=alias_lambda=None
    if conflicts:
        alias_report,alias_lambda=cert.alias_witness(G,conflicts[0]["pair"],width)
    parent_report,parent_witness=cert.positive(G,parent_beta,width)
    beta,marginals,search=numeric_result
    primal,primal_witness=cert.positive(G,beta,width)
    approximate,dual_extraction=cert.normalized_marginals(marginals,len(G))
    dual_report=None if approximate is None else cert.verify_lambda(G,approximate,width)
    upper=F(1) if dual_report is None else F(dual_report["normalized_upper_exact"])
    positive_candidates=[("original_parent_B",parent_report,parent_witness),
                         ("returned_LP_binary64_beta",primal,primal_witness)]
    good=[x for x in positive_candidates if x[1].get("strict_positive",False)]
    lower=max(F(x[1]["normalized_lower_exact"]) for x in positive_candidates)
    negative=alias_report;negative_lambda=alias_lambda
    negative_origin="two_row_exact_alias" if alias_report is not None else None
    reconstruction=dict(attempted=False)
    reconstructed=None
    if negative is None and dual_report is not None and dual_report["unbounded_nonseparability_proved"]:
        negative,negative_lambda,negative_origin=dual_report,approximate,"exact_normalized_solver_dual"
    if negative is None and not good and approximate is not None:
        reconstruction,reconstructed=cert.reconstruct_once(G,approximate,width,protocol["reconstruction_limits"])
        reconstruction=dict(reconstruction,attempted=True)
        if reconstruction["certified"]:
            negative=cert.verify_lambda(G,reconstructed,width)
            negative_lambda=reconstructed;negative_origin="single_exact_support_reconstruction"
    if negative is not None:
        upper=min(upper,F(negative["normalized_upper_exact"]))
    if good and negative is not None:
        raise AssertionError("positive and exact negative certificates contradict")
    if lower>upper:raise AssertionError("exact normalized lower exceeds upper")
    status=("strictly_affine_separable" if good else
            "not_strictly_affine_separable" if negative is not None else "unresolved")
    public_aliases={k:v for k,v in aliases.items() if k!="first_pair_row_indices"}
    public_reconstruction={k:v for k,v in reconstruction.items() if k!="pivot_columns"}
    public=dict(status=status,strict_rows=len(G),width=width,aliases=public_aliases,
        original_parent_direction=parent_report,positive_certificate=primal,
        positive_certificate_sources=[x[0] for x in good],
        negative_certificate=negative,negative_certificate_source=negative_origin,
        exact_G_sha256=cert.digest([[str(v) for v in row] for row in G]),
        solver=search,dual_extraction={k:v for k,v in dual_extraction.items() if k!="support"},
        approximate_dual_verification=dual_report,exact_reconstruction=public_reconstruction,
        normalized_lower_exact=str(lower),normalized_upper_exact=str(upper),
        normalized_gap_exact=str(upper-lower),
        normalization_box_is_edit_budget=False,
        upper_positive_does_not_prove_nonseparability=True,
        unbounded_impossibility_requires_exact_zero_stationarity=True,
        installed_B=False,complete_policy_value_claim=False,
        original_shared_value_problem_impossibility_claim=False,new_holdout=False)
    witness=dict(parent=parent_witness,returned_beta=primal_witness,
        approximate_lambda=None if approximate is None else [str(v) for v in approximate],
        reconstructed_lambda=None if reconstructed is None else [str(v) for v in reconstructed],
        certified_negative_lambda=None if negative_lambda is None else [str(v) for v in negative_lambda],
        exact_support=dual_extraction.get("support"),alias_pair=aliases["first_pair_row_indices"])
    return public,witness

