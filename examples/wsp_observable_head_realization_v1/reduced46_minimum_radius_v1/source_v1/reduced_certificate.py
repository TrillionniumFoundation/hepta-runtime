"""Use the original exact radius certificate; qualify its relaxation scope."""
from fractions import Fraction as F
from capture_io import need
from radius_certificate import certify
def make_certificate(data,solver,counts,check):
    cert=certify(data,solver,counts,check)
    cert["new_problem"]="Preselected 46-row relaxation of the original 18655 comparisons"
    cert["bound_direction"]="reduced optimum <= full optimum; only a valid dual lower bound transfers"
    cert["reduced_primal_used_as_full_feasible_point"]=False
    cert["candidate_encoding_or_selection"]=False
    cert["all_F64_program_exclusion"]=False
    cert["original_ROW_membership_provenance"]="fixed independent-audit export, not a new row search"
    for entry in cert["support"]:
        index=entry["row"];need(type(index) is int and 0<=index<46,"reduced dual row index")
        entry["reduced_row"]=index;entry["original_row"]=data["rows"][index].original_row
    if cert["kind"]=="TRIVIAL_RHO_GE_ZERO":
        cert["closed_label_radius_lower_exact"]="0"
        cert["closed_lower_attained_is_not_asserted"]=True
        return cert
    beta=F(cert["beta_exact"]);norm=F(cert["q_L1_exact"]);strict=F(cert["strict_support_mass_exact"])
    s0=-beta;uniform=F(1,65536)-beta
    need(norm>=0 and strict>=0,"exact nonnegative norm/strict mass")
    cert["closed_label_numerator_exact"]=str(s0)
    cert["closed_label_radius_lower_exact"]=None if norm==0 and s0>0 else str(max(F(0),s0/norm) if norm else F(0))
    cert["strict_first_index_has_open_boundary"]=bool(norm>0 and strict>0 and s0>=0)
    cert["strict_first_index_open_radius_boundary_exact"]=str(s0/norm) if norm>0 and strict>0 and s0>=0 else None
    cert["uniform_zero_q_case"]=("NO_FINITE_RADIUS" if uniform>0 else "TRIVIAL_NONNEGATIVE_RADIUS") if norm==0 else "NONZERO_Q_RATIO"
    cert["closed_zero_q_case"]=("NO_FINITE_RADIUS" if s0>0 else "TRIVIAL_NONNEGATIVE_RADIUS") if norm==0 else "NONZERO_Q_RATIO"
    cert["strict_zero_q_exclusion"]=bool(norm==0 and (s0>0 or s0==0 and strict>0))
    cert["uniform_tau_lower_is_not_a_necessary_first_tie_lower"]=True
    cert["actual_F64_pairwise_rounding_envelope_verified"]=False
    return cert
def public_certificate(cert):
    return {k:v for k,v in cert.items() if k not in ("q","support")}
