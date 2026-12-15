"""Authoritative per-phase bounds. Source constants only; no runtime probe."""
PHASE_LIMITS = {
    "QUALIFY": dict(memory_bytes=512*1024**2, CPU_seconds=10,
                    science_seconds=12, alarm_seconds=15,
                    owner_wait_seconds=18, owner_reap_seconds=2),
    "A": dict(memory_bytes=1024**3, CPU_seconds=180,
              science_seconds=210, alarm_seconds=225,
              owner_wait_seconds=235, owner_reap_seconds=5),
    "B": dict(memory_bytes=2*1024**3, CPU_seconds=300,
              science_seconds=330, alarm_seconds=345,
              owner_wait_seconds=355, owner_reap_seconds=5),
}
OUTPUT_FREE_BYTES = 384*1024**2
OUTPUT_FILE_BYTES = 48*1024**2
OUTPUT_PHASE_BYTES = 256*1024**2
THREAD_KEYS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
               "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "BLIS_NUM_THREADS")
WORK_CAPS = {
    "original_A_roles": 197, "original_A_bytes": 46478451,
    "original_B_roles": 226, "original_B_bytes": 186402025,
    "soft_queries": 64, "model_training_updates": 64,
    "soft_policy_calls": 2048, "soft_policy_state_rows": 964224,
    "soft_exp_operands": 5785344, "soft_value_gradient_passes": 4096,
    "soft_value_gradient_state_updates": 1928448, "soft_edge_visits": 2079104,
    "proposal_scalar_conversions": 336160,
    "hard_positions": 12, "reference_value_passes": 768,
    "reference_value_updates": 361584,
    "original_Actor_calls": 45198, "physical_candidates": 2,
    "candidate_value_passes": 128, "candidate_value_updates": 60264,
    "candidate_risk_passes": 128,
    "qualification_checks": 12, "qualification_value_gradient_calls": 29,
    "qualification_state_updates": 99, "qualification_state_updates_cap": 113,
    "qualification_mock_Adam_updates": 64,
}
