"""Contrastive Covariance Filtering (CCF) for post-hoc LoRA drift repair."""

from ccf_lora.core import (
    CCFConfig,
    CCFRepairer,
    CCFResult,
    GroupStats,
    compute_ccf_filter,
    find_lora_modules,
    repair_lora,
)
from ccf_lora.probes import (
    EncodedProbe,
    ProbeItem,
    encode_probe,
    encode_probes,
    load_no_robots_probes,
    load_probes_jsonl,
)

__all__ = [
    "CCFConfig",
    "CCFRepairer",
    "CCFResult",
    "EncodedProbe",
    "GroupStats",
    "ProbeItem",
    "compute_ccf_filter",
    "encode_probe",
    "encode_probes",
    "find_lora_modules",
    "load_no_robots_probes",
    "load_probes_jsonl",
    "repair_lora",
]

__version__ = "0.1.0"
