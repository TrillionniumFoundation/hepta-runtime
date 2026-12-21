"""Pure input-size admission check. Does not change any resource limit."""
BASE_NAMES = frozenset(("model.safetensors", "rl_agent_config.json", "encoder/config.json",
                        "tokenizer/tokenizer.json", "tokenizer/tokenizer_config.json"))
ARTIFACT_CAP = 32 * 1024 * 1024


def resource_file_preflight(base_files, artifact_cap, limits, infinity=-1):
    if not isinstance(base_files, dict) or set(base_files) != BASE_NAMES:
        raise ValueError("Exact five-file base declaration required")
    if type(artifact_cap) is not int or artifact_cap != ARTIFACT_CAP:
        raise ValueError("Evidence artifact cap remains 32 MiB")
    if type(infinity) is not int or infinity >= 0:
        raise ValueError("Explicit platform infinity sentinel required")
    if not isinstance(limits, (tuple, list)) or len(limits) != 2:
        raise ValueError("Observed soft and hard file limits required")
    for value in limits:
        if type(value) is not int or (value < 0 and value != infinity):
            raise ValueError("Invalid observed file limit")
    soft, hard = limits
    if hard != infinity and (soft == infinity or soft > hard):
        raise ValueError("Inconsistent observed soft/hard limits")
    sizes = {}
    for name, entry in base_files.items():
        if not isinstance(entry, dict) or type(entry.get("size")) is not int or entry["size"] <= 0:
            raise ValueError("Positive exact base file size required")
        sizes[name] = entry["size"]
    required = max([artifact_cap, *sizes.values()])
    blocked = sorted(name for name, size in sizes.items()
                     if (soft != infinity and size > soft) or (hard != infinity and size > hard))
    artifact_blocked = ((soft != infinity and artifact_cap > soft)
                        or (hard != infinity and artifact_cap > hard))
    return {"schema": "hepta.laya.file-resource-preflight.v1",
            "observed_rlimit_fsize_soft": soft, "observed_rlimit_fsize_hard": hard,
            "infinity_sentinel": infinity, "required_single_file_bytes": required,
            "declared_base_file_bytes": sizes, "artifact_cap_bytes": artifact_cap,
            "blocked_base_files": blocked, "artifact_cap_blocked": artifact_blocked,
            "eligible_for_file_sizes": not blocked and not artifact_blocked,
            "resource_limits_modified": False,
            "file_bytes_downloaded": 0, "model_forwards": 0,
            "separate_router_policy_approval_still_required": True}
