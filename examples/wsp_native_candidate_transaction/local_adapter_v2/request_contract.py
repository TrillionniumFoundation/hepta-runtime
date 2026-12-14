"""Strict WeightCallParams-shaped local envelope; hashes are not permission."""
import re
from support import canonical, digest, keys, need, parse, sha

PROFILE = "fit53-retained-f64-local-v1"
SCHEMA = "hepta.weight.local-hia-retained-request.v1"
RECIPES = ("q26_wsp32_current_profile", "b35_fourarm_v4_allstate_non_drop")
IDENTITIES = ("code_sha256", "tensor_map_sha256", "data_manifest_sha256",
              "objective_sha256", "dependency_manifest_sha256")


def envelope(raw):
    request = parse(raw, 65536)
    keys(request, ("session_id", "request_id", "op", "params"))
    need(isinstance(request["session_id"], str) and
         re.fullmatch(r"ws_[0-9a-f]{24}", request["session_id"]) is not None,
         "SESSION_SPELLING")
    digest(request["request_id"])
    operation = request["op"]
    need(operation in ("patch", "query"), "LOCAL_OPERATION_NOT_SUPPORTED")
    params = request["params"]
    common = ("schema", "profile_id", "registry_sha256")
    if operation == "patch":
        keys(params, common + ("recipe_id", "input_binding_sha256", "parent_artifact_sha256",
             "expected_goal_sha256", "identity", "feature_pipeline_manifest_sha256", "training"))
        need(params["recipe_id"] in RECIPES, "UNREGISTERED_RECIPE")
        for name in ("input_binding_sha256", "parent_artifact_sha256", "expected_goal_sha256",
                     "feature_pipeline_manifest_sha256"):
            digest(params[name])
        keys(params["identity"], IDENTITIES)
        for value in params["identity"].values():
            digest(value)
        need(params["identity"]["objective_sha256"] == params["expected_goal_sha256"],
             "OBJECTIVE_IDENTITY_DISAGREES")
        keys(params["training"], ("policy",))
        need(params["training"]["policy"] == "inference_only", "TRAINING_NOT_ADMITTED")
    else:
        keys(params, common + ("target_request_id", "expected_request_sha256"))
        digest(params["target_request_id"])
        digest(params["expected_request_sha256"])
    need(params["schema"] == SCHEMA and params["profile_id"] == PROFILE,
         "LOCAL_PROFILE_SCHEMA")
    digest(params["registry_sha256"])
    return {"request": request, "raw": raw, "raw_sha256": sha(raw),
            "canonical_sha256": sha(canonical(request))}


def bind_to_profile(parsed, profile):
    """Profile has already passed independent local owner admission."""
    request, params = parsed["request"], parsed["request"]["params"]
    need(request["session_id"] == profile["session_id"], "PROFILE_SESSION_MISMATCH")
    need(params["registry_sha256"] == profile["registry_sha256"], "REGISTRY_IDENTITY_MISMATCH")
    if request["op"] == "patch":
        recipe = profile["registry"]["recipes"][params["recipe_id"]]
        expected = {
            "input_binding_sha256": profile["input_binding_sha256"],
            "parent_artifact_sha256": recipe["parent_triplet"][0],
            "expected_goal_sha256": recipe["goal_sha256"],
            "feature_pipeline_manifest_sha256": profile["pipeline_sha256"],
            "identity": recipe["identity"],
        }
        need(all(params[k] == value for k, value in expected.items()),
             "REGISTERED_REQUEST_BINDING_MISMATCH")
        parsed = dict(parsed, recipe=recipe, recipe_id=params["recipe_id"])
    return parsed
