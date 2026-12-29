"""Strict native-patch transport wrapper; no execution or recovery authority."""
from record_bridge import inner_quality_result


def inner_patch_result(response, retained, session_id):
    if not (type(session_id) is str and session_id
            and type(response) is dict and type(retained) is dict
            and "cost" not in retained and "session_id" not in retained
            and set(response) == set(retained) | {"cost", "session_id"}):
        raise AssertionError("patch wire keys must be exactly retained keys plus cost and session_id")
    if not (type(response["session_id"]) is str and response["session_id"] == session_id):
        raise AssertionError("patch transport session_id differs from the original session")
    # The unchanged bridge verifies all four cost fields and exact canonical
    # equality of every retained field. No other wrapper field is ignored.
    return inner_quality_result({k: v for k, v in response.items() if k != "session_id"}, retained)
