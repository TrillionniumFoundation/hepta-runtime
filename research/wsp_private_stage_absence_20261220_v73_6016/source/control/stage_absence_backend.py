"""Versioned ordinary SDK observation; never allocate, unassign or run code."""
import uuid
from stage_failure_evidence import need, canonical, digest
from stage_absence_contract import OBS_SCHEMA, ID, verify_observation


def observe_original_endpoint(backend, scope, *, now):
    account = backend.account
    need(account.get("status") == "authorized" and isinstance(account.get("account_email"), str)
         and digest(("colab:" + account["account_email"].strip().casefold()).encode())
             == scope["account_identity_sha256"], "STAGE_ABSENCE_AUTH_ACCOUNT_UNVERIFIED")
    from colab_cli.client import (Accelerator, Shape, Variant, GetAssignmentResponse,
                                  uuid_to_web_safe_base64)
    notebook = uuid.UUID(scope["notebook_hash"])
    spec = scope["requested_spec"]
    started = now()
    # A scoped official GET cannot allocate. Its typed no-assignment result
    # must echo notebook, variant and accelerator; shape is request-bound.
    response = backend.client._get_assignment(notebook, Variant[spec["variant"]],
                                              Accelerator[spec["accelerator"]], Shape[spec["shape"]])
    need(isinstance(response, GetAssignmentResponse)
         and response.nbh == uuid_to_web_safe_base64(notebook)
         and response.acc.casefold() == spec["accelerator"].casefold()
         and response.variant.value == spec["variant"], "STAGE_ABSENCE_SCOPED_GET_NOT_ABSENT")
    inventory = list(backend.assignments())
    need(len(inventory) <= 64, "STAGE_ABSENCE_INVENTORY_CAP")
    endpoints = [item.endpoint for item in inventory]
    need(all(isinstance(x, str) and ID.fullmatch(x) for x in endpoints)
         and len(endpoints) == len(set(endpoints)), "STAGE_ABSENCE_INVENTORY_SCHEMA")
    need(scope["endpoint"] not in endpoints, "STAGE_ABSENCE_ORIGINAL_ENDPOINT_PRESENT")
    count = backend.client.get_consumption_user_info().assignments_count
    need(type(count) is int and count == len(endpoints), "STAGE_ABSENCE_INVENTORY_COUNT_CONFLICT")
    value = {"schema": OBS_SCHEMA, "scope": scope, "scope_sha256": digest(canonical(scope)),
             "read_started_at": started, "observed_at": now(), "response_type": "GetAssignmentResponse",
             "notebook_identity_verified": True, "variant_accelerator_identity_verified": True,
             "request_spec_bound": True, "shape_echo_available": False, "account_identity_verified": True,
             "provider_read_count": 3, "assignment_endpoint_ids_unique": True,
             "assignment_list_count": len(endpoints), "consumption_assignment_count": count,
             "original_endpoint_count": 0, "global_account_idle_claimed": False,
             "remote_mutation_performed": False}
    verify_observation(value, scope, now())
    return value
