"""Public catalog order and retained private MCP ordinal prefix.

The public catalog has twelve tools. SDK metadata and service resource roles
retain their original positions; the slot tool follows those private roles.
This author profile does not select or qualify a native backend.
"""
from tools.generate_hia_mcp_request import tool_names

PUBLIC_TOOLS = (
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
    "hia_rollback", "hia_slot_status",
)


def public_tool_names():
    names = tuple(tool_names())
    if names != PUBLIC_TOOLS:
        raise ValueError("complete twelve-tool catalog order differs")
    return names


def legacy_tool_names():
    # Private prefix only: this is never the advertised public catalog.
    return public_tool_names()[:-1]
