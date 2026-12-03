# Explicit two-host fresh Agent observer

This is a separate observer profile for a provider running on Desktop and the original installed HIA MCP service running on ROG. The original local-only fresh-Agent driver, loaded-byte observer, runtime sources, Hepta sources, installation paths, and cold-build authority remain unchanged.

## Current executable scope

`tests/hia_current_native_remote_agent.py` provides original-gated service preparation, public-only remote admission, provider/SSH identity preparation, and byte-preserving stdio forwarding. It does **not yet dispatch a model or grant fresh-Agent qualification**. PREPARED and TRANSPORT_CONTROL_PASS are deliberately distinct from an Agent PASS.

The service preparation requires the original successful parent report, exact Runtime/Hepta commits, matching physical cold inputs, complete package/depot inventory, and all original installed roles. It preserves the original parent, installation, compiler and service paths. Only a fresh isolated controller state directory is created as in the original fresh-Agent profile.

The provider preparation requires the actual local official Codex 0.144.1 ELF and its expected SHA-256. SSH is a separately identified transport executable. The existing route uses strict host-key checking, no agent forwarding, no proxy commands or local commands, and only an explicitly checked C locale may be forwarded. Authentication state is not copied to another host.

Remote observer bytes are SHA-256 checked by the explicit SSH bootstrap before execution. Both ends retain original MCP bytes, with full forwarded-byte counts, request-ID guards, queue bounds and cleanup checks. The prepared product source and original installation authority cannot be replaced with a synthetic fixture or a transport-control peer.

## Controls

Run the new component suite with an approved interpreter:

```sh
python -I -B tests/test_hia_current_native_remote_agent.py
```

Eleven controls passed on actual Desktop Python 3.12.14 and ROG Python 3.14.4. They cover complete raw-byte comparison, pending/partial forwarding rejection, original source/installation/argv binding, private-environment separation, exact Git source input, ordinary-file custody, remote bootstrap identity, SSH argument quoting, locale allowlisting, and refusal to promote transport readiness to Agent qualification.

A separate no-model wire control actually crossed Desktop → ROG over the selected SSH route. Its three JSON-RPC requests and one notification preserved 377 request bytes and 422 response bytes exactly on both hosts. This peer explicitly cannot call product tools. The result establishes finite transport behavior only.

## Remaining full profile work

Actual local provider execution, original remote-service restart/recovery, all eleven native tool calls, and independent final loaded-byte validation must be completed in this distinct two-host profile after a real canonical parent succeeds. The original model wall/wire/call budgets remain unchanged. Model tokens in the original fresh-Agent profile are observed after execution; this is not an inflight hard token bound.

The original local-only profile must never be relabeled as passed by this observer. Model, installed package, restart, rollback, and loaded-byte claims require their own actual evidence.
