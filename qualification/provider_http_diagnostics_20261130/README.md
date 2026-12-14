# Typed provider errors: isolated diagnostics patch

The router used to discard safe typed provider error details, so an exact HTTP 403 / PERMISSION_DENIED / kernels.get response became only HTTP_ERROR. This patch keeps a fixed allowlist of HTTP status, API status, RPC action, the two observed permission names, and a boolean effect-uncertainty field. It preserves the existing bounded log-cursor rule.

Only Launcher.call, Router.effect and Router.observe_locked change. All other function ASTs were checked identical. Actual network endpoints, authentication, account selection, source envelopes, state-transition predicates, retry behavior and deployed files are unchanged.

Twenty manufactured controls exercised the actual isolated patched methods with stubs. They cover exact 403 retention, disclosure rejection, strict type handling, cursor behavior, successful observation behavior, and preservation of the original UNKNOWN submission when a later read-only request fails. All passed. Whole preparation plus controls consumed 0.042712444 CPU seconds and 0.047300881 wall seconds. There were no provider calls, real child processes, credential reads or model calls.

The original submission outcome remains UNKNOWN. The 403 describes a later read-only GetKernel observation; its remote_effect_unknown=false is not evidence that the earlier submission did nothing. This source patch does not grant access, recover remote state, repair an account or authorize resubmission. It is not deployed.

This bundle includes the original diff, control source, protocol and observed control/owner result bytes. The executed builder contained fixed private host paths and is therefore not published. Its exact SHA256 was 77d8977883d02392eae286c713569076dc94db0e01a1ccd77ac0c0c6e084aa21. The portable builder changes only those two path constants to explicit argv inputs and adds the required sys import. It was not executed in the recorded qualification; do not replace the original executed-source identity with the projection's identity.

The pinned original router source is SHA256 b689d8888c2eea536d8aa28a5c5bac86869f4dfed4c1996121cdb607ac9f47e8 (79594 bytes). The qualified patched source is SHA256 6705d11f3a41f06763e95a68cbc22f1d518a559e213ca6e37848292b39ac13b5 (81526 bytes). The complete private evidence retains both.

## Review and reproduction boundary

The diff targets an explicitly supplied copy of the pinned router source. The portable builder receives that original file and a new isolated output directory as arguments; it verifies the source hash and constructs the proposed copy. It never writes back to the original file. The recorded twenty-control qualification used the original private-path builder with the hash above. The portable projection has not been executed in that recorded run.

This pull request contains research artifacts only. It changes no deployed router, Runtime API, account configuration, permission check, retry rule or scientific experiment. Production integration and its own gates remain a separate owner decision.
