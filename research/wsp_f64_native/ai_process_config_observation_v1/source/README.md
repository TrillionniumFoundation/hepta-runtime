# AI395 current Runtime configuration observation

Status: NOT_RUN. Root owns the one H request and all subsequent actions.

The AI clean build is actually qualified: 27/27 tests, fmt, strict Clippy, and the operator build passed. The separate current configuration observation found both documented paths absent. This packet therefore inspects only currently visible same-real/effective-UID processes whose executable basename is exactly `hepta-runtime`, and extracts the source-declared `--runtime-config` path. It does not scan home directories, inspect another user's argv, read environment variables or open token/key files.

Configuration JSON is read privately only to calculate whole identity and a narrow capability projection. No full argv or configuration bytes are emitted. A process flag and the current file do not prove what policy a long-lived process originally loaded. No found configuration is automatically selected.

Run the unchanged UNEXECUTED_H_REQUEST.json once. Its source creates one new receipt directory, then reads kernel process metadata and at most 16 bounded config files. No subprocess, SSH connection, signal, native call, model, test or build occurs. If the bounded inventory returns no eligible configuration, that is a current inventory result, not permission to invent a route. The existing operator requires explicit policy and an actual SSH context; a local-backend change would be a separate source-qualified implementation, not an environment substitution.
