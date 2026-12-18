# Exact-head dev gate discovery

Target source: `ea660eb7ab4fa0d5da88c728e6cb8288c4ef876b`, the source proposal in Runtime draft PR #477. This record concerns access to the repository-prescribed `dev` environment; it is not a build or test result.

The read-only probe began at `2026-12-17T16:32:08.524163+00:00`. The available runtime host listing returned `ai395`, `desktop`, `mac`, `main`, `pocket4`, `rog` and `x230`; it had no entry named `dev`. That listing does not establish whether some unobserved machine or configuration has a development host.

The existing Mac and ROG SSH configurations were queried with `ssh -G dev`. Both retained the literal hostname `dev` on port 22. The same already configured environments then attempted one bounded read-only SSH probe each, using `BatchMode=yes`, `StrictHostKeyChecking=yes` and an eight-second connection timeout. Both attempts exited 255 at DNS resolution. Mac reported `Could not resolve hostname dev: nodename nor servname provided, or not known`; ROG reported `Could not resolve hostname dev: Temporary failure in name resolution`.

Consequently, neither attempt reached a dev server, so its disk, memory, pinned Rust/nextest installations and exact source checkout could not be observed. No build, lint, full test, release build or source synchronization was started. No host, SSH, authentication or control-plane configuration was changed. There was no retry of the DNS probe.

The durable process was started as Mac job `1a284d8ae7e-774e-293a`. One later process-output read itself returned `direct SSH cancelled or original deadline expired; no automatic retry`. The original completed receipt was then read directly from its retained file with the file API; the probe was not restarted. `DEV_DISCOVERY.json` preserves that receipt byte for byte (4,738 bytes; SHA-256 `0c75948c0bbb930bbcc490dc24c9a496d01c6aa5e159948f992a61bc7a07ae7c`).

The full gates listed in the source proposal therefore remain **pending because dev is unreachable through the observed configurations**. The earlier isolated ROG build, two scoped Rust tests and synthetic native integration remain valid within their recorded scope; they are not the repository-prescribed complete dev qualification. Resolving this blocker requires an existing reachable, authorized dev endpoint or an explicitly reviewed alternative validation environment. This record does not create such an endpoint or grant deployment authority.
