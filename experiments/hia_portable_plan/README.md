# Offline HIA target planning

This optional experiment answers a bounded question. Given exact profile
offers for one recorded workload, what is the smallest set of target
profiles covering every supplied slot under the requested evidence policy?

It has no MCP registration, listener, discovery, worker calls, signing or
installation. The caller supplies anonymous slots. Nothing authenticates
their claims. A successful plan grants no execution or delivery authority.

## Replay locally

Use a trusted, clean, already available Hepta checkout at
`a3b05d17d91020620cb13b0b07c62a414d56752e`, its Python dependencies and
an environment without `HEPTA_*` variables. In this directory run

```sh
python3 -IB trial.py --hepta "$ROOT"
python3 -IB plan.py describe --hepta "$ROOT"
```

The trial pins the planner. The planner pins `cover.hepta`, `evidence.json`
and 22 direct inputs in the checkout. These include the development API,
the selector observation and its five underlying reports, the portable
workload and its five product reference reports. The trusted checkout
also supplies the in-process assembler and interpreter and their imports.
This is a scoped reproducibility check, not a validation of all transitive
dependencies.

The main API and Runtime projections are frozen in `evidence.json`.
The trial can independently check either from existing local copies.
Pass `--main-api` with Hepta `632c7a9`'s `hepta/hia_core_api.py` and/or
`--runtime-catalog` with Runtime `28bcc3c` or `2e47ec6`'s
`src/mcp/hia_tool_catalog.json`. The result lists only these extra
checks in `optional_files_checked`. Omitted inputs stay unverified in
that run. Full revision IDs and file SHA-256 digests are in the evidence file.

## What the evidence covers

| Profile | Scalar fixture observations | Portable mix artifact | Main / audit / Runtime label |
| --- | --- | --- | --- |
| linux-x64 | Native | ELF64 object | yes / yes / yes |
| linux-arm64 | QEMU | ELF64 object | yes / yes / no |
| android-arm64 | Physical device, API 36 development shell | JNI shared library, NDK API 26 reference | yes / yes / yes |
| macos-arm64 | Native | Darwin archive | yes / yes / yes |
| ios-arm64 | SDK link only | Darwin device archive | no / yes / no |
| ios-simulator-arm64 | SDK link only | Darwin simulator archive | no / yes / no |
| windows-x64 | PE link and Linux MS ABI caller | COFF library | no / no / no |
| windows-arm64 | No scalar profile | COFF library | no / no / no |

* `scalar` binds all 11 fixed Core v8 fixtures and 868 cases from
  `experiments/hia_device_selector`. The recorded replay covers 77
  objects. A native observation is specific to those fixtures.
* `mix` binds the exact `experiments/hia_portable_agent/mix.hepta`
  source, its assembled Core and the recorded eight-target bundle for
  `a+b-c+d-e+f`. The portable session reported no execution of generated
  code. Product reference hashes and earlier platform checks have a
  separate Core identity. All eight bundle profiles are artifact-only.
* The three label columns project scalar target strings in the two
  Hepta `BUILD_TARGETS` declarations and the Runtime 12-tool catalog's
  `hia_emit` and `hia_verify` result schemas. A result label alone says
  nothing about an available worker, installed backend or application.
  No column transfers scalar observations to a portable library.
* Every observation is historical. The planner does not rebuild target
  products, test devices, infer minimum OS compatibility or qualify apps.

## Query and result

`describe` returns the catalog and two complete example queries.
Pass one example object as UTF-8 JSON on standard input to
`python3 -IB plan.py plan --hepta "$ROOT"`. To build another query, keep
the schema, manifest, workload name and workload digest from that example.

* Pick `scope` from `recorded`, `main_object_label`, `audit_object_label`
  and `runtime_result_label`. Only `recorded` admits the mix family.
* Set `threshold` to `artifact`, `target_native` or `application`.
  The last choice retains the baseline for both families.
* Set `max_targets` to a number from 1 to 8. Supply 1 to 8 `peers`
  with unique integer `slot` values from 1 to 255. Each slot supplies
  1 to 8 distinct alternatives in `offers`. Copy complete `offer` values
  from `catalog.tables[workload][profile]`. A slot may list several
  profiles only if the caller explicitly permits each alternative.
* Each offer binds the workload, name, target triple, artifact format,
  OS, architecture, ABI, environment, version and evidence. A different
  identity or insufficient evidence excludes the offer and records why.
  No OS, architecture, ABI, simulator or version fallback is inferred.

The parser limits input to 128 KiB. Unknown fields, duplicate keys, slots
or profiles, malformed shapes and stale workload or manifest digests are
rejected. An uncovered slot or insufficient target budget produces
`retain` with no partial assignment. Otherwise `review` returns the
selected profiles and one explicit offer for each slot.

The host checks profiles and policies. In `cover.hepta`, the HIA
`cover` function exhausts the 255 nonempty masks, minimizes bit count
and breaks ties by the lower numeric mask in `catalog.mask_order`.
Unused slots have mask 255. Zero signals impossible coverage. The host
independently recomputes the optimum for each call and checks equality.
Each slot gets its first matching selected profile in mask order.
This minimizes distinct profiles only. It predicts neither speed nor cost.

The request digest sorts slots numerically and offers by profile.
Receipt hashes use sorted, compact ASCII JSON. To verify a report, pass
`{"request": ..., "report": ...}` on standard input to
`python3 -IB plan.py recheck --hepta "$ROOT"`. It recomputes the entire
result. Rehashing a modified policy does not make it valid. Digests give
replay consistency only, without authenticating peers or authors.

## Measured replay

The [observed result](report.json) checked both optional inputs and 22
direct inputs at the pinned versions. Across 45 decisions the planner
returned 24 proposals for review and retained the original 21 times.
No combination met the application-delivery threshold. These are offline
decisions for supplied records, without device discovery or execution.
