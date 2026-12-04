# Shared locale and timed service carrier

This additive component composes the complete retained observation/locale carrier and the complete timed service carrier. It does not replace their original descriptors, original sources, or qualifications.

## Stable interface

The five exported operations are host_observation_locale_service_create, invoke, output, release, and destroy. They use the same signatures and owned output lifetime as the retained observation carrier.

The immutable constructor is exactly 208 bytes. All fields are little-endian u64:

| Offset | Meaning |
| --- | --- |
| 0 | HOLSVC01 |
| 8 | version 1 |
| 16..96 | root, system IO, command, text, fields, number lexeme, number value, canonical JSON, SHA, namespace, errno native entry addresses |
| 104 | retained secure flag |
| 112, 120 | zero |
| 128..168 | locale data, locale paths, locale aliases, charset aliases, startup policy, codec native entry addresses |
| 176, 184 | zero |
| 192, 200 | Linux service result and launchd result native entry addresses |

The original HOBLCF01/128, HSCFC001/144, and HOBLCF02/192 constructors remain available. Pure locale children remain effect 37 selectors 7 through 12. The existing effect 37 request/result ownership, retained-child growth, and sequence checks remain complete. Service effects 38 and 39, absolute monotonic sleep effect 40, and service private slots 12440/12448 remain unchanged. Locale state occupies the previously admitted 12792 and 12800..12840 slots.

There is no locale, deadline, JSON, filesystem, or service policy in the mechanical assembly. The author verifies the whole timed predecessor and the whole locale extension by exact inverse reconstruction.

## Normal construction

Run the normal builder with the complete source trees and the retained strict compiler:

    python3 -I -B authoring/host_observation/build_locale_service_native.py \
      --runtime RUNTIME --service-runtime RUNTIME \
      --hepta STRICT_COMPILER --build PRIVATE_NATIVE_BUILD \
      --output NEW_OUTPUT

During staged development the two runtime paths can differ; the builder captures and checks both complete input trees. It normally reproduces every author output, compiles the 17 retained observation/locale modules plus five service modules, and assembles the combined carrier from source. It emits fixed-nineteen-modules.json, the normal component receipt, native manifests, and mechanical export offsets. It does not copy qualified ELF/image artifacts into production output.

The strict compiler function, block, operation, buffer, and native invocation budgets are unchanged.

## Actual qualification

The complete retained 200 observation cases, 30 ownership controls, 147 descriptor controls, and 165 audit filesystem cases passed on this carrier. The frozen six-child locale observer separately passed through its original 192-byte entry.

The new 208-byte constructor passed all 30 six-child calls, 24 lifetime controls, 234 descriptor controls, and 58 complete input/output/workspace independent native replays. Both service result slots were checked. The complete original 44-case service observer also passed through the new 208-byte entry, including actual process argv/environment observations, original service outputs, wide streams, and the original three-second and fifteen-second deadlines. New observer wrappers reverse to the exact complete original observers; case bodies and expected results are unchanged.

The fresh normal construction produced 22 images, the fixed 19 service/locale entries, and the complete mechanical carrier equal to those used for actual qualification. Complete source bytes, modes, inodes, and modification times remained unchanged during that construction.

## Remaining integration scope

These results qualify the carrier composition. The service cases retain the original explicit UTF-8 startup environment. They do not establish native filesystem locale resolution, all CPython startup environment options, arbitrary codecs, remote deployment, or complete public Host tool behavior. Those domains require their own actual successor qualifications before activation.
