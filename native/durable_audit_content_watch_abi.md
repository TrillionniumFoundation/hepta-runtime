# Native content watches

## Scope and ownership

The HIA program durable_audit_content_watch.hepta owns the original Linux namespace watcher policy: physical directory identity, watch LRU, generations, low and high identity domains, event decoding, bounded drain attempts and permanent loss of a composite content scope. Its mechanical component performs the fixed inotify, descriptor, mapping and mutex operations selected by that program. The executable component is emitted by durable_audit_content_watch_packer.hepta; the complete development assembly and independent extraction remain separate reference evidence.

The runtime must retain the verified HIA image, sealed executable component and every input capability throughout each call. Composite directory descriptors are borrowed from an immutable owning layout, which must outlive the complete content scope. No public request may supply function pointers, raw descriptors, a mutable workspace or an event acknowledgement.

## Original domains and limits

| Domain | Preserved rule |
| --- | --- |
| Ordinary namespace LRU | At most 128 actual directory watches. Eviction never reuses the retired identity. |
| Archive composite | Exactly the full original directory cohort, up to 258 retained directories; an incomplete or ambiguous cohort receives no token. |
| Inotify read buffer | 16,384 bytes. |
| One drain | At most 64 actual read attempts and 16,384 processed events. Interrupted reads consume attempts. |
| Composite identity | Shared serial allocation in the high-bit domain, distinct from flat watch identities and all prior composites. |
| Event loss | Original flat rearm behavior; composite loss permanently disables that composite's reuse. |

These bounds describe the original watcher mechanisms. They do not limit retained records, active archive owners or request history.

## HIA and emitted component

The HIA entry uses the existing six-argument flat ABI and a private 65,536-byte workspace. A complete response is 112 bytes. The 64-byte request contains HRAAWQ01, operation, watch limit, content flag, scope serial, watch descriptor, event mask and reserved zero, all words little endian. Ordinary production invocation obtains events from the retained native inotify stream. The explicit read_start/read_ack pair exists for the original qualification reader seam and preserves the captured action and actual reader result; it is not a public event injection interface.

The exact 24-byte emission request is HRAAWPQ1, version 1 and zero. The 3,178-byte HRAAWPK1 result has a 112-byte header, 3,066-byte immutable flat image and eight entry offsets. Header words after the eighth offset are zero. The full emitted SHA256 is a131462adb3d23857e8b96c71557f5a0f2907ace7daab70064cfb73be159c2db; the flat SHA256 is dc59f1eba64112eca31a4dec5c3ab0d409906cfa76958d8ae965a9c4a8167186.

| Entry | Flat offset | Arguments |
| --- | ---: | --- |
| create | 0 | verified HIA entry |
| invoke | 158 | context, input, input length, output, output capacity, borrowed directory FD |
| read_start | 162 | Same as invoke, with the declared qualification read continuation enabled |
| read_ack | 407 | context, output, output capacity, actual read count, actual errno |
| destroy | 1914 | uniquely owned context after every invocation has returned |
| counter_create | 2199 | verified HIA entry |
| counter_allocate | 2400 | actual shared counter, directory count, output, output capacity |
| counter_destroy | 2703 | uniquely owned shared counter after all dependent scopes have retired |

The loader verifies whole image, header, offsets and source/compiler identity before publishing entry addresses. The component's shape checks do not replace that loader responsibility. A watcher context must not be concurrently invoked without its outer lock. Counter allocation uses its real native mutex. Destruction always requires outer exclusive ownership. A failed or unresolved cleanup retains custody; a consumed descriptor is not replayed through an integer that may have been reused.

## Reference and qualification relationship

The source composition record binds the complete original namespace_version.rs, namespace_version_tests.rs, namespace_content_watch_tests.rs and namespace_drain_budget_tests.rs. The qualification adapter retains the original test files and their complete method bodies; only their private transport resolves to actual HIA and emitted native operations. The original fingerprint function remains an explicitly separate Rust reference domain.

The complete original 15 methods passed in the fixed Rust 1.95.0 graph with the original 90,202-byte Cargo.lock (SHA256 b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823). Fourteen methods executed 760 actual native records. The fingerprint method was reference-only. The original default test parallelism, 360 locked registry packages, 315 actually compiled registry package feature/profile/target shapes and all method limits were preserved. Full-graph compilation took 841.120188854 seconds under its original 1,800-second limit; the methods took 0.517165459 seconds. Original library bytes were restored after the run, source and registry snapshots were stable, and no adopted child remained.

Earlier unsuccessful qualification preparations are retained: an incorrect artifact expectation, the wrong default toolchain shim, and two compile failures in the new adapter's digest formatting. The final formatter uses only the existing standard library; it does not add a dependency or change the original lock or methods. The separate actual component gate passed 26 controls and 982 native calls. These results qualify the stated watcher and adapter domains; public Durable handlers and redb remain separate integration obligations.
