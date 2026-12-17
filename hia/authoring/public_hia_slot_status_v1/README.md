# HIA slot-status native transport

This additive source author derives `hia_slot_status` as public selector 46, private request magic `HHIQ0012`, and gateway owner slot 98. It preserves every existing declaration and registered selector. Arguments, request keys and metadata remain original wire bytes.

The author admits complete pinned predecessor sources, reproduces the whole predecessor policy, then proves the inverse of each additive source change. It also requires the generated frontend and gateway to match the SHA-256 identities observed before an execution environment failure. The source author itself has been reconstructed and has a new identity.

`OBSERVED_BEFORE_ENVIRONMENT_LOSS.json` records prior completed tool observations. The raw report and native archive from that environment are unavailable; the record is not a replacement for a new retained native test run.

The default route and embedded native service owner are not enabled or qualified by this transport increment. The remaining owner gate must preserve service ordinals 1–15, map a new internal ordinal 16 to public input/output schema 12, and exercise actual keyed slot-ledger/journal state through a fresh native service.

## Reproduce source

Run from the repository root with a Hepta source checkout:

```sh
python3 hia/authoring/public_hia_slot_status_v1/author.py --runtime hia --hepta /path/to/Hepta --write
```

Omit `--write` to verify tracked generated sources. This Python author runs only at development/build time; the emitted HIA owns the transport policy.
