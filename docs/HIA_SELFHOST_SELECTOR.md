# Replaying the HIA selector through the native compiler

This Linux x86-64 check uses a clean source pair and the **original** successful
cold report and B3 compiler image for that Hepta checkout. Obtain both digests
through a trusted channel. A copied receipt cannot authenticate its own origin.
Keep the report private because it can contain local paths and process details.

Use the Runtime checkout that selects the reviewed Hepta source in
`config/hia-source-pair.json`. Run from the Runtime root with a trusted Python
3.12 or newer, GNU cc and binutils, procfs, memfd sealing and Linux process
ownership support. The example assumes the original inputs are stored in an
external directory named `../evidence`. The two SHA-256 values shown are specific
to the retained run on Hepta `46d9136b1764351053d092ed17b5525b01f2be59`.
A new matching cold run needs its own independently captured report pin.

```sh
python3 -I -S -B scripts/test_hia_selfhost_selector.py
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "$(command -v python3)" -I -S -B \
  scripts/qualify_hia_selfhost_selector.py \
  --hepta-root ../Hepta \
  --compiler ../evidence/B3.image.bin \
  --compiler-sha256 b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96 \
  --cold-report ../evidence/cold.json \
  --cold-report-sha256 8e7d907c5eb7b58244484f2159e5e94cc30f1605d64b5369a6623a714b990b4b
```

The script checks the source pair and default Worker before and after the run.
The existing Hepta cold gate checks the complete source closure and all eleven
checks. The script also checks the original owner cleanup, fixed point and
modified-source sequence. It rebuilds the native JSON-to-ELF compiler in a
private temporary directory, checks the frontend, packer, executable and
manifest, then submits the fixed `choose.hepta` Core via the explicit selfhost
backend. An incorrect manifest pin must fail before compiler invocation or
output publication.

The tested B3 emits a 1,624-byte object with SHA-256
`ab1dd7efc6f268707d661f4842360fa39a224bdec5cdb6aa19b5195c9233ed05`.
A separate C caller links that object and runs exactly 155 cases. The complete
968-byte relocation-free HIA text must occur once in a read-execute load
segment. The full C executable digest may vary by host toolchain. Each u64
return is checked against both the VM and the integer policy oracle. The JSON
summary contains digests and scoped results, omitting private paths.

This is a finite execution check. The direct CMOV implementation's SMT
result does not transfer to this distinct selfhost object. Source admission,
process control, the comparison oracle and publication remain hosted. The
check grants no MCP, deployment or adoption authority.
