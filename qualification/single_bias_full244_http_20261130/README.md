# Fixed single-bias full-network HTTP qualification

This directory preserves the source used for the actual qualification described in
[the report](../../docs/weight-runtime/SINGLE_BIAS_FULL_NETWORK_QUALIFICATION.md).

The arithmetic implementation is the existing Rust full244 family. Python performs
bounded transport, immutable source binding, and an independent exact reader.
The private frozen protocol and inputs are intentionally absent from this public tree.

Source roles:

- bridge.py checks complete private inputs and generates two deterministic typed requests.
- DRIVER.py performs one authenticated inspection, the fixed acceptance, and the reverse rejection.
- OWNER.py owns the single execution attempt and applies final observed resource gates.
- TRANSPORT.py is the unchanged qualified HTTP/paging helper; its standalone main is not invoked.
- input_common.py is the unchanged bounded original-format reader.
- fraction_reader.py supplies only Graph and two fixed-policy evaluations in this task; its optimizer-certificate verifier is not invoked.
- joint_contract.py is the unchanged complete HeptaNeuron model identity parser.

There is no automatic rerun or deployment command. The owner requires the externally
frozen protocol, private data pins, pre-existing qualified ELF, separate private state,
and configured input roots. The report records what was actually executed.
