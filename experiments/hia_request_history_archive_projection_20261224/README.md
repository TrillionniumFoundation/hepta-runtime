# Bounded native request history/archive JSON projection

Exact original metadata row and final page semantics after the checked
timestamp guard from Runtime #600; the same owner source bytes are
retained in #613. This private component assumes original authenticated
owner, selected rows, current active state and pagination/fence facts.
It reads no live audit ledger or private request history. It is not
an installed route; the original activeness, deadline, cursor scope,
membership, transport and ownership gates remain separate.

Private input: mode byte (0 history, 1 archive), selected count 0..32,
more flag, u64 LE total (zero for history), followed by count records
of 155 bytes. Each record has 64 lowercase hex id bytes, name length
and 64 zero-padded original lowercase/underscore name bytes, state
ordinal (unknown/accepted/completed/failed), u128 LE accepted time,
elapsed-presence flag and u64 LE elapsed value. Selected time above
u64 is refused exactly as in #600. All framing, grammar, canonical
padding, state and output extent checks precede any output write.
The output is the original canonical compact JSON page, including
last selected ID cursor where more=true, and exact original retention,
coverage and no-delivery/no-retry semantics. It does not select rows.

Original Rust oracle extracts exact #600 row helper and both original
page JSON/SDK wire-size expressions, feeding only synthetic post-owner
facts. 530 rows/page cases per backend include all 0..32 selected sizes,
both modes, all original projected states, optional timestamps/elapsed
and max u64, and ten timestamp errors. Direct and historical B2 each
execute 1040 positive, 520 short atomic, 10 original timestamp refusal,
36 malformed envelope calls (1606 per backend). Actual original SDK
observed 381..7629 bytes. Independent exact source-size lemmas show
under explicit profile the maximum SDK wire is at most 9149, below
the original 65536 bound; 5 UNSAT checks and two SAT bad offset/stride
controls. No arbitrary pointer, whole machine or owner proof. Decimal
rendering uses the already independently proved #604 shift/add
source formula; old B2 caps unchanged.
