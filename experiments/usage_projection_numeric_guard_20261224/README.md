# Usage projection numeric guard

Exact source baseline Runtime 67a406d008a331fa2981ed4a8bf5a75ee478a207
(#598). The existing usage projection consumes validated original archive
facts. The archive stores accepted_unix_ms as u128 but the locked default
serde_json::Value numeric domain cannot represent u128 above u64::MAX.
The original json! projection panics at that boundary; its unchecked u64
sum panics with overflow checks and wraps without them. This was observed
with synthetic facts in the exact extracted original function, not a claim
that a production archive currently has such values or that the private
owner gate can be bypassed.

The candidate retains the original active-count check first, explicitly
checks aggregate total addition, checks both optional timestamps for the
original representable numeric domain, and preserves the original JSON,
wire budget, owner/transaction/final-fence path for successful inputs.
Unrepresentable or overflowing inputs return an error rather than panic or
wrap. It does not change the original archive storage format or other
query paths. The actual public route owner and private record gates are
unchanged. No real private archive records were read.

Exact original and patched projection statements and actual original SDK
wire-size function were extracted from the pinned source. Using pinned
Rust 1.95.0 and stock anyhow, serde_json 1.0.151, rmcp 3.9.0 artifacts,
4,100 representable synthetic rows are byte-equal in both checked and
release-style builds, including u64 max; all five invalid synthetic rows
return explicit errors in candidate. Original checked: four panics and one
explicit error; original unchecked: two panics, two wrapped totals, one
explicit error. Newly added candidate Rust unit test is actually compiled
and run in the extracted harness; the full crate and any installed service
are not qualified by this experiment. Test source is included in the stock
test module for subsequent exact crate validation. No native registration
or production status is changed.
