# Exact #710 canonical big-endian key comparison on Linux AArch64 guest

Same exact source Core f4a62bb86629b843c37af881e25f7babda28915b520d3cf4904e08e5d45528ab stock AArch64 direct generated. Object independently linked and all 555640 text bytes,107 function spans,479 CALL26 relocations checked; exact loaded text before/after. Original six host and guest limits unchanged.

1,365 actual AArch64 guest native calls, 1,333 finite exact Rust canonical outputs, 32 refusal controls; fresh 32 long common-prefix and multibyte key objects added to previous word profile. External output canary on all failures and private-stage success parity. Actual emulation, not physical platform speed or installed runtime qualification.
