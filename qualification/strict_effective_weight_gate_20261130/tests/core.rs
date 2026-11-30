// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use hepta_strict_weight_gate::{aggregate,classify,f32_q48_interval,inspect_pair,
    squared_q64_interval,Interval,Mask,Spec,Verdict};

fn scalar(parent:u32,child:u32)->hepta_strict_weight_gate::LayerResult {
    inspect_pair(Spec {name:"scalar",rows:1,cols:1,mask:Mask::FirstRows(1)},&[parent],&[child]).unwrap()
}

#[test]
fn nearest_q32_false_accept_is_certifiably_rejected() {
    let result=scalar(0x3a83_126f,0x3a83_ba35);
    assert_eq!(result.verdict,Verdict::Reject);
    assert_eq!(result.parent,Interval {lo:18_446_745_826_056,hi:18_446_745_826_057});
    assert_eq!(result.delta,Interval {lo:461_175_625,hi:461_175_625});
    // The former nearest-Q32 inequality admits this same F32 pair.
    assert!(21_474i128.pow(2)*40_000 <= 4_294_968i128.pow(2));
}

#[test]
fn nearest_q32_false_reject_is_certifiably_accepted() {
    let result=scalar(0x3a83_98a6,0x3a84_4117);
    assert_eq!(result.verdict,Verdict::Pass);
    assert_eq!(result.parent,Interval {lo:18_594_611_749_609,hi:18_594_611_749_609});
    assert_eq!(result.delta,Interval {lo:464_855_160,hi:464_855_161});
    assert!(21_561i128.pow(2)*40_000 > 4_312_147i128.pow(2));
}

#[test]
fn subnormal_uncertainty_never_claims_exact_admission() {
    assert_eq!(scalar(1,2).verdict,Verdict::RequireExact);
    assert_eq!(f32_q48_interval(1).unwrap(),Interval {lo:0,hi:1});
    assert_eq!(f32_q48_interval(0x8000_0001).unwrap(),Interval {lo:-1,hi:0});
}

#[test]
fn zero_delta_and_sign_symmetric_data() {
    assert_eq!(scalar(1.0f32.to_bits(),1.0f32.to_bits()).verdict,Verdict::Pass);
    let positive=scalar(0x3a83_126f,0x3a83_ba35);
    let negative=scalar(0xba83_126f,0xba83_ba35);
    assert_eq!(positive.parent,negative.parent);
    assert_eq!(positive.delta,negative.delta);
    assert_eq!(positive.verdict,negative.verdict);
}

#[test]
fn finite_closed_domain_and_endpoints_are_checked() {
    for bits in [0x7fc0_0000,0x7f80_0000,0xff80_0000,0x4600_0001,0xc600_0001] {
        assert!(f32_q48_interval(bits).is_err());
    }
    for bits in [0x0000_0000,0x8000_0000,0x4600_0000,0xc600_0000] {
        assert!(f32_q48_interval(bits).is_ok());
    }
    let maximum=f32_q48_interval(0x4600_0000).unwrap();
    assert_eq!(maximum,Interval {lo:1i128<<61,hi:1i128<<61});
    assert_eq!(squared_q64_interval(maximum).unwrap(),Interval {lo:1i128<<90,hi:1i128<<90});
}

#[test]
fn squared_interval_crossing_zero_is_conservative() {
    assert_eq!(squared_q64_interval(Interval {lo:-1,hi:1}).unwrap(),Interval {lo:0,hi:1});
    assert!(squared_q64_interval(Interval {lo:1,hi:-1}).is_err());
}

#[test]
fn integer_overflow_and_invalid_interval_fail_closed() {
    assert!(squared_q64_interval(Interval {lo:i128::MAX,hi:i128::MAX}).is_err());
    assert!(squared_q64_interval(Interval {lo:i128::MIN,hi:i128::MIN}).is_err());
    assert!(classify(Interval {lo:i128::MAX,hi:i128::MAX},Interval {lo:1,hi:1},40_000).is_err());
    assert!(classify(Interval {lo:-1,hi:0},Interval {lo:1,hi:1},40_000).is_err());
    assert!(classify(Interval {lo:0,hi:0},Interval {lo:1,hi:1},0).is_err());
}

#[test]
fn masks_lengths_and_zero_parent_are_enforced() {
    let spec=Spec {name:"masked",rows:1,cols:2,mask:Mask::FirstColumns(1)};
    assert!(inspect_pair(spec,&[1.0f32.to_bits(),2.0f32.to_bits()],&[1.0f32.to_bits(),3.0f32.to_bits()]).is_err());
    assert!(inspect_pair(spec,&[1.0f32.to_bits()],&[1.0f32.to_bits()]).is_err());
    assert!(inspect_pair(spec,&[0,0],&[0,0]).is_err());
    assert!(Spec {name:"empty",rows:1,cols:1,mask:Mask::FirstRows(0)}.count().is_err());
    assert!(Spec {name:"oversized",rows:usize::MAX,cols:2,mask:Mask::FirstRows(1)}.count().is_err());
    assert!(Spec {name:"too_many_edits",rows:1,cols:4097,mask:Mask::FirstRows(1)}.count().is_err());
}

#[test]
fn global_cap_remains_tighter_than_layer_cap() {
    let result=scalar(1.0f32.to_bits(),1.004f32.to_bits());
    assert_eq!(result.verdict,Verdict::Pass);
    let totals=aggregate(&[result]).unwrap();
    assert_eq!(totals.global,Verdict::Reject);
    assert_eq!(totals.overall,Verdict::Reject);
    assert!(aggregate(&[]).is_err());
}
