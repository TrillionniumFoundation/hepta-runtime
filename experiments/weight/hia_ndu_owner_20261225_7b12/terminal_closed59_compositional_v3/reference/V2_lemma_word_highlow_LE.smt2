; benchmark generated from python API
(set-info :status unknown)
(declare-fun highlow_word () (_ BitVec 64))
(assert
 (let (($x450 (bvule highlow_word (_ bv21474836480 64))))
(let (($x446 (= (_ bv0 29) ((_ extract 63 35) highlow_word))))
(let (($x449 (and $x446 (bvule ((_ extract 34 0) highlow_word) (_ bv21474836480 35)))))
(not (and (= $x449 $x450)))))))
(check-sat)
