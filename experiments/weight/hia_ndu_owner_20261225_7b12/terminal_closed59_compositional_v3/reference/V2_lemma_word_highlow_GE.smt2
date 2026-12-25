; benchmark generated from python API
(set-info :status unknown)
(declare-fun highlow_word () (_ BitVec 64))
(assert
 (let (($x464 (bvuge highlow_word (_ bv21474836480 64))))
(let (($x470 (or (not (= (_ bv0 29) ((_ extract 63 35) highlow_word))) (bvule (_ bv21474836480 35) ((_ extract 34 0) highlow_word)))))
(not (and (= $x470 $x464))))))
(check-sat)
