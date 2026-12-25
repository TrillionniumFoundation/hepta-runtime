; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_0 () (_ BitVec 64))
(assert
 (let ((?x44 (bvmul (_ bv2 64) abi_word_0)))
(let ((?x97 (bvadd (_ bv18446744073709486081 64) ?x44)))
(let ((?x95 (bvadd (_ bv65535 64) (bvmul (_ bv18446744073709551614 64) abi_word_0))))
(let (($x92 (and (= ((_ extract 63 17) (bvadd (_ bv1 64) ?x44)) (_ bv0 47)) (bvule (bvadd (_ bv1 17) (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0))) (_ bv65536 17)))))
(let ((?x98 (ite $x92 ?x95 ?x97)))
(let (($x139 (or (not (= ((_ extract 63 16) ?x44) (_ bv0 48))) (= (bvmul (_ bv2 16) ((_ extract 15 0) abi_word_0)) (_ bv65535 16)))))
(let (($x181 (and (bvule ?x44 (_ bv18446744073709551614 64)) $x139 (not (= ?x44 (_ bv65535 64))))))
(let ((?x204 (ite $x181 ?x97 ?x95)))
(not (and (= ?x204 ?x98))))))))))))
(check-sat)
