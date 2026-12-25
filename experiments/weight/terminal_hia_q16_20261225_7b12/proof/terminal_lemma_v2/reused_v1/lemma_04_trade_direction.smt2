; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_0 () (_ BitVec 64))
(assert
 (let (($x45 (= ((_ extract 63 17) (bvmul (_ bv2 64) abi_word_0)) (_ bv0 47))))
(let (($x49 (and $x45 (bvule (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0)) (_ bv65536 17)))))
(let ((?x164 (ite $x49 (_ bv4 64) (_ bv5 64))))
(let (($x145 (and (or (not $x45) (bvule (_ bv65536 17) (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0)))) (not (= (bvmul (_ bv2 64) abi_word_0) (_ bv65536 64))))))
(let ((?x188 (ite $x145 (_ bv5 64) (_ bv4 64))))
(not (= ?x188 ?x164))))))))
(check-sat)
