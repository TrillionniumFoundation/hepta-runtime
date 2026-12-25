; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(assert
 (let ((?x51 (bvmul (_ bv18446744073709551615 64) abi_word_2)))
(let ((?x85 (bvadd (_ bv65536 64) abi_word_1 ?x51)))
(let ((?x59 (bvadd ((_ extract 16 0) abi_word_1) (bvmul (_ bv131071 17) ((_ extract 16 0) abi_word_2)))))
(let (($x54 (= ((_ extract 63 17) (bvadd (_ bv131072 64) abi_word_1 ?x51)) (_ bv0 47))))
(let ((?x86 (ite (and $x54 (bvule ?x59 (_ bv65536 17))) (_ bv0 64) ?x85)))
(let (($x120 (and (or (not $x54) (bvule (_ bv65536 17) ?x59)) (not (= abi_word_1 (bvadd (_ bv18446744073709486080 64) abi_word_2))))))
(let ((?x141 (ite $x120 ?x85 (_ bv0 64))))
(not (= ?x141 ?x86))))))))))
(check-sat)
