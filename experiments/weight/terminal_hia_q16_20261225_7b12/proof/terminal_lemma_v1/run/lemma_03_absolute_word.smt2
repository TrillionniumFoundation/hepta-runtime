; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_0 () (_ BitVec 64))
(assert
 (let ((?x43 (bvmul (_ bv2 64) abi_word_0)))
(let ((?x130 (bvadd (_ bv18446744073709486080 64) ?x43)))
(let ((?x129 (bvadd (_ bv65536 64) (bvmul (_ bv18446744073709551614 64) abi_word_0))))
(let (($x45 (= ((_ extract 63 17) ?x43) (_ bv0 47))))
(let (($x49 (and $x45 (bvule (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0)) (_ bv65536 17)))))
(let ((?x131 (ite $x49 ?x129 ?x130)))
(let (($x145 (and (or (not $x45) (bvule (_ bv65536 17) (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0)))) (not (= ?x43 (_ bv65536 64))))))
(let ((?x158 (ite $x145 ?x130 ?x129)))
(not (= ?x158 ?x131)))))))))))
(check-sat)
