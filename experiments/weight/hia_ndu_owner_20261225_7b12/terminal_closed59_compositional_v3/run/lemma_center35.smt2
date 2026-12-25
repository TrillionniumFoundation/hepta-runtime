; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_0 () (_ BitVec 64))
(assert
 (let ((?x107 (bvadd (_ bv34359672833 35) (bvmul (_ bv2 35) ((_ extract 34 0) abi_word_0)))))
(let ((?x103 (bvadd (_ bv65535 35) (bvmul (_ bv34359738366 35) ((_ extract 34 0) abi_word_0)))))
(let (($x92 (and (= ((_ extract 63 17) (bvadd (_ bv1 64) (bvmul (_ bv2 64) abi_word_0))) (_ bv0 47)) (bvule (bvadd (_ bv1 17) (bvmul (_ bv2 17) ((_ extract 16 0) abi_word_0))) (_ bv65536 17)))))
(let ((?x108 (ite $x92 ?x103 ?x107)))
(let (($x139 (or (not (= ((_ extract 63 16) (bvmul (_ bv2 64) abi_word_0)) (_ bv0 48))) (= (bvmul (_ bv2 16) ((_ extract 15 0) abi_word_0)) (_ bv65535 16)))))
(let (($x181 (and (bvule (bvmul (_ bv2 64) abi_word_0) (_ bv18446744073709551614 64)) $x139 (not (= (bvmul (_ bv2 64) abi_word_0) (_ bv65535 64))))))
(let ((?x205 (ite $x181 ?x107 ?x103)))
(not (and (= ?x205 ?x108)))))))))))
(check-sat)
