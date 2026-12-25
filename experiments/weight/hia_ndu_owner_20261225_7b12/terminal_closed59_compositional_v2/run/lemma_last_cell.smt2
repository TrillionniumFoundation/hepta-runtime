; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_2 () (_ BitVec 64))
(declare-fun abi_word_1 () (_ BitVec 64))
(assert
 (let ((?x38 ((_ extract 17 0) abi_word_2)))
(let ((?x31 ((_ extract 17 0) abi_word_1)))
(let (($x53 (bvule abi_word_2 abi_word_1)))
(let (($x118 (or (not (= (ite $x53 ((_ extract 63 18) abi_word_1) ((_ extract 63 18) abi_word_2)) (_ bv0 46))) (bvule (_ bv131072 18) (ite $x53 ?x31 ?x38)))))
(let (($x377 (not $x118)))
(let (($x86 (or (not (bvule abi_word_1 abi_word_2)) (= abi_word_2 abi_word_1))))
(let (($x144 (and (= (ite $x86 ((_ extract 63 18) abi_word_1) ((_ extract 63 18) abi_word_2)) (_ bv0 46)) (bvule (ite $x86 ?x31 ?x38) (_ bv131072 18)) (not (= (ite $x86 abi_word_1 abi_word_2) (_ bv131072 64))))))
(not (and (= $x144 $x377)))))))))))
(check-sat)
