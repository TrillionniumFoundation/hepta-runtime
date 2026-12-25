; benchmark generated from python API
(set-info :status unknown)
(declare-fun abi_word_1 () (_ BitVec 64))
(declare-fun abi_word_2 () (_ BitVec 64))
(assert
 (let (($x53 (bvule abi_word_2 abi_word_1)))
(let (($x86 (or (not (bvule abi_word_1 abi_word_2)) (= abi_word_2 abi_word_1))))
(not (and (= $x86 $x53))))))
(check-sat)
